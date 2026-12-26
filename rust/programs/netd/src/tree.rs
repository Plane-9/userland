//! The files of the FSP:
//!
//! ```text
//! /<interface>/ctrl  mac=, state=, address=, ...   write: state=, config=, address=, gateway=, dns=
//! /dns/<name>        the addresses of a host, one per line
//! /tcp/clone         opens the ctrl of a new conversation
//! /tcp/<n>/ctrl      id=, state=, local=, remote=, error=
//!                    write: connect=, dial=, bind=, announce=, nodelay=on|off, shutdown
//! /tcp/<n>/data      the stream
//! /tcp/<n>/listen    waits for a connection and opens its ctrl
//! /udp/...           likewise, without listen, bind= and nodelay=; each read or write of data is a datagram
//! /icmp/...          likewise, to ping: write connect=<address>, without a port; data
//!                    is a big-endian sequence number and the payload of an echo
//! ```
//!
//! `dial` connects without waiting: `data` polls as ready once that is over, and `error`
//! says why the last attempt failed: `refused`, `timeout` or `unreachable`. `bind` holds a
//! port for a later `connect` or `announce`. The `data` of an announced TCP conversation
//! polls as readable while a connection waits for `listen`.
//!
//! The files of a conversation are only for whoever opened its `clone` or `listen`.
//! It ends when the last of its files is closed. Datagrams of one that is
//! announced start with the peer: its address mapped to IPv6, then its big-endian port.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use fsp_server::{
    Channel, DirEntry, FileSystemError, Metadata, NodeData, NodeId, NodeKind, Op, Owner, POLL_IN,
    POLL_OUT, Permissions, Request, Result, Server,
};

use crate::link::Changes;
use crate::net::{Net, Protocol};

const ENTRIES_PER_REPLY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Node {
    Root,
    Link(usize),
    LinkCtrl(usize),
    Dns,
    Name(u64),
    Protocol(Protocol),
    Clone(Protocol),
    Conversation(u32),
    Ctrl(u32),
    Data(u32),
    Listen(u32),
}

/// The low bits of a node id hold its kind, the others its index.
const KIND_BITS: u32 = 4;

impl Node {
    fn id(self) -> NodeId {
        let protocol = |protocol| match protocol {
            Protocol::Tcp => 0,
            Protocol::Udp => 1,
            Protocol::Icmp => 2,
        };
        let (kind, index) = match self {
            Node::Root => (0, 0),
            Node::Link(i) => (1, i as u64),
            Node::LinkCtrl(i) => (2, i as u64),
            Node::Dns => (3, 0),
            Node::Name(n) => (4, n),
            Node::Protocol(p) => (5, protocol(p)),
            Node::Clone(p) => (6, protocol(p)),
            Node::Conversation(c) => (7, c.into()),
            Node::Ctrl(c) => (8, c.into()),
            Node::Data(c) => (9, c.into()),
            Node::Listen(c) => (10, c.into()),
        };
        NodeId(index << KIND_BITS | kind)
    }

    fn decode(id: NodeId) -> Result<Self> {
        let index = id.0 >> KIND_BITS;
        let conversation = u32::try_from(index).map_err(|_| FileSystemError::Stale);
        let protocol = match index {
            0 => Protocol::Tcp,
            1 => Protocol::Udp,
            _ => Protocol::Icmp,
        };
        Ok(match id.0 & ((1 << KIND_BITS) - 1) {
            0 => Node::Root,
            1 => Node::Link(index as usize),
            2 => Node::LinkCtrl(index as usize),
            3 => Node::Dns,
            4 => Node::Name(index),
            5 => Node::Protocol(protocol),
            6 => Node::Clone(protocol),
            7 => Node::Conversation(conversation?),
            8 => Node::Ctrl(conversation?),
            9 => Node::Data(conversation?),
            10 => Node::Listen(conversation?),
            _ => return Err(FileSystemError::Stale),
        })
    }

    fn kind(self) -> NodeKind {
        match self {
            Node::Root | Node::Link(_) | Node::Dns | Node::Protocol(_) | Node::Conversation(_) => {
                NodeKind::Directory
            }
            _ => NodeKind::File,
        }
    }

    fn mode(self) -> u16 {
        match self {
            _ if self.kind() == NodeKind::Directory => 0o555,
            Node::LinkCtrl(_) => 0o644,
            Node::Name(_) => 0o444,
            Node::Ctrl(_) | Node::Data(_) => 0o600,
            Node::Listen(_) => 0o400,
            _ => 0o666,
        }
    }
}

/// A command written to the `ctrl` file of a conversation.
#[derive(Debug, PartialEq)]
enum Command {
    Connect(SocketAddrV4),
    Dial(SocketAddrV4),
    Bind(Option<Ipv4Addr>, u16),
    Announce(Option<Ipv4Addr>, u16),
    NoDelay(bool),
    Shutdown,
}

impl Command {
    fn parse(data: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(data).map_err(|_| FileSystemError::InvalidData)?;
        let command = match text.trim().split_once('=') {
            Some(("connect", to)) => remote(to).map(Command::Connect),
            Some(("dial", to)) => remote(to).map(Command::Dial),
            Some(("bind", at)) => local(at).map(|(address, port)| Command::Bind(address, port)),
            Some(("announce", at)) => {
                local(at).map(|(address, port)| Command::Announce(address, port))
            }
            Some(("nodelay", "on")) => Some(Command::NoDelay(true)),
            Some(("nodelay", "off")) => Some(Command::NoDelay(false)),
            None if text.trim() == "shutdown" => Some(Command::Shutdown),
            _ => None,
        };
        command.ok_or(FileSystemError::InvalidArgument)
    }
}

fn remote(to: &str) -> Option<SocketAddrV4> {
    // Port 0 means no port.
    let portless = || to.parse().ok().map(|to| SocketAddrV4::new(to, 0));
    to.parse().ok().or_else(portless)
}

/// Parses `[address:]port`, where `*` is any address.
fn local(at: &str) -> Option<(Option<Ipv4Addr>, u16)> {
    let (address, port) = at.rsplit_once(':').unwrap_or(("*", at));
    let address = match address {
        "*" => None,
        _ => Some(address.parse().ok()?),
    };
    Some((address, port.parse().ok()?))
}

pub struct Tree {
    pub net: Net,
    /// Requests that cannot be answered yet, oldest first.
    waiting: Vec<Request>,
    /// Error of a `connect` that failed before it started.
    refused: Option<FileSystemError>,
}

impl Tree {
    pub fn new(net: Net) -> Self {
        Tree {
            net,
            waiting: Vec::new(),
            refused: None,
        }
    }

    /// Handles pending packets and requests. Returns when to call it again.
    pub fn step<C: Channel>(
        &mut self,
        channel: &mut C,
    ) -> std::result::Result<Option<Duration>, C::Error> {
        loop {
            let next = self.net.poll();
            let mut answered = false;
            let mut index = 0;
            while index < self.waiting.len() {
                if self.still_blocks(index) {
                    index += 1;
                    continue;
                }
                let request = self.waiting.remove(index);
                fsp_server::answer(channel, self, request)?;
                answered = true;
            }
            if !answered {
                return Ok(next);
            }
        }
    }

    fn still_blocks(&mut self, index: usize) -> bool {
        let waiting = std::mem::take(&mut self.waiting);
        let blocks = self.blocks(&waiting[index].op);
        self.waiting = waiting;
        blocks
    }

    fn blocks(&mut self, op: &Op) -> bool {
        match op {
            Op::Read { node, count, .. } => match Node::decode(*node) {
                Ok(Node::Data(id)) => *count > 0 && self.net.read_blocks(id),
                Ok(Node::Name(id)) => self.net.lookup_blocks(id),
                _ => false,
            },
            Op::Write { node, data, .. } => match Node::decode(*node) {
                Ok(Node::Data(id)) => self.net.write_blocks(id, data),
                Ok(Node::Ctrl(id)) => connects(data) && self.net.connecting(id),
                _ => false,
            },
            Op::Open { node, .. } => match Node::decode(*node) {
                Ok(Node::Listen(id)) => self.net.accept_blocks(id),
                _ => false,
            },
            _ => false,
        }
    }

    /// Returns the node with this id, or `Stale` if it is gone.
    fn node(&self, id: NodeId) -> Result<Node> {
        let node = Node::decode(id)?;
        let exists = match node {
            Node::Link(i) | Node::LinkCtrl(i) => i < self.net.links().len(),
            Node::Conversation(c) | Node::Ctrl(c) | Node::Data(c) => self.net.protocol(c).is_ok(),
            Node::Listen(c) => self.net.protocol(c) == Ok(Protocol::Tcp),
            _ => true,
        };
        exists.then_some(node).ok_or(FileSystemError::Stale)
    }

    fn children(&self, dir: Node) -> Result<Vec<(String, Node)>> {
        let entry = |name: &str, node| (name.to_string(), node);
        Ok(match dir {
            Node::Root => {
                let links = self.net.links().iter().enumerate();
                [
                    entry("dns", Node::Dns),
                    entry("tcp", Node::Protocol(Protocol::Tcp)),
                    entry("udp", Node::Protocol(Protocol::Udp)),
                    entry("icmp", Node::Protocol(Protocol::Icmp)),
                ]
                .into_iter()
                .chain(links.map(|(i, link)| entry(&link.name, Node::Link(i))))
                .collect()
            }
            Node::Link(i) => vec![entry("ctrl", Node::LinkCtrl(i))],
            // Any name can be walked to, so there is nothing to list.
            Node::Dns => Vec::new(),
            Node::Protocol(protocol) => [entry("clone", Node::Clone(protocol))]
                .into_iter()
                .chain(
                    self.net
                        .conversations(protocol)
                        .map(|id| entry(&id.to_string(), Node::Conversation(id))),
                )
                .collect(),
            Node::Conversation(id) => {
                let mut files = vec![entry("ctrl", Node::Ctrl(id)), entry("data", Node::Data(id))];
                if self.net.protocol(id)? == Protocol::Tcp {
                    files.push(entry("listen", Node::Listen(id)));
                }
                files
            }
            _ => return Err(FileSystemError::NotADirectory),
        })
    }
}

fn connects(data: &[u8]) -> bool {
    matches!(Command::parse(data), Ok(Command::Connect(_)))
}

fn is_host_name(name: &str) -> bool {
    let labels = name.strip_suffix('.').unwrap_or(name);
    name.len() <= 253
        && labels.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

impl Server for Tree {
    /// Every attachment sees the same network.
    fn attach(&mut self, _args: &str) -> Result<u64> {
        Ok(1)
    }

    fn root(&mut self, _instance: u64) -> Result<NodeId> {
        Ok(Node::Root.id())
    }

    fn walk(&mut self, _instance: u64, node: NodeId, name: &str) -> Result<NodeId> {
        let dir = self.node(node)?;
        if dir == Node::Dns {
            return match is_host_name(name) {
                true => Ok(Node::Name(self.net.look_up(name)).id()),
                false => Err(FileSystemError::NotFound),
            };
        }
        self.children(dir)?
            .into_iter()
            .find_map(|(child, node)| (child == name).then_some(node.id()))
            .ok_or(FileSystemError::NotFound)
    }

    fn stat(&mut self, _instance: u64, node: NodeId) -> Result<Metadata> {
        let node = self.node(node)?;
        let owner = match node {
            Node::Conversation(id) | Node::Ctrl(id) | Node::Data(id) | Node::Listen(id) => {
                self.net.owner(id)?
            }
            _ => Owner::default(),
        };
        Ok(Metadata {
            kind: match node.kind() {
                NodeKind::Directory => NodeData::Directory,
                _ => NodeData::File { size: None },
            },
            perms: Permissions::from_octal(node.mode()),
            owner,
            modified: None,
            generation: 0,
        })
    }

    fn read(&mut self, _instance: u64, node: NodeId, offset: u64, count: usize) -> Result<Vec<u8>> {
        let text = match self.node(node)? {
            Node::Data(id) => return self.net.read(id, count),
            Node::Ctrl(id) => self.net.text(id)?,
            Node::LinkCtrl(i) => self.net.links()[i].text(),
            Node::Name(id) => self.net.lookup_text(id)?,
            // Opening these gives another file.
            Node::Clone(_) | Node::Listen(_) => return Err(FileSystemError::Unsupported),
            _ => return Err(FileSystemError::IsADirectory),
        };
        let start = usize::try_from(offset).map_or(text.len(), |o| o.min(text.len()));
        let end = text.len().min(start.saturating_add(count));
        Ok(text.as_bytes()[start..end].to_vec())
    }

    fn write(&mut self, _instance: u64, node: NodeId, _offset: u64, data: &[u8]) -> Result<usize> {
        match self.node(node)? {
            Node::Data(id) => return self.net.write(id, data),
            Node::Ctrl(id) => match Command::parse(data)? {
                Command::Connect(_) => match self.refused.take() {
                    Some(error) => return Err(error),
                    None => self.net.finish_connect(id)?,
                },
                Command::Dial(remote) => self.net.dial(id, remote)?,
                Command::Bind(address, port) => self.net.bind(id, address, port)?,
                Command::NoDelay(on) => self.net.set_nodelay(id, on)?,
                Command::Announce(address, port) => self.net.announce(id, address, port)?,
                Command::Shutdown => self.net.shutdown(id)?,
            },
            Node::LinkCtrl(i) => {
                let text = std::str::from_utf8(data).map_err(|_| FileSystemError::InvalidData)?;
                let changes = Changes::parse(text).ok_or(FileSystemError::InvalidArgument)?;
                let link = self.net.link_mut(i).ok_or(FileSystemError::Stale)?;
                link.apply(changes)?;
            }
            _ => return Err(FileSystemError::Unsupported),
        }
        Ok(data.len())
    }

    fn read_dir(
        &mut self,
        _instance: u64,
        node: NodeId,
        cursor: u64,
        out: &mut Vec<DirEntry>,
    ) -> Result<Option<u64>> {
        let children = self.children(self.node(node)?)?;
        let start = usize::try_from(cursor).map_or(children.len(), |c| c.min(children.len()));
        let end = children.len().min(start + ENTRIES_PER_REPLY);
        out.extend(children[start..end].iter().map(|(name, node)| DirEntry {
            name: name.as_str().into(),
            node: node.id(),
            kind: node.kind(),
        }));
        Ok((end < children.len()).then_some(end as u64))
    }

    fn open(&mut self, _instance: u64, node: NodeId, _flags: u32, owner: Owner) -> Result<NodeId> {
        Ok(match self.node(node)? {
            Node::Clone(protocol) => Node::Ctrl(self.net.begin(protocol, owner)?).id(),
            Node::Listen(id) => Node::Ctrl(self.net.accept(id, owner)?).id(),
            Node::Ctrl(id) | Node::Data(id) => {
                self.net.open(id)?;
                node
            }
            _ => node,
        })
    }

    fn close(&mut self, _instance: u64, node: NodeId) {
        if let Ok(Node::Ctrl(id) | Node::Data(id)) = Node::decode(node) {
            self.net.close(id);
        }
    }

    fn poll(&mut self, _instance: u64, node: NodeId) -> Result<u32> {
        let Node::Data(id) = self.node(node)? else {
            return Ok(POLL_IN | POLL_OUT);
        };
        if self.net.connecting(id) {
            return Ok(0);
        }
        let waits = self.net.accept_blocks(id) || self.net.read_blocks(id);
        let input = if waits { 0 } else { POLL_IN };
        let output = if self.net.is_full(id) { 0 } else { POLL_OUT };
        Ok(input | output)
    }

    fn defer(&mut self, request: Request) -> Option<Request> {
        if let Op::Write { node, data, .. } = &request.op
            && let Ok(Node::Ctrl(id)) = Node::decode(*node)
            && let Ok(Command::Connect(remote)) = Command::parse(data)
            && let Err(error) = self.net.connect(id, remote)
        {
            self.refused = Some(error);
            return Some(request);
        }
        if self.blocks(&request.op) {
            self.waiting.push(request);
            return None;
        }
        Some(request)
    }

    fn cancel(&mut self, _instance: u64, id: u64) {
        let Some(index) = self.waiting.iter().position(|request| request.id == id) else {
            return;
        };
        if let Op::Write { node, .. } = self.waiting.remove(index).op
            && let Ok(Node::Ctrl(id)) = Node::decode(node)
        {
            self.net.cancel_connect(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use fsproto::{Answer, Reply};

    use super::*;
    use crate::net::{MAX_DATAGRAM, MAX_ECHO, PEER_HEADER};

    /// Stub for the Plane 9 libc. The loopback never polls.
    #[unsafe(no_mangle)]
    extern "C" fn __poll(_: *mut std::ffi::c_void, _: usize, _: u64) -> i64 {
        unreachable!()
    }

    #[derive(Default)]
    struct Queue {
        request: Vec<u8>,
        replies: Vec<Reply>,
    }

    impl Channel for Queue {
        type Error = ();
        fn receive(&mut self, buf: &mut [u8]) -> std::result::Result<usize, ()> {
            buf[..self.request.len()].copy_from_slice(&self.request);
            Ok(self.request.len())
        }
        fn send(&mut self, reply: &[u8]) -> std::result::Result<(), ()> {
            self.replies.push(Reply::decode(reply).unwrap());
            Ok(())
        }
    }

    /// A client of a netd with only the loopback.
    struct Client {
        tree: Tree,
        queue: Queue,
        next: u64,
    }

    impl Client {
        fn new() -> Self {
            Client {
                tree: Tree::new(Net::new(0x1234_5678_9abc)),
                queue: Queue::default(),
                next: 0,
            }
        }

        fn step(&mut self) -> Option<Duration> {
            self.tree.step(&mut self.queue).unwrap()
        }

        /// Waits for pending packets, such as delayed acknowledgements.
        fn settle(&mut self) {
            for _ in 0..50 {
                std::thread::sleep(Duration::from_millis(1));
                self.step();
            }
        }

        fn start(&mut self, op: Op) -> u64 {
            let id = self.next;
            self.next += 1;
            let request = Request {
                id,
                instance: 1,
                op,
            };
            self.queue.request = request.encode();
            let mut buf = vec![0; fsp_server::MAX_MESSAGE];
            fsp_server::serve_one(&mut self.queue, &mut self.tree, &mut buf).unwrap();
            self.step();
            id
        }

        fn reply(&mut self, id: u64) -> Option<Result<Answer>> {
            let index = self.queue.replies.iter().position(|r| r.id == id)?;
            Some(self.queue.replies.remove(index).result)
        }

        /// Follows the timers of the stack for up to a second.
        fn wait(&mut self, id: u64) -> Result<Answer> {
            for _ in 0..1000 {
                if let Some(result) = self.reply(id) {
                    return result;
                }
                std::thread::sleep(Duration::from_millis(1));
                self.step();
            }
            panic!("no reply");
        }

        fn call(&mut self, op: Op) -> Result<Answer> {
            let id = self.start(op);
            self.wait(id)
        }

        fn walk(&mut self, path: &str) -> Result<NodeId> {
            let mut node = Node::Root.id();
            for name in path.split('/') {
                let name = name.to_string();
                node = into_node(self.call(Op::Walk { node, name })?);
            }
            Ok(node)
        }

        fn open(&mut self, path: &str) -> Result<NodeId> {
            self.open_as(Owner::default(), path)
        }

        fn open_as(&mut self, owner: Owner, path: &str) -> Result<NodeId> {
            let node = self.walk(path)?;
            self.call(open(node, owner)).map(into_node)
        }

        fn stat(&mut self, path: &str) -> Metadata {
            let node = self.walk(path).unwrap();
            match self.call(Op::Stat { node }) {
                Ok(Answer::Stat(meta)) => meta,
                other => panic!("{other:?}"),
            }
        }

        fn close(&mut self, node: NodeId) {
            self.start(Op::Close { node });
        }

        fn write(&mut self, node: NodeId, data: &[u8]) -> Result<usize> {
            match self.call(write(node, data))? {
                Answer::Written(n) => Ok(n as usize),
                other => panic!("{other:?}"),
            }
        }

        fn events(&mut self, node: NodeId) -> u32 {
            match self.call(Op::Poll { node }) {
                Ok(Answer::Events(events)) => events,
                other => panic!("{other:?}"),
            }
        }

        fn read(&mut self, node: NodeId) -> Result<Vec<u8>> {
            self.call(read(node)).map(into_data)
        }

        fn text(&mut self, node: NodeId) -> String {
            String::from_utf8(self.read(node).unwrap()).unwrap()
        }

        fn value(&mut self, node: NodeId, key: &str) -> String {
            let text = self.text(node);
            crate::device::value(&text, key).unwrap().to_string()
        }

        fn data(&mut self, protocol: &str, ctrl: NodeId) -> NodeId {
            let id = self.value(ctrl, "id");
            self.open(&format!("{protocol}/{id}/data")).unwrap()
        }

        /// Returns the `ctrl` files of both ends of a connection to port 80.
        fn connection(&mut self) -> (NodeId, NodeId) {
            let listener = self.open("tcp/clone").unwrap();
            self.write(listener, b"announce=80").unwrap();
            let id = self.value(listener, "id");
            let node = self.walk(&format!("tcp/{id}/listen")).unwrap();
            let accept = self.start(open(node, Owner::default()));
            assert_eq!(self.reply(accept), None);

            let client = self.open("tcp/clone").unwrap();
            self.write(client, b"connect=127.0.0.1:80").unwrap();
            let server = into_node(self.wait(accept).unwrap());
            self.close(listener);
            (client, server)
        }
    }

    fn open(node: NodeId, owner: Owner) -> Op {
        Op::Open {
            node,
            flags: 3,
            owner,
        }
    }

    fn read(node: NodeId) -> Op {
        Op::Read {
            node,
            offset: 0,
            count: 65536,
        }
    }

    fn write(node: NodeId, data: &[u8]) -> Op {
        Op::Write {
            node,
            offset: 0,
            data: data.to_vec(),
        }
    }

    fn into_node(answer: Answer) -> NodeId {
        match answer {
            Answer::Node(node) => node,
            other => panic!("{other:?}"),
        }
    }

    fn into_data(answer: Answer) -> Vec<u8> {
        match answer {
            Answer::Data(data) => data,
            other => panic!("{other:?}"),
        }
    }

    fn peer(address: [u8; 4], port: u16) -> Vec<u8> {
        let mut header = vec![0; 10];
        header.extend([0xff, 0xff]);
        header.extend(address);
        header.extend(port.to_be_bytes());
        assert_eq!(header.len(), PEER_HEADER);
        header
    }

    #[test]
    fn node_ids_survive_encoding() {
        for node in [
            Node::Root,
            Node::Link(3),
            Node::LinkCtrl(3),
            Node::Dns,
            Node::Name(1 << 40),
            Node::Protocol(Protocol::Udp),
            Node::Clone(Protocol::Icmp),
            Node::Clone(Protocol::Tcp),
            Node::Conversation(7),
            Node::Ctrl(u32::MAX),
            Node::Data(0),
            Node::Listen(7),
        ] {
            assert_eq!(Node::decode(node.id()), Ok(node));
        }
    }

    #[test]
    fn commands() {
        let all = |port| Ok(Command::Announce(None, port));
        assert_eq!(Command::parse(b"announce=80\n"), all(80));
        assert_eq!(Command::parse(b"announce=*:80"), all(80));
        assert_eq!(
            Command::parse(b"announce=127.0.0.1:80"),
            Ok(Command::Announce(Some(Ipv4Addr::LOCALHOST), 80))
        );
        assert_eq!(Command::parse(b"shutdown\n"), Ok(Command::Shutdown));
        for bad in ["", "connect", "connect=host:80", "announce=99999"] {
            let parsed = Command::parse(bad.as_bytes());
            assert_eq!(parsed, Err(FileSystemError::InvalidArgument), "{bad}");
        }
    }

    #[test]
    fn a_stream_goes_both_ways_and_ends() {
        let mut c = Client::new();
        let (client, server) = c.connection();
        assert_eq!(c.value(client, "state"), "established");
        assert_eq!(c.value(client, "remote"), "127.0.0.1:80");
        assert_eq!(c.value(client, "local"), c.value(server, "remote"));

        let (a, b) = (c.data("tcp", client), c.data("tcp", server));
        let pending = c.start(read(b));
        assert_eq!(c.reply(pending), None);
        c.write(a, b"hello").unwrap();
        assert_eq!(into_data(c.wait(pending).unwrap()), b"hello");
        c.write(b, b"world").unwrap();
        assert_eq!(c.read(a).unwrap(), b"world");

        c.write(client, b"shutdown").unwrap();
        assert_eq!(c.read(b).unwrap(), b"");
        assert_eq!(c.write(a, b"x"), Err(FileSystemError::BrokenPipe));
        c.write(b, b"still open").unwrap();
        assert_eq!(c.read(a).unwrap(), b"still open");
    }

    #[test]
    fn a_conversation_belongs_to_whoever_opened_it() {
        let mut c = Client::new();
        let (alice, bob) = (Owner { uid: 1, gid: 10 }, Owner { uid: 2, gid: 20 });
        let listener = c.open_as(alice, "tcp/clone").unwrap();
        c.write(listener, b"announce=80").unwrap();
        let listening = c.value(listener, "id");
        let client = c.open_as(bob, "tcp/clone").unwrap();
        // A failed connect must keep the owner.
        c.write(client, b"connect=127.0.0.1:81").unwrap_err();
        c.write(client, b"connect=127.0.0.1:80").unwrap();
        let server = c.open_as(alice, &format!("tcp/{listening}/listen"));
        let accepted = c.value(server.unwrap(), "id");
        let connected = c.value(client, "id");

        for (id, owner) in [(listening, alice), (accepted, alice), (connected, bob)] {
            for (file, mode) in [("ctrl", 0o600), ("data", 0o600), ("listen", 0o400)] {
                let meta = c.stat(&format!("tcp/{id}/{file}"));
                assert_eq!((meta.owner, meta.perms.to_bits()), (owner, mode), "{file}");
            }
        }
        assert_eq!(c.stat("tcp/clone").perms.to_bits(), 0o666);
    }

    #[test]
    fn a_large_stream_arrives_whole() {
        let mut c = Client::new();
        let (client, server) = c.connection();
        let (a, b) = (c.data("tcp", client), c.data("tcp", server));
        let sent: Vec<u8> = (0..500_000u32).map(|i| (i % 251) as u8).collect();
        let (mut offset, mut received) = (0, Vec::new());
        while received.len() < sent.len() {
            if offset < sent.len() {
                let end = sent.len().min(offset + 60_000);
                offset += c.write(a, &sent[offset..end]).unwrap();
            }
            received.extend(c.read(b).unwrap());
        }
        assert!(received == sent);
    }

    #[test]
    fn a_write_waits_for_room() {
        let mut c = Client::new();
        let (client, server) = c.connection();
        let (a, b) = (c.data("tcp", client), c.data("tcp", server));
        let full = loop {
            let id = c.start(write(a, &[7; 60_000]));
            if c.reply(id).is_none() {
                break id;
            }
        };
        assert_eq!(c.call(Op::Poll { node: a }), Ok(Answer::Events(0)));
        c.read(b).unwrap();
        assert!(c.wait(full).is_ok());
    }

    #[test]
    fn several_clients_connect_at_once() {
        let mut c = Client::new();
        let listener = c.open("tcp/clone").unwrap();
        c.write(listener, b"announce=80").unwrap();
        let id = c.value(listener, "id");
        for _ in 0..10 {
            let client = c.open("tcp/clone").unwrap();
            c.write(client, b"connect=127.0.0.1:80").unwrap();
        }
        let mut peers = std::collections::BTreeSet::new();
        for _ in 0..10 {
            let server = c.open(&format!("tcp/{id}/listen")).unwrap();
            peers.insert(c.value(server, "remote"));
        }
        assert_eq!(peers.len(), 10);
    }

    #[test]
    fn a_refused_connection_can_be_tried_again() {
        let mut c = Client::new();
        let client = c.open("tcp/clone").unwrap();
        let refused = c.write(client, b"connect=127.0.0.1:81");
        assert_eq!(refused, Err(FileSystemError::IoError));
        assert_eq!(c.value(client, "state"), "idle");
        assert_eq!(c.value(client, "error"), "refused");
        c.write(client, b"announce=81").unwrap();
        assert_eq!(c.value(client, "local"), "*:81");
        let again = c.write(client, b"connect=127.0.0.1:81");
        assert_eq!(again, Err(FileSystemError::InvalidArgument));
    }

    #[test]
    fn dialing_does_not_wait() {
        let mut c = Client::new();
        let listener = c.open("tcp/clone").unwrap();
        c.write(listener, b"announce=80").unwrap();
        let listening = c.data("tcp", listener);
        assert_eq!(c.events(listening) & POLL_IN, 0);
        let client = c.open("tcp/clone").unwrap();
        let data = c.data("tcp", client);
        c.write(client, b"dial=127.0.0.1:80").unwrap();
        c.settle();
        assert_eq!(c.value(client, "state"), "established");
        assert_eq!(c.events(data), POLL_OUT);
        assert_eq!(c.events(listening) & POLL_IN, POLL_IN);

        let client = c.open("tcp/clone").unwrap();
        c.write(client, b"dial=127.0.0.1:81").unwrap();
        c.settle();
        assert_eq!(c.value(client, "state"), "idle");
        assert_eq!(c.value(client, "error"), "refused");
    }

    #[test]
    fn a_bound_port_is_kept_for_later() {
        let mut c = Client::new();
        let server = c.open("tcp/clone").unwrap();
        c.write(server, b"bind=127.0.0.1:80").unwrap();
        assert_eq!(c.value(server, "state"), "bound");
        let client = c.open("tcp/clone").unwrap();
        let taken = Err(FileSystemError::AlreadyExists);
        assert_eq!(c.write(client, b"bind=80"), taken);
        assert_eq!(c.write(client, b"announce=80"), taken);
        c.write(client, b"bind=1234").unwrap();
        c.write(server, b"announce=127.0.0.1:80").unwrap();
        c.write(client, b"nodelay=on").unwrap();
        c.write(client, b"connect=127.0.0.1:80").unwrap();
        assert_eq!(c.value(client, "local"), "127.0.0.1:1234");
    }

    #[test]
    fn a_connected_conversation_does_not_connect_again() {
        let mut c = Client::new();
        let (client, _) = c.connection();
        let again = c.write(client, b"connect=127.0.0.1:80");
        assert_eq!(again, Err(FileSystemError::InvalidArgument));
        assert_eq!(c.value(client, "state"), "established");
    }

    #[test]
    fn without_a_route_nothing_connects() {
        let mut c = Client::new();
        for (protocol, to) in [("tcp", ":80"), ("udp", ":80"), ("icmp", "")] {
            let client = c.open(&format!("{protocol}/clone")).unwrap();
            let failed = c.write(client, format!("connect=192.0.2.1{to}").as_bytes());
            assert_eq!(failed, Err(FileSystemError::IoError));
            assert_eq!(c.value(client, "error"), "unreachable");
        }
        let name = c.walk("dns/example.com").unwrap();
        assert_eq!(c.read(name), Err(FileSystemError::IoError));
    }

    #[test]
    fn an_idle_connection_stays_up() {
        let mut c = Client::new();
        let (client, server) = c.connection();
        let (a, b) = (c.data("tcp", client), c.data("tcp", server));
        for _ in 0..3 {
            c.settle();
            c.tree.net.advance(Duration::from_secs(600));
            c.step();
            c.write(a, b"ping").unwrap();
            assert_eq!(c.read(b).unwrap(), b"ping");
        }
    }

    #[test]
    fn a_connection_waiting_to_be_accepted_stays_up() {
        let mut c = Client::new();
        let listener = c.open("tcp/clone").unwrap();
        c.write(listener, b"announce=80").unwrap();
        let id = c.value(listener, "id");
        let client = c.open("tcp/clone").unwrap();
        c.write(client, b"connect=127.0.0.1:80").unwrap();
        c.settle();
        c.tree.net.advance(Duration::from_secs(600));
        c.step();
        let server = c.open(&format!("tcp/{id}/listen")).unwrap();
        assert_eq!(c.value(server, "state"), "established");
    }

    #[test]
    fn the_last_close_ends_a_conversation() {
        let mut c = Client::new();
        let before = c.tree.net.socket_count();
        let (client, server) = c.connection();
        let data = c.data("tcp", client);
        let peer = c.data("tcp", server);
        let id = c.value(client, "id");

        c.close(client);
        assert!(c.walk(&format!("tcp/{id}")).is_ok());
        c.write(data, b"last words").unwrap();
        c.close(data);
        assert!(c.walk(&format!("tcp/{id}")).is_err());
        assert_eq!(c.read(data), Err(FileSystemError::Stale));
        assert_eq!(c.read(peer).unwrap(), b"last words");
        assert_eq!(c.read(peer).unwrap(), b"");

        c.close(peer);
        c.close(server);
        for _ in 0..3 {
            c.step();
            c.tree.net.advance(Duration::from_secs(61));
        }
        c.step();
        assert_eq!(c.tree.net.socket_count(), before);
    }

    #[test]
    fn closing_with_unread_data_resets() {
        let mut c = Client::new();
        let (client, server) = c.connection();
        let data = c.data("tcp", client);
        c.write(data, b"never read").unwrap();
        c.close(server);
        assert_eq!(c.read(data), Err(FileSystemError::IoError));
    }

    #[test]
    fn a_cancelled_read_takes_no_data() {
        let mut c = Client::new();
        let (client, server) = c.connection();
        let (a, b) = (c.data("tcp", client), c.data("tcp", server));
        let abandoned = c.start(read(b));
        c.start(Op::Cancel { id: abandoned });
        c.write(a, b"kept").unwrap();
        assert_eq!(c.reply(abandoned), None);
        assert_eq!(c.read(b).unwrap(), b"kept");
    }

    #[test]
    fn a_port_is_announced_once() {
        let mut c = Client::new();
        for protocol in ["tcp", "udp"] {
            let first = c.open(&format!("{protocol}/clone")).unwrap();
            let second = c.open(&format!("{protocol}/clone")).unwrap();
            c.write(first, b"announce=53").unwrap();
            let taken = c.write(second, b"announce=127.0.0.1:53");
            assert_eq!(taken, Err(FileSystemError::AlreadyExists));
            let foreign = c.write(second, b"announce=192.0.2.1:54");
            assert_eq!(foreign, Err(FileSystemError::InvalidArgument));
            c.write(second, b"announce=0").unwrap();
            assert_ne!(c.value(second, "local"), "*:0");
            c.close(first);
            let third = c.open(&format!("{protocol}/clone")).unwrap();
            c.write(third, b"announce=53").unwrap();
        }
    }

    #[test]
    fn datagrams_name_their_peer_unless_connected() {
        let mut c = Client::new();
        let server = c.open("udp/clone").unwrap();
        c.write(server, b"announce=53").unwrap();
        let client = c.open("udp/clone").unwrap();
        c.write(client, b"connect=127.0.0.1:53").unwrap();
        let (s, a) = (c.data("udp", server), c.data("udp", client));
        let local: SocketAddrV4 = c.value(client, "local").parse().unwrap();

        c.write(a, b"one").unwrap();
        c.write(a, b"two").unwrap();
        let from = peer([127, 0, 0, 1], local.port());
        assert_eq!(c.read(s).unwrap(), [&from[..], b"one"].concat());
        assert_eq!(c.read(s).unwrap(), [&from[..], b"two"].concat());
        c.write(s, &[&from[..], b"reply"].concat()).unwrap();
        assert_eq!(c.read(a).unwrap(), b"reply");

        assert_eq!(c.write(s, b"short"), Err(FileSystemError::InvalidArgument));
        let long = vec![0; MAX_DATAGRAM + 1];
        assert_eq!(c.write(a, &long), Err(FileSystemError::InvalidArgument));
        // More than fits at once, so later ones wait for room.
        for _ in 0..5 {
            assert_eq!(c.write(a, &long[1..]), Ok(MAX_DATAGRAM));
        }
    }

    #[test]
    fn a_connected_socket_hears_only_its_peer() {
        let mut c = Client::new();
        let mut announced = |port: u16| {
            let ctrl = c.open("udp/clone").unwrap();
            let request = format!("announce={port}");
            c.write(ctrl, request.as_bytes()).unwrap();
            (ctrl, c.data("udp", ctrl))
        };
        let (ctrl, data) = announced(1000);
        let (_, friend) = announced(1001);
        let (_, stranger) = announced(1002);
        c.write(ctrl, b"connect=127.0.0.1:1001").unwrap();
        let to = peer([127, 0, 0, 1], 1000);
        c.write(stranger, &[&to[..], b"spam"].concat()).unwrap();
        c.write(friend, &[&to[..], b"hi"].concat()).unwrap();
        assert_eq!(c.read(data).unwrap(), b"hi");
    }

    #[test]
    fn an_echo_is_answered() {
        let mut c = Client::new();
        let ctrl = c.open("icmp/clone").unwrap();
        c.write(ctrl, b"connect=127.0.0.1").unwrap();
        assert_eq!(c.value(ctrl, "state"), "connected");
        assert_eq!(c.value(ctrl, "remote"), "127.0.0.1");
        let data = c.data("icmp", ctrl);
        // The loopback also delivers the request, which must not be read.
        for message in [&b"\0\x01hello"[..], b"\0\x02"] {
            assert_eq!(c.write(data, message), Ok(message.len()));
            assert_eq!(c.read(data).unwrap(), message);
        }
        let pending = c.start(read(data));
        assert_eq!(c.reply(pending), None);
    }

    #[test]
    fn echoes_stay_with_their_conversation() {
        let mut c = Client::new();
        let mut open = || {
            let ctrl = c.open("icmp/clone").unwrap();
            c.write(ctrl, b"connect=127.0.0.1").unwrap();
            c.data("icmp", ctrl)
        };
        let (a, b) = (open(), open());
        c.write(a, b"\0\x01a").unwrap();
        c.write(b, b"\0\x01b").unwrap();
        assert_eq!(c.read(b).unwrap(), b"\0\x01b");
        assert_eq!(c.read(a).unwrap(), b"\0\x01a");
    }

    #[test]
    fn icmp_has_no_ports() {
        let mut c = Client::new();
        let ping = c.open("icmp/clone").unwrap();
        let invalid = Err(FileSystemError::InvalidArgument);
        assert_eq!(c.write(ping, b"connect=127.0.0.1:80"), invalid);
        assert_eq!(c.write(ping, b"announce=80"), invalid);
        for protocol in ["tcp", "udp"] {
            let client = c.open(&format!("{protocol}/clone")).unwrap();
            assert_eq!(c.write(client, b"connect=127.0.0.1"), invalid);
        }
        c.write(ping, b"connect=127.0.0.1").unwrap();
        let data = c.data("icmp", ping);
        assert_eq!(c.write(data, b"x"), invalid);
        let long = vec![0; MAX_ECHO + 3];
        assert_eq!(c.write(data, &long), invalid);
        for _ in 0..3 {
            assert_eq!(c.write(data, &long[1..]), Ok(MAX_ECHO + 2));
            assert_eq!(c.read(data).unwrap().len(), MAX_ECHO + 2);
        }
    }

    #[test]
    fn local_names_need_no_server() {
        let mut c = Client::new();
        let name = c.walk("dns/localhost").unwrap();
        assert_eq!(c.text(name), "127.0.0.1\n");
        let name = c.walk("dns/192.0.2.7").unwrap();
        assert_eq!(c.text(name), "192.0.2.7\n");
        for bad in ["a..b", ".", "spa ce", &"x".repeat(64)] {
            let name = c.walk(&format!("dns/{bad}"));
            assert_eq!(name, Err(FileSystemError::NotFound), "{bad}");
        }
    }

    #[test]
    fn only_so_many_lookups_are_kept() {
        let mut c = Client::new();
        let first = c.walk("dns/localhost").unwrap();
        for _ in 0..100 {
            c.walk("dns/localhost").unwrap();
        }
        assert_eq!(c.read(first), Err(FileSystemError::Stale));
    }

    #[test]
    fn the_loopback_cannot_be_changed() {
        let mut c = Client::new();
        let ctrl = c.open("lo/ctrl").unwrap();
        assert_eq!(c.value(ctrl, "address"), "127.0.0.1/8");
        let refused = c.write(ctrl, b"state=down");
        assert_eq!(refused, Err(FileSystemError::Unsupported));
    }

    #[test]
    fn an_idle_stack_sleeps() {
        let mut c = Client::new();
        let listener = c.open("tcp/clone").unwrap();
        c.write(listener, b"announce=80").unwrap();
        assert_eq!(c.step(), None);
    }
}
