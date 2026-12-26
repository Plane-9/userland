//! The links, and the conversations and lookups that go over them.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::BorrowedFd;
use std::time::{Duration, Instant as Clock};

use fsp_server::{FileSystemError, Owner, Result};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::dns::{self, GetQueryResultError};
use smoltcp::socket::{Socket, icmp, tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{
    DnsQueryType, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint,
};

use crate::link::Link;

const LOOPBACK: usize = 0;
const TCP_BUFFER: usize = 32 * 1024;
const UDP_BUFFER: usize = 64 * 1024;
const UDP_PACKETS: usize = 64;
/// The most an IPv4 packet can carry.
pub const MAX_DATAGRAM: usize = 65507;
/// Address, mapped to IPv6, and big-endian port of the peer.
pub const PEER_HEADER: usize = 18;
/// The big-endian sequence number in front of an echo payload.
const SEQ_HEADER: usize = 2;
const ICMP_HEADER: usize = 8;
const ICMP_BUFFER: usize = 64 * 1024;
const ICMP_PACKETS: usize = 16;
pub const MAX_ECHO: usize = MAX_DATAGRAM;

const MAX_CONVERSATIONS: usize = 256;
const MAX_LOOKUPS: usize = 64;
/// Listening sockets per link, as each accepts a single connection.
const SPARE: usize = 4;
/// Maximum pending connections and spare sockets, per link.
const BACKLOG: usize = 16;
const EPHEMERAL: std::ops::RangeInclusive<u16> = 49152..=65535;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long sent data may stay unacknowledged.
const SEND_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a closed socket may take to finish.
const LINGER: Duration = Duration::from_secs(60);
/// How long an aborted socket may take to send its reset.
const ABORT_LINGER: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    /// Holds a port for a later `connect` or `announce`. TCP only.
    Bound,
    Connecting,
    Connected,
    Announced,
}

/// Why a `connect` failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Failure {
    Refused,
    Timeout,
    Unreachable,
}

impl Failure {
    fn name(self) -> &'static str {
        match self {
            Failure::Refused => "refused",
            Failure::Timeout => "timeout",
            Failure::Unreachable => "unreachable",
        }
    }
}

struct Conversation {
    owner: Owner,
    protocol: Protocol,
    phase: Phase,
    /// Sockets and their links. Only an announced conversation has several.
    sockets: Vec<(usize, SocketHandle)>,
    local: IpListenEndpoint,
    remote: Option<IpEndpoint>,
    /// The next echo reply, received but not read yet.
    reply: Option<Vec<u8>>,
    /// Why the last `connect` failed.
    failure: Option<Failure>,
    /// When to give up on a TCP connection that does not answer.
    deadline: Instant,
    /// Set by `dial`: `poll` finishes the connection.
    dialing: bool,
    /// Small writes are sent at once, without Nagle's algorithm.
    nodelay: bool,
    /// Number of open files. The conversation ends at 0.
    opens: u32,
}

impl Conversation {
    fn new(protocol: Protocol, owner: Owner, opens: u32) -> Self {
        Conversation {
            owner,
            protocol,
            phase: Phase::Idle,
            sockets: Vec::new(),
            local: IpListenEndpoint::default(),
            remote: None,
            reply: None,
            failure: None,
            deadline: Instant::ZERO,
            dialing: false,
            nodelay: false,
            opens,
        }
    }
}

/// A socket still closing after its conversation ended.
struct Closing {
    link: usize,
    socket: SocketHandle,
    deadline: Instant,
}

enum Lookup {
    New(String),
    Asked(usize, dns::QueryHandle),
    Done(Result<Vec<IpAddress>>),
}

pub struct Net {
    links: Vec<Link>,
    conversations: BTreeMap<u32, Conversation>,
    next_conversation: u32,
    closing: Vec<Closing>,
    lookups: BTreeMap<u64, Lookup>,
    next_lookup: u64,
    next_port: u16,
    seed: u64,
    began: Clock,
}

impl Net {
    pub fn new(seed: u64) -> Self {
        let ports = EPHEMERAL.end() - EPHEMERAL.start();
        Net {
            links: vec![Link::loopback(seed)],
            conversations: BTreeMap::new(),
            next_conversation: 0,
            closing: Vec::new(),
            lookups: BTreeMap::new(),
            next_lookup: 0,
            next_port: EPHEMERAL.start() + (seed >> 32) as u16 % ports,
            seed,
            began: Clock::now(),
        }
    }

    pub fn add_ethernet(&mut self, name: &str) -> std::result::Result<(), Box<dyn Error>> {
        let seed = self.seed.wrapping_add(self.links.len() as u64);
        self.links.push(Link::ethernet(name, seed)?);
        Ok(())
    }

    pub fn links(&self) -> &[Link] {
        &self.links
    }

    pub fn link_mut(&mut self, index: usize) -> Option<&mut Link> {
        self.links.get_mut(index)
    }

    pub fn devices(&self) -> impl Iterator<Item = BorrowedFd<'_>> {
        self.links.iter().filter_map(|link| link.device.fd())
    }

    #[cfg(test)]
    pub fn advance(&mut self, by: Duration) {
        self.began -= by;
    }

    #[cfg(test)]
    pub fn socket_count(&self) -> usize {
        self.links.iter().map(|l| l.sockets.iter().count()).sum()
    }

    fn now(&self) -> Instant {
        Instant::from_micros(self.began.elapsed().as_micros() as i64)
    }

    /// Processes packets and timers. Returns when to call it again, or `None` to wait for a packet.
    pub fn poll(&mut self) -> Option<Duration> {
        let now = self.now();
        self.update_timeouts();
        for link in &mut self.links {
            link.poll(now);
        }
        self.finish_dialing();
        self.update_loopback();
        self.tend_listeners();
        let deadline = self.finish_closing(now);
        self.links
            .iter_mut()
            .filter_map(|link| link.next(now))
            .chain(deadline)
            .min()
    }

    fn finish_dialing(&mut self) {
        let dialing = |(&id, c): (&u32, &Conversation)| {
            (c.dialing && c.phase == Phase::Connecting).then_some(id)
        };
        let ids: Vec<u32> = self.conversations.iter().filter_map(dialing).collect();
        for id in ids {
            if !self.connecting(id) {
                // The failure is reported in `ctrl`.
                let _ = self.finish_connect(id);
            }
        }
    }

    /// Gives the loopback the addresses of the other links.
    fn update_loopback(&mut self) {
        let own = self.links[LOOPBACK + 1..]
            .iter()
            .flat_map(|link| link.iface.ip_addrs())
            .map(|cidr| IpCidr::new(cidr.address(), 32));
        let addresses: Vec<_> = [IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8)]
            .into_iter()
            .chain(own)
            .collect();
        let loopback = &mut self.links[LOOPBACK];
        if loopback.iface.ip_addrs() != addresses {
            loopback.set_addresses(addresses);
        }
    }

    /// Only sets a timeout on connections with data in flight, as smoltcp also ends idle ones.
    fn update_timeouts(&mut self) {
        for conversation in self.conversations.values() {
            if conversation.protocol != Protocol::Tcp {
                continue;
            }
            for &(link, handle) in &conversation.sockets {
                let socket = self.links[link].sockets.get_mut::<tcp::Socket>(handle);
                // The handshake has its own timeout.
                if !is_handshaking(socket) && !socket.is_listening() {
                    let waiting = socket.send_queue() > 0;
                    socket.set_timeout(waiting.then_some(SEND_TIMEOUT.into()));
                }
            }
        }
    }

    /// Replaces the listening sockets that turned into connections.
    fn tend_listeners(&mut self) {
        for conversation in self.conversations.values_mut() {
            if (conversation.protocol, conversation.phase) != (Protocol::Tcp, Phase::Announced) {
                continue;
            }
            let links = &mut self.links;
            conversation.sockets.retain(|&(link, handle)| {
                let sockets = &mut links[link].sockets;
                let closed = sockets.get::<tcp::Socket>(handle).state() == tcp::State::Closed;
                if closed {
                    sockets.remove(handle);
                }
                !closed
            });
            for (index, link) in links.iter_mut().enumerate() {
                if !serves(link, conversation.local.addr) {
                    continue;
                }
                let own = conversation.sockets.iter().filter(|(l, _)| *l == index);
                let count = own.clone().count();
                let spare = own
                    .filter(|(_, h)| link.sockets.get::<tcp::Socket>(*h).is_listening())
                    .count();
                for _ in 0..SPARE
                    .saturating_sub(spare)
                    .min(BACKLOG.saturating_sub(count))
                {
                    let mut socket = tcp_socket();
                    // Fails only for port 0, which `announce` replaces.
                    if socket.listen(conversation.local).is_ok() {
                        let handle = link.sockets.add(socket);
                        conversation.sockets.push((index, handle));
                    }
                }
            }
        }
    }

    /// Removes the closed sockets that are done. Returns when to look again.
    fn finish_closing(&mut self, now: Instant) -> Option<Duration> {
        let links = &mut self.links;
        self.closing.retain_mut(|closing| {
            let sockets = &mut links[closing.link].sockets;
            let late = now >= closing.deadline;
            let done = match sockets.iter_mut().find(|(h, _)| *h == closing.socket) {
                Some((_, Socket::Tcp(socket))) if socket.state() == tcp::State::Closed => {
                    // The peer is cleared once the reset is sent.
                    late || socket.remote_endpoint().is_none()
                }
                Some((_, Socket::Tcp(socket))) => {
                    if late {
                        socket.abort();
                        closing.deadline = now + ABORT_LINGER.into();
                    }
                    false
                }
                Some((_, Socket::Udp(socket))) => late || socket.send_queue() == 0,
                _ => true,
            };
            if done {
                sockets.remove(closing.socket);
            }
            !done
        });
        let deadline = self.closing.iter().map(|closing| closing.deadline).min()?;
        Some(if deadline > now {
            (deadline - now).into()
        } else {
            Duration::ZERO
        })
    }

    pub fn conversations(&self, protocol: Protocol) -> impl Iterator<Item = u32> {
        self.conversations
            .iter()
            .filter(move |(_, c)| c.protocol == protocol)
            .map(|(&id, _)| id)
    }

    pub fn protocol(&self, id: u32) -> Result<Protocol> {
        Ok(self.conversation(id)?.protocol)
    }

    pub fn owner(&self, id: u32) -> Result<Owner> {
        Ok(self.conversation(id)?.owner)
    }

    fn conversation(&self, id: u32) -> Result<&Conversation> {
        self.conversations.get(&id).ok_or(FileSystemError::Stale)
    }

    fn conversation_mut(&mut self, id: u32) -> Result<&mut Conversation> {
        self.conversations
            .get_mut(&id)
            .ok_or(FileSystemError::Stale)
    }

    /// Creates a conversation for `owner`, with one open file.
    pub fn begin(&mut self, protocol: Protocol, owner: Owner) -> Result<u32> {
        if self.conversations.len() >= MAX_CONVERSATIONS {
            return Err(FileSystemError::NoSpace);
        }
        let id = self.next_conversation;
        self.next_conversation = id.checked_add(1).ok_or(FileSystemError::NoSpace)?;
        self.conversations
            .insert(id, Conversation::new(protocol, owner, 1));
        Ok(id)
    }

    pub fn open(&mut self, id: u32) -> Result<()> {
        self.conversation_mut(id)?.opens += 1;
        Ok(())
    }

    /// Ends the conversation if this was its last open file.
    pub fn close(&mut self, id: u32) {
        let Ok(conversation) = self.conversation_mut(id) else {
            return;
        };
        conversation.opens = conversation.opens.saturating_sub(1);
        if conversation.opens == 0
            && let Some(conversation) = self.conversations.remove(&id)
        {
            self.close_sockets(&conversation);
        }
    }

    fn close_sockets(&mut self, conversation: &Conversation) {
        let now = self.now();
        for &(link, socket) in &conversation.sockets {
            let sockets = &mut self.links[link].sockets;
            if conversation.protocol == Protocol::Tcp {
                let tcp = sockets.get_mut::<tcp::Socket>(socket);
                // Unread data needs a reset, so the peer knows it was lost.
                if conversation.phase == Phase::Connected && tcp.recv_queue() == 0 {
                    tcp.close();
                } else {
                    tcp.abort();
                }
                tcp.set_timeout(None);
            }
            self.closing.push(Closing {
                link,
                socket,
                deadline: now + LINGER.into(),
            });
        }
    }

    /// Returns the link that reaches `address`, and the address to use on it.
    fn route(&self, address: Ipv4Addr) -> Result<(usize, IpAddress)> {
        let to = IpAddress::Ipv4(address);
        if self.links[LOOPBACK].iface.has_ip_addr(to) {
            return Ok((LOOPBACK, to));
        }
        if address.is_loopback() || address.is_unspecified() {
            return Err(FileSystemError::InvalidArgument);
        }
        let usable = || {
            let links = self.links.iter().enumerate().skip(LOOPBACK + 1);
            links.filter(|(_, link)| link.up && !link.iface.ip_addrs().is_empty())
        };
        let near = usable()
            .flat_map(|(i, link)| link.iface.ip_addrs().iter().map(move |cidr| (i, cidr)))
            .filter(|(_, cidr)| cidr.contains_addr(&to))
            .max_by_key(|(_, cidr)| cidr.prefix_len())
            .map(|(i, _)| i);
        let far = || {
            usable()
                .find(|(_, link)| address.is_broadcast() || link.gateway.is_some())
                .map(|(i, _)| i)
        };
        let link = near.or_else(far).ok_or(FileSystemError::IoError)?;
        let from = self.links[link].iface.get_source_address(&to);
        Ok((link, from.ok_or(FileSystemError::IoError)?))
    }

    fn port_in_use(&self, protocol: Protocol, port: u16) -> bool {
        self.links
            .iter()
            .flat_map(|link| link.sockets.iter())
            .any(|(_, socket)| match (protocol, socket) {
                (Protocol::Tcp, Socket::Tcp(socket)) => {
                    socket.listen_endpoint().port == port
                        || socket.local_endpoint().is_some_and(|e| e.port == port)
                }
                (Protocol::Udp, Socket::Udp(socket)) => socket.endpoint().port == port,
                _ => false,
            })
            || self
                .conversations
                .values()
                .any(|c| (c.protocol, c.phase, c.local.port) == (protocol, Phase::Bound, port))
    }

    /// Returns a free port, or a free echo identifier for ICMP.
    fn ephemeral_port(&mut self, protocol: Protocol) -> Result<u16> {
        for _ in EPHEMERAL {
            let port = self.next_port;
            self.next_port = match port == *EPHEMERAL.end() {
                true => *EPHEMERAL.start(),
                false => port + 1,
            };
            let taken = match protocol {
                Protocol::Icmp => self
                    .conversations
                    .values()
                    .any(|c| c.protocol == protocol && c.local.port == port),
                _ => self.port_in_use(protocol, port),
            };
            if !taken {
                return Ok(port);
            }
        }
        Err(FileSystemError::NoSpace)
    }

    /// Starts connecting `id`. TCP is still in progress while `connecting` returns true.
    pub fn connect(&mut self, id: u32, remote: SocketAddrV4) -> Result<()> {
        let conversation = self.conversation(id)?;
        let (protocol, phase) = (conversation.protocol, conversation.phase);
        // Only ICMP has no ports.
        if (remote.port() == 0) != (protocol == Protocol::Icmp) {
            return Err(FileSystemError::InvalidArgument);
        }
        let route = self.route(*remote.ip());
        self.conversation_mut(id)?.failure = match route {
            Err(FileSystemError::IoError) => Some(Failure::Unreachable),
            _ => None,
        };
        let (link, from) = route?;
        let endpoint = IpEndpoint::from(remote);
        let now = self.now();
        self.links[link].discover(*remote.ip(), now);

        let mut port = None;
        match (protocol, phase) {
            // It keeps its port, but now only receives from this peer.
            (Protocol::Udp, Phase::Announced) => {
                let conversation = self.conversation_mut(id)?;
                if !conversation.sockets.iter().any(|(l, _)| *l == link) {
                    return Err(FileSystemError::InvalidArgument);
                }
                conversation.remote = Some(endpoint);
                conversation.phase = Phase::Connected;
                return Ok(());
            }
            (_, Phase::Idle) => {}
            (_, Phase::Bound) => {
                let local = self.conversation(id)?.local;
                if local.addr.is_some_and(|address| address != from) {
                    return Err(FileSystemError::InvalidArgument);
                }
                port = Some(local.port);
            }
            _ => return Err(FileSystemError::InvalidArgument),
        }

        let local = IpListenEndpoint {
            addr: Some(from),
            port: match port {
                Some(port) => port,
                None => self.ephemeral_port(protocol)?,
            },
        };
        let nodelay = self.conversation(id)?.nodelay;
        let target = &mut self.links[link];
        let (handle, phase) = match protocol {
            Protocol::Tcp => {
                let mut socket = tcp_socket();
                socket.set_timeout(Some(CONNECT_TIMEOUT.into()));
                socket.set_nagle_enabled(!nodelay);
                socket
                    .connect(target.iface.context(), endpoint, local)
                    .map_err(|_| FileSystemError::InvalidArgument)?;
                (target.sockets.add(socket), Phase::Connecting)
            }
            Protocol::Udp => {
                let socket = udp_socket(local)?;
                (target.sockets.add(socket), Phase::Connected)
            }
            Protocol::Icmp => {
                let socket = icmp_socket(local.port)?;
                (target.sockets.add(socket), Phase::Connected)
            }
        };
        let conversation = self.conversation_mut(id)?;
        conversation.sockets = vec![(link, handle)];
        conversation.local = local;
        conversation.remote = Some(endpoint);
        conversation.phase = phase;
        conversation.deadline = now + CONNECT_TIMEOUT.into();
        Ok(())
    }

    /// Like `connect`, but `poll` finishes it.
    pub fn dial(&mut self, id: u32, remote: SocketAddrV4) -> Result<()> {
        self.connect(id, remote)?;
        self.conversation_mut(id)?.dialing = true;
        Ok(())
    }

    pub fn set_nodelay(&mut self, id: u32, nodelay: bool) -> Result<()> {
        let conversation = self
            .conversations
            .get_mut(&id)
            .ok_or(FileSystemError::Stale)?;
        if conversation.protocol != Protocol::Tcp {
            return Err(FileSystemError::InvalidArgument);
        }
        conversation.nodelay = nodelay;
        for &(link, handle) in &conversation.sockets {
            let socket = self.links[link].sockets.get_mut::<tcp::Socket>(handle);
            socket.set_nagle_enabled(!nodelay);
        }
        Ok(())
    }

    fn tcp(&self, conversation: &Conversation) -> Option<&tcp::Socket<'static>> {
        let &(link, handle) = conversation.sockets.first()?;
        Some(self.links[link].sockets.get(handle))
    }

    /// Returns whether `connect` is still waiting for the peer.
    pub fn connecting(&self, id: u32) -> bool {
        self.conversation(id).is_ok_and(|conversation| {
            conversation.phase == Phase::Connecting
                && self.tcp(conversation).is_some_and(is_handshaking)
        })
    }

    /// Returns the result of `connect`. After a failure the conversation can be reused.
    pub fn finish_connect(&mut self, id: u32) -> Result<()> {
        let conversation = self.conversation(id)?;
        match conversation.phase {
            Phase::Connected => return Ok(()),
            Phase::Connecting => {}
            _ => return Err(FileSystemError::InvalidArgument),
        }
        let connected = self
            .tcp(conversation)
            .is_some_and(|socket| socket.state() != tcp::State::Closed);
        if connected {
            self.conversation_mut(id)?.phase = Phase::Connected;
            return Ok(());
        }
        let failure = match self.now() >= conversation.deadline {
            true => Failure::Timeout,
            false => Failure::Refused,
        };
        self.cancel_connect(id);
        self.conversation_mut(id)?.failure = Some(failure);
        Err(FileSystemError::IoError)
    }

    pub fn cancel_connect(&mut self, id: u32) {
        let Some(conversation) = self.conversations.get_mut(&id) else {
            return;
        };
        if conversation.phase != Phase::Connecting {
            return;
        }
        let idle = Conversation {
            nodelay: conversation.nodelay,
            ..Conversation::new(
                conversation.protocol,
                conversation.owner,
                conversation.opens,
            )
        };
        let old = std::mem::replace(conversation, idle);
        self.close_sockets(&old);
    }

    /// Reserves `port` for a later `connect` or `announce`.
    pub fn bind(&mut self, id: u32, address: Option<Ipv4Addr>, port: u16) -> Result<()> {
        let conversation = self.conversation(id)?;
        if (conversation.protocol, conversation.phase) != (Protocol::Tcp, Phase::Idle) {
            return Err(FileSystemError::InvalidArgument);
        }
        let local = self.claim(id, address, port)?;
        let conversation = self.conversation_mut(id)?;
        conversation.local = local;
        conversation.phase = Phase::Bound;
        Ok(())
    }

    /// Returns the endpoint for `port`, or for a free one if it is 0.
    fn claim(&mut self, id: u32, address: Option<Ipv4Addr>, port: u16) -> Result<IpListenEndpoint> {
        let address = address.filter(|a| !a.is_unspecified()).map(IpAddress::Ipv4);
        let protocol = self.protocol(id)?;
        if protocol == Protocol::Icmp || !self.links.iter().any(|l| serves(l, address)) {
            return Err(FileSystemError::InvalidArgument);
        }
        let taken = self.conversations.iter().any(|(&other_id, other)| {
            other_id != id
                && other.protocol == protocol
                && other.local.port == port
                && (protocol == Protocol::Udp
                    || matches!(other.phase, Phase::Announced | Phase::Bound))
                && (address.is_none() || other.local.addr.is_none() || other.local.addr == address)
        });
        if port != 0 && taken {
            return Err(FileSystemError::AlreadyExists);
        }
        let port = match port {
            0 => self.ephemeral_port(protocol)?,
            _ => port,
        };
        Ok(IpListenEndpoint {
            addr: address,
            port,
        })
    }

    /// Takes `port` on `address`, or on every link. Port 0 picks a free one.
    pub fn announce(&mut self, id: u32, address: Option<Ipv4Addr>, port: u16) -> Result<()> {
        let conversation = self.conversation(id)?;
        let protocol = conversation.protocol;
        if !matches!(conversation.phase, Phase::Idle | Phase::Bound) {
            return Err(FileSystemError::InvalidArgument);
        }
        let local = self.claim(id, address, port)?;

        let mut sockets = Vec::new();
        if protocol == Protocol::Udp {
            for (index, link) in self.links.iter_mut().enumerate() {
                if serves(link, local.addr) {
                    sockets.push((index, link.sockets.add(udp_socket(local)?)));
                }
            }
        }
        let conversation = self.conversation_mut(id)?;
        conversation.local = local;
        conversation.sockets = sockets;
        conversation.phase = Phase::Announced;
        self.tend_listeners();
        Ok(())
    }

    fn acceptable(&self, id: u32) -> Option<usize> {
        let conversation = self.conversation(id).ok()?;
        conversation.sockets.iter().position(|&(link, handle)| {
            let socket = self.links[link].sockets.get::<tcp::Socket>(handle);
            matches!(
                socket.state(),
                tcp::State::Established | tcp::State::CloseWait
            )
        })
    }

    /// Returns whether `accept` would block.
    pub fn accept_blocks(&self, id: u32) -> bool {
        self.conversation(id).is_ok_and(|conversation| {
            conversation.protocol == Protocol::Tcp
                && conversation.phase == Phase::Announced
                && self.acceptable(id).is_none()
        })
    }

    /// Accepts the next connection to `id` as a new conversation of `owner`.
    pub fn accept(&mut self, id: u32, owner: Owner) -> Result<u32> {
        let listener = self.conversation(id)?;
        if (listener.protocol, listener.phase) != (Protocol::Tcp, Phase::Announced) {
            return Err(FileSystemError::InvalidArgument);
        }
        let index = self.acceptable(id).ok_or(FileSystemError::WouldBlock)?;
        let new = self.begin(Protocol::Tcp, owner)?;
        let (link, handle) = self.conversation_mut(id)?.sockets.remove(index);
        let socket = self.links[link].sockets.get::<tcp::Socket>(handle);
        let (local, remote) = (socket.local_endpoint(), socket.remote_endpoint());
        let accepted = self.conversation_mut(new)?;
        accepted.phase = Phase::Connected;
        accepted.sockets = vec![(link, handle)];
        accepted.local = local.map(Into::into).unwrap_or_default();
        accepted.remote = remote;
        Ok(new)
    }

    /// Tells the peer that no more data follows.
    pub fn shutdown(&mut self, id: u32) -> Result<()> {
        let conversation = self.conversation(id)?;
        if (conversation.protocol, conversation.phase) != (Protocol::Tcp, Phase::Connected) {
            return Err(FileSystemError::InvalidArgument);
        }
        let (link, handle) = conversation.sockets[0];
        self.links[link]
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .close();
        Ok(())
    }

    /// Returns whether `read` would block.
    pub fn read_blocks(&mut self, id: u32) -> bool {
        let Some(conversation) = self.conversations.get(&id) else {
            return false;
        };
        match (conversation.protocol, conversation.phase) {
            (Protocol::Tcp, Phase::Connected) => self
                .tcp(conversation)
                .is_some_and(|socket| !socket.can_recv() && socket.may_recv()),
            (Protocol::Udp, Phase::Connected | Phase::Announced) => {
                self.datagram_socket(id).is_none()
            }
            (Protocol::Icmp, Phase::Connected) => !self.has_reply(id),
            _ => false,
        }
    }

    /// Returns the socket with the next datagram, dropping those from other peers.
    fn datagram_socket(&mut self, id: u32) -> Option<(usize, SocketHandle)> {
        let conversation = self.conversations.get(&id)?;
        for &(link, handle) in &conversation.sockets {
            let socket = self.links[link].sockets.get_mut::<udp::Socket>(handle);
            while let Ok((_, from)) = socket.peek() {
                if conversation.remote.is_none_or(|peer| peer == from.endpoint) {
                    return Some((link, handle));
                }
                let _ = socket.recv();
            }
        }
        None
    }

    /// Returns whether there is an echo reply from the peer, dropping anything else.
    fn has_reply(&mut self, id: u32) -> bool {
        let Some(conversation) = self.conversations.get_mut(&id) else {
            return false;
        };
        let (Some(&(link, handle)), Some(peer)) =
            (conversation.sockets.first(), conversation.remote)
        else {
            return false;
        };
        let socket = self.links[link].sockets.get_mut::<icmp::Socket>(handle);
        while conversation.reply.is_none()
            && let Ok((message, from)) = socket.recv()
        {
            if from == peer.addr
                && let Some((seq, payload)) = echo_reply(message)
            {
                conversation.reply = Some([&seq.to_be_bytes()[..], payload].concat());
            }
        }
        conversation.reply.is_some()
    }

    /// Reads from the stream, or one datagram truncated to `count`.
    pub fn read(&mut self, id: u32, count: usize) -> Result<Vec<u8>> {
        let conversation = self.conversation(id)?;
        let connected = conversation.phase == Phase::Connected;
        if count == 0 {
            return Ok(Vec::new());
        }
        match (conversation.protocol, conversation.phase) {
            (Protocol::Tcp, Phase::Connected) => {
                let (link, handle) = conversation.sockets[0];
                let socket = self.links[link].sockets.get_mut::<tcp::Socket>(handle);
                let mut data = vec![0; count.min(socket.recv_queue())];
                match socket.recv_slice(&mut data) {
                    Ok(n) => data.truncate(n),
                    Err(tcp::RecvError::Finished) => data.clear(),
                    Err(tcp::RecvError::InvalidState) => return Err(FileSystemError::IoError),
                }
                Ok(data)
            }
            (Protocol::Udp, Phase::Connected | Phase::Announced) => {
                let (link, handle) = self
                    .datagram_socket(id)
                    .ok_or(FileSystemError::WouldBlock)?;
                let socket = self.links[link].sockets.get_mut::<udp::Socket>(handle);
                let (payload, from) = socket.recv().map_err(|_| FileSystemError::WouldBlock)?;
                let mut data = Vec::with_capacity(PEER_HEADER + payload.len());
                if !connected {
                    let IpAddress::Ipv4(address) = from.endpoint.addr;
                    data.extend(address.to_ipv6_mapped().octets());
                    data.extend(from.endpoint.port.to_be_bytes());
                }
                data.extend(payload);
                data.truncate(count);
                Ok(data)
            }
            (Protocol::Icmp, Phase::Connected) => {
                self.has_reply(id);
                let reply = self.conversation_mut(id)?.reply.take();
                let mut data = reply.ok_or(FileSystemError::WouldBlock)?;
                data.truncate(count);
                Ok(data)
            }
            _ => Err(FileSystemError::InvalidArgument),
        }
    }

    /// Returns the peer and the payload of a datagram.
    fn destination<'d>(&self, id: u32, data: &'d [u8]) -> Result<(IpEndpoint, &'d [u8])> {
        let conversation = self.conversation(id)?;
        let (peer, payload) = match (conversation.phase, conversation.remote) {
            (Phase::Connected, Some(peer)) => (peer, data),
            (Phase::Announced, _) => {
                let (header, payload) = data
                    .split_first_chunk::<PEER_HEADER>()
                    .ok_or(FileSystemError::InvalidArgument)?;
                (parse_peer(header)?, payload)
            }
            _ => return Err(FileSystemError::InvalidArgument),
        };
        match payload.len() {
            ..=MAX_DATAGRAM => Ok((peer, payload)),
            _ => Err(FileSystemError::InvalidArgument),
        }
    }

    fn sender(&self, id: u32, peer: IpEndpoint) -> Result<(usize, SocketHandle)> {
        let IpAddress::Ipv4(address) = peer.addr;
        let (link, _) = self.route(address)?;
        let sockets = &self.conversation(id)?.sockets;
        let socket = sockets.iter().find(|(l, _)| *l == link);
        socket.copied().ok_or(FileSystemError::IoError)
    }

    /// Returns whether `write` would block.
    pub fn write_blocks(&self, id: u32, data: &[u8]) -> bool {
        let Ok(conversation) = self.conversation(id) else {
            return false;
        };
        match (conversation.protocol, conversation.phase) {
            (Protocol::Tcp, Phase::Connected) => self
                .tcp(conversation)
                .is_some_and(|socket| !socket.can_send() && socket.may_send()),
            (Protocol::Udp, _) => self
                .destination(id, data)
                .and_then(|(peer, payload)| Ok((self.sender(id, peer)?, payload.len())))
                .is_ok_and(|((link, handle), len)| {
                    let socket = self.links[link].sockets.get::<udp::Socket>(handle);
                    let room = socket.payload_send_capacity() - socket.send_queue();
                    // Twice, since a datagram cannot wrap around the buffer.
                    socket.send_queue() > 0 && (!socket.can_send() || room < 2 * len)
                }),
            (Protocol::Icmp, Phase::Connected) => {
                let (link, handle) = conversation.sockets[0];
                let socket = self.links[link].sockets.get::<icmp::Socket>(handle);
                let room = socket.payload_send_capacity() - socket.send_queue();
                let len = ICMP_HEADER + data.len().saturating_sub(SEQ_HEADER);
                socket.send_queue() > 0 && (!socket.can_send() || room < 2 * len)
            }
            _ => false,
        }
    }

    /// Returns whether even a small `write` would block.
    pub fn is_full(&self, id: u32) -> bool {
        let Ok(conversation) = self.conversation(id) else {
            return false;
        };
        match conversation.protocol {
            Protocol::Tcp => self.write_blocks(id, &[]),
            Protocol::Udp => conversation.sockets.iter().any(|&(link, handle)| {
                let socket = self.links[link].sockets.get::<udp::Socket>(handle);
                !socket.can_send()
            }),
            Protocol::Icmp => conversation.sockets.iter().any(|&(link, handle)| {
                let socket = self.links[link].sockets.get::<icmp::Socket>(handle);
                !socket.can_send()
            }),
        }
    }

    pub fn write(&mut self, id: u32, data: &[u8]) -> Result<usize> {
        let conversation = self.conversation(id)?;
        match (conversation.protocol, conversation.phase) {
            (Protocol::Tcp, Phase::Connected) => {
                let (link, handle) = conversation.sockets[0];
                let socket = self.links[link].sockets.get_mut::<tcp::Socket>(handle);
                socket
                    .send_slice(data)
                    .map_err(|_| FileSystemError::BrokenPipe)
            }
            (Protocol::Udp, _) => {
                let (peer, payload) = self.destination(id, data)?;
                let (link, handle) = self.sender(id, peer)?;
                let IpAddress::Ipv4(address) = peer.addr;
                let now = self.now();
                let link = &mut self.links[link];
                link.discover(address, now);
                link.sockets
                    .get_mut::<udp::Socket>(handle)
                    .send_slice(payload, peer)
                    .map_err(|error| match error {
                        udp::SendError::Unaddressable => FileSystemError::InvalidArgument,
                        udp::SendError::BufferFull => FileSystemError::NoSpace,
                    })?;
                Ok(data.len())
            }
            (Protocol::Icmp, Phase::Connected) => self.send_echo(id, data),
            _ => Err(FileSystemError::InvalidArgument),
        }
    }

    /// Sends an echo request with the sequence number and payload in `data`.
    fn send_echo(&mut self, id: u32, data: &[u8]) -> Result<usize> {
        let conversation = self.conversation(id)?;
        let (link, handle) = conversation.sockets[0];
        let ident = conversation.local.port;
        let peer = conversation
            .remote
            .ok_or(FileSystemError::InvalidArgument)?
            .addr;
        let (seq, payload) = data
            .split_first_chunk::<SEQ_HEADER>()
            .filter(|(_, payload)| payload.len() <= MAX_ECHO)
            .ok_or(FileSystemError::InvalidArgument)?;
        let request = Icmpv4Repr::EchoRequest {
            ident,
            seq_no: u16::from_be_bytes(*seq),
            data: payload,
        };
        let mut message = vec![0; request.buffer_len()];
        request.emit(
            &mut Icmpv4Packet::new_unchecked(&mut message[..]),
            &Default::default(),
        );
        let IpAddress::Ipv4(address) = peer;
        let now = self.now();
        let link = &mut self.links[link];
        link.discover(address, now);
        link.sockets
            .get_mut::<icmp::Socket>(handle)
            .send_slice(&message, peer)
            .map_err(|error| match error {
                icmp::SendError::Unaddressable => FileSystemError::InvalidArgument,
                icmp::SendError::BufferFull => FileSystemError::NoSpace,
            })?;
        Ok(data.len())
    }

    /// Returns the contents of the `ctrl` file.
    pub fn text(&self, id: u32) -> Result<String> {
        let conversation = self.conversation(id)?;
        let state = match (conversation.protocol, conversation.phase) {
            (_, Phase::Idle) => "idle".to_string(),
            (_, Phase::Bound) => "bound".to_string(),
            (_, Phase::Announced) => "announced".to_string(),
            (Protocol::Udp | Protocol::Icmp, _) => "connected".to_string(),
            (Protocol::Tcp, _) => self
                .tcp(conversation)
                .map(|socket| socket.state().to_string().to_lowercase())
                .unwrap_or_default(),
        };
        let local = conversation.local;
        let local = match (local.addr, local.port) {
            (_, 0) => String::new(),
            (Some(address), port) => format!("{address}:{port}"),
            (None, port) => format!("*:{port}"),
        };
        let remote = conversation.remote.map(|remote| remote.to_string());
        let mut remote = remote.unwrap_or_default();
        let mut local = local;
        // Without ports there are only the addresses.
        if conversation.protocol == Protocol::Icmp {
            let address = |a: Option<IpAddress>| a.map(|a| a.to_string()).unwrap_or_default();
            local = address(conversation.local.addr);
            remote = address(conversation.remote.map(|remote| remote.addr));
        }
        let error = conversation.failure.map(Failure::name).unwrap_or_default();
        Ok(format!(
            "id={id}\nstate={state}\nlocal={local}\nremote={remote}\nerror={error}\n"
        ))
    }

    /// Creates a lookup of `name`, started by `lookup_blocks`.
    pub fn look_up(&mut self, name: &str) -> u64 {
        // Lookups are never closed, so drop the oldest.
        if self.lookups.len() >= MAX_LOOKUPS
            && let Some((_, Lookup::Asked(link, query))) = self.lookups.pop_first()
        {
            self.dns(link).cancel_query(query);
        }
        let id = self.next_lookup;
        self.next_lookup += 1;
        self.lookups.insert(id, Lookup::New(name.to_string()));
        id
    }

    fn dns(&mut self, link: usize) -> &mut dns::Socket<'static> {
        let link = &mut self.links[link];
        link.sockets.get_mut(link.dns)
    }

    /// Returns whether the lookup is still waiting for an answer.
    pub fn lookup_blocks(&mut self, id: u64) -> bool {
        let next = match self.lookups.get(&id) {
            None | Some(Lookup::Done(_)) => return false,
            Some(Lookup::New(name)) => {
                let name = name.clone();
                self.ask(&name)
            }
            Some(&Lookup::Asked(link, query)) => match self.dns(link).get_query_result(query) {
                Err(GetQueryResultError::Pending) => return true,
                Err(GetQueryResultError::Failed) => Lookup::Done(Err(FileSystemError::NotFound)),
                Ok(addresses) => Lookup::Done(Ok(addresses.to_vec())),
            },
        };
        let blocks = matches!(next, Lookup::Asked(..));
        self.lookups.insert(id, next);
        blocks
    }

    fn ask(&mut self, name: &str) -> Lookup {
        if name.eq_ignore_ascii_case("localhost") {
            return Lookup::Done(Ok(vec![IpAddress::v4(127, 0, 0, 1)]));
        }
        if let Ok(address) = name.parse::<Ipv4Addr>() {
            return Lookup::Done(Ok(vec![IpAddress::Ipv4(address)]));
        }
        let mut links = self.links.iter_mut().enumerate();
        let Some((index, link)) = links.find(|(_, link)| {
            link.up && !link.servers().is_empty() && !link.iface.ip_addrs().is_empty()
        }) else {
            return Lookup::Done(Err(FileSystemError::IoError));
        };
        let socket = link.sockets.get_mut::<dns::Socket>(link.dns);
        match socket.start_query(link.iface.context(), name, DnsQueryType::A) {
            Ok(query) => Lookup::Asked(index, query),
            Err(_) => Lookup::Done(Err(FileSystemError::InvalidArgument)),
        }
    }

    /// Returns the addresses of a finished lookup, one per line.
    pub fn lookup_text(&self, id: u64) -> Result<String> {
        match self.lookups.get(&id) {
            None => Err(FileSystemError::Stale),
            Some(Lookup::Done(Ok(addresses))) => {
                Ok(addresses.iter().map(|a| format!("{a}\n")).collect())
            }
            Some(Lookup::Done(Err(error))) => Err(*error),
            Some(_) => Err(FileSystemError::WouldBlock),
        }
    }
}

fn is_handshaking(socket: &tcp::Socket) -> bool {
    matches!(
        socket.state(),
        tcp::State::SynSent | tcp::State::SynReceived
    )
}

/// Returns whether `link` has `address`. `None` matches every link.
fn serves(link: &Link, address: Option<IpAddress>) -> bool {
    address.is_none_or(|address| link.iface.has_ip_addr(address))
}

fn parse_peer(header: &[u8; PEER_HEADER]) -> Result<IpEndpoint> {
    let [address @ .., high, low] = *header;
    let address = std::net::Ipv6Addr::from(address)
        .to_ipv4_mapped()
        .ok_or(FileSystemError::InvalidArgument)?;
    let port = u16::from_be_bytes([high, low]);
    Ok(IpEndpoint::new(address.into(), port))
}

/// Returns the sequence number and payload, if `message` is an echo reply.
fn echo_reply(message: &[u8]) -> Option<(u16, &[u8])> {
    let packet = Icmpv4Packet::new_checked(message).ok()?;
    match Icmpv4Repr::parse(&packet, &Default::default()).ok()? {
        Icmpv4Repr::EchoReply { seq_no, data, .. } => Some((seq_no, data)),
        _ => None,
    }
}

fn icmp_socket(ident: u16) -> Result<icmp::Socket<'static>> {
    let buffer = |size| {
        let packets = vec![icmp::PacketMetadata::EMPTY; ICMP_PACKETS];
        icmp::PacketBuffer::new(packets, vec![0; size])
    };
    // The loopback also delivers the request here, before the reply.
    let mut socket = icmp::Socket::new(buffer(2 * ICMP_BUFFER), buffer(ICMP_BUFFER));
    socket
        .bind(icmp::Endpoint::Ident(ident))
        .map_err(|_| FileSystemError::InvalidArgument)?;
    Ok(socket)
}

fn tcp_socket() -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![0; TCP_BUFFER]);
    let mut socket = tcp::Socket::new(buffer(), buffer());
    // Also ends unfinished handshakes of listening sockets.
    socket.set_timeout(Some(CONNECT_TIMEOUT.into()));
    socket
}

fn udp_socket(local: IpListenEndpoint) -> Result<udp::Socket<'static>> {
    let buffer = || {
        udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; UDP_PACKETS],
            vec![0; UDP_BUFFER],
        )
    };
    let mut socket = udp::Socket::new(buffer(), buffer());
    socket
        .bind(local)
        .map_err(|_| FileSystemError::InvalidArgument)?;
    Ok(socket)
}
