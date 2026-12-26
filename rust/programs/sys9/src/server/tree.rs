//! The files of the FSP:
//!
//! ```text
//! /ctrl             required=<names>                   write: reload
//! /<service>/ctrl   name=, status=, description=, ...  write: start, stop, restart
//! ```

use std::sync::mpsc::Sender;

use fsp_server::{
    DirEntry, FileSystemError, Metadata, NodeData, NodeId, NodeKind, Owner, Permissions, Result,
    Server, StatChanges,
};

use crate::service::Restart;
use crate::supervisor::{Shared, State, lock, status_name};

pub const MOUNT: &str = "/etc/sys9";
const CTRL: &str = "ctrl";
const ENTRIES_PER_REPLY: usize = 64;

/// A command written to a `ctrl` file.
pub enum Request {
    Start(String),
    Stop(String),
    Restart(String),
    Reload,
}

pub fn valid_name(name: &str) -> bool {
    !matches!(name, "" | "." | ".." | CTRL) && !name.contains(['/', '\0', '\n'])
}

#[derive(Clone, Copy)]
enum Node {
    Root,
    RootCtrl,
    Service(usize),
    ServiceCtrl(usize),
}

impl Node {
    fn id(self) -> NodeId {
        NodeId(match self {
            Node::Root => 0,
            Node::RootCtrl => 1,
            Node::Service(i) => 2 + 2 * i as u64,
            Node::ServiceCtrl(i) => 3 + 2 * i as u64,
        })
    }

    fn kind(self) -> NodeKind {
        match self {
            Node::Root | Node::Service(_) => NodeKind::Directory,
            Node::RootCtrl | Node::ServiceCtrl(_) => NodeKind::File,
        }
    }
}

pub struct Tree {
    state: Shared,
    requests: Sender<Request>,
}

impl Tree {
    pub fn new(state: Shared, requests: Sender<Request>) -> Self {
        Tree { state, requests }
    }

    fn node(&self, id: NodeId) -> Result<Node> {
        let node = match id.0 {
            0 => Node::Root,
            1 => Node::RootCtrl,
            n => {
                let index = usize::try_from((n - 2) / 2).map_err(|_| FileSystemError::Stale)?;
                if index >= lock(&self.state).names.len() {
                    return Err(FileSystemError::Stale);
                }
                match n % 2 {
                    0 => Node::Service(index),
                    _ => Node::ServiceCtrl(index),
                }
            }
        };
        Ok(node)
    }

    fn children(&self, dir: Node) -> Result<Vec<(String, Node)>> {
        match dir {
            Node::Root => {
                let state = lock(&self.state);
                let services = state.names.iter().enumerate();
                Ok([(CTRL.to_string(), Node::RootCtrl)]
                    .into_iter()
                    .chain(services.map(|(i, name)| (name.clone(), Node::Service(i))))
                    .collect())
            }
            Node::Service(i) => Ok(vec![(CTRL.to_string(), Node::ServiceCtrl(i))]),
            _ => Err(FileSystemError::NotADirectory),
        }
    }

    fn metadata(&self, node: Node) -> Result<Metadata> {
        let (kind, mode) = match node.kind() {
            NodeKind::Directory => (NodeData::Directory, 0o555),
            _ => {
                let size = Some(text(&lock(&self.state), node)?.len() as u64);
                (NodeData::File { size }, 0o644)
            }
        };
        Ok(Metadata {
            kind,
            perms: Permissions::from_octal(mode),
            owner: Owner { uid: 0, gid: 0 },
            modified: None,
            generation: 0,
        })
    }

    fn request(&self, node: Node, command: &str) -> Result<Request> {
        match node {
            Node::RootCtrl if command == "reload" => Ok(Request::Reload),
            Node::ServiceCtrl(i) => {
                let name = lock(&self.state).names[i].clone();
                match command {
                    "start" => Ok(Request::Start(name)),
                    "stop" => Ok(Request::Stop(name)),
                    "restart" => Ok(Request::Restart(name)),
                    _ => Err(FileSystemError::InvalidArgument),
                }
            }
            Node::RootCtrl => Err(FileSystemError::InvalidArgument),
            _ => Err(FileSystemError::IsADirectory),
        }
    }
}

/// Returns the contents of a `ctrl` file, one `key=value` per line.
fn text(state: &State, node: Node) -> Result<String> {
    let pairs = match node {
        Node::RootCtrl => vec![("required", state.required.join(" "))],
        Node::ServiceCtrl(i) => {
            let name = &state.names[i];
            let (Ok(service), Ok(status)) = (state.graph.service(name), state.graph.status(name))
            else {
                return Err(FileSystemError::Stale);
            };
            let restart = match service.restart {
                Restart::Never => "never",
                Restart::Always => "always",
            };
            let env: Vec<_> = service
                .env
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            vec![
                ("name", service.name.clone()),
                ("status", status_name(status).into()),
                ("description", service.description.clone()),
                ("command", service.command.clone()),
                ("args", service.args.join(" ")),
                ("env", env.join(" ")),
                ("cwd", service.cwd.clone().unwrap_or_default()),
                ("restart", restart.into()),
                ("requires", service.requires.join(" ")),
                ("after", service.after.join(" ")),
            ]
        }
        _ => return Err(FileSystemError::IsADirectory),
    };
    Ok(pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={}\n", value.replace('\n', " ")))
        .collect())
}

impl Server for Tree {
    /// Every attachment sees the same services.
    fn attach(&mut self, _args: &str) -> Result<u64> {
        Ok(1)
    }

    fn root(&mut self, _instance: u64) -> Result<NodeId> {
        Ok(Node::Root.id())
    }

    fn walk(&mut self, _instance: u64, node: NodeId, name: &str) -> Result<NodeId> {
        self.children(self.node(node)?)?
            .into_iter()
            .find_map(|(child, node)| (child == name).then_some(node.id()))
            .ok_or(FileSystemError::NotFound)
    }

    fn stat(&mut self, _instance: u64, node: NodeId) -> Result<Metadata> {
        self.metadata(self.node(node)?)
    }

    fn read(&mut self, _instance: u64, node: NodeId, offset: u64, count: usize) -> Result<Vec<u8>> {
        let node = self.node(node)?;
        let text = text(&lock(&self.state), node)?.into_bytes();
        let start = usize::try_from(offset).map_or(text.len(), |o| o.min(text.len()));
        let end = text.len().min(start.saturating_add(count));
        Ok(text[start..end].to_vec())
    }

    fn write(&mut self, _instance: u64, node: NodeId, _offset: u64, data: &[u8]) -> Result<usize> {
        let command = std::str::from_utf8(data).map_err(|_| FileSystemError::InvalidData)?;
        let request = self.request(self.node(node)?, command.trim())?;
        self.requests
            .send(request)
            .map_err(|_| FileSystemError::IoError)?;
        Ok(data.len())
    }

    /// Accepts the truncation of shell redirects.
    fn set_stat(&mut self, _instance: u64, node: NodeId, _changes: &StatChanges) -> Result<()> {
        match self.node(node)?.kind() {
            NodeKind::File => Ok(()),
            _ => Err(FileSystemError::Unsupported),
        }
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
}
