use std::collections::BTreeMap;
use std::fmt;

use crate::service::Service;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Stopped,
    Starting,
    Running,
    Dead,
    Failed,
    DependencyFailed,
}

impl Status {
    fn is_failed(self) -> bool {
        matches!(
            self,
            Status::Dead | Status::Failed | Status::DependencyFailed
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Unknown(String),
    Duplicate(String),
    MissingDependency { service: String, dependency: String },
    Cycle(Vec<String>),
    NotStartable(String),
    NotStarting(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unknown(name) => write!(f, "unknown service: {name}"),
            Error::Duplicate(name) => write!(f, "service defined twice: {name}"),
            Error::MissingDependency {
                service,
                dependency,
            } => write!(f, "{service} requires unknown service {dependency}"),
            Error::Cycle(names) => write!(f, "dependency cycle: {}", names.join(" -> ")),
            Error::NotStartable(name) => write!(f, "{name} cannot be started now"),
            Error::NotStarting(name) => write!(f, "{name} is not starting"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy)]
struct NodeId(usize);

#[derive(Debug)]
struct Node {
    service: Service,
    status: Status,
    requires: Vec<NodeId>,
    after: Vec<NodeId>,
}

#[derive(Debug)]
pub struct Graph {
    nodes: Vec<Node>,
    ids: BTreeMap<String, NodeId>,
    /// Dependencies come before their dependents.
    order: Vec<NodeId>,
}

impl Graph {
    pub fn new(services: Vec<Service>) -> Result<Self, Error> {
        let mut graph = Graph {
            nodes: Vec::new(),
            ids: BTreeMap::new(),
            order: Vec::new(),
        };
        for service in services {
            graph.push(service)?;
        }
        graph.link()?;
        Ok(graph)
    }

    /// Adds a stopped service. On error the graph is left as it was.
    pub fn insert(&mut self, service: Service) -> Result<(), Error> {
        let name = service.name.clone();
        self.push(service)?;
        if let Err(error) = self.link() {
            self.nodes.pop();
            self.ids.remove(&name);
            self.link()?;
            return Err(error);
        }
        self.propagate();
        Ok(())
    }

    pub fn service(&self, name: &str) -> Result<&Service, Error> {
        Ok(&self.node(self.id(name)?).service)
    }

    /// Returns every service, sorted by name.
    pub fn services(&self) -> impl Iterator<Item = &Service> {
        self.ids.values().map(|&id| &self.node(id).service)
    }

    pub fn status(&self, name: &str) -> Result<Status, Error> {
        Ok(self.node(self.id(name)?).status)
    }

    /// Returns the services that can start now, dependencies first.
    pub fn startable(&self) -> impl Iterator<Item = &Service> {
        self.order
            .iter()
            .map(|&id| self.node(id))
            .filter(|node| self.can_start(node))
            .map(|node| &node.service)
    }

    /// Records that `name` is being started.
    pub fn start(&mut self, name: &str) -> Result<(), Error> {
        let id = self.id(name)?;
        if !self.can_start(self.node(id)) {
            return Err(Error::NotStartable(name.into()));
        }
        self.nodes[id.0].status = Status::Starting;
        self.propagate();
        Ok(())
    }

    pub fn started(&mut self, name: &str) -> Result<(), Error> {
        let id = self.id(name)?;
        if self.node(id).status != Status::Starting {
            return Err(Error::NotStarting(name.into()));
        }
        self.nodes[id.0].status = Status::Running;
        Ok(())
    }

    pub fn failed(&mut self, name: &str) -> Result<(), Error> {
        let id = self.id(name)?;
        if self.node(id).status != Status::Starting {
            return Err(Error::NotStarting(name.into()));
        }
        self.nodes[id.0].status = Status::Failed;
        self.propagate();
        Ok(())
    }

    /// Records that `name` died. Returns the dependents that were starting or running, whose
    /// processes the caller may want to stop.
    pub fn kill(&mut self, name: &str) -> Result<Vec<String>, Error> {
        let id = self.id(name)?;
        self.nodes[id.0].status = Status::Dead;
        Ok(self.propagate())
    }

    /// Records that `name` was stopped on purpose. Returns the dependents still starting or
    /// running, in the order to stop them.
    pub fn stopped(&mut self, name: &str) -> Result<Vec<String>, Error> {
        let id = self.id(name)?;
        self.nodes[id.0].status = Status::Stopped;
        self.propagate();
        Ok(self.active_dependents(id))
    }

    /// Returns the active dependents of `id`, each before what it requires.
    fn active_dependents(&self, id: NodeId) -> Vec<String> {
        let mut depends = vec![false; self.nodes.len()];
        depends[id.0] = true;
        let mut active = Vec::new();
        for &next in &self.order {
            let node = self.node(next);
            if node.requires.iter().any(|dep| depends[dep.0]) {
                depends[next.0] = true;
                if matches!(node.status, Status::Starting | Status::Running) {
                    active.push(node.service.name.clone());
                }
            }
        }
        active.reverse();
        active
    }

    fn id(&self, name: &str) -> Result<NodeId, Error> {
        self.ids
            .get(name)
            .copied()
            .ok_or_else(|| Error::Unknown(name.into()))
    }

    fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id.0]
    }

    fn can_start(&self, node: &Node) -> bool {
        matches!(node.status, Status::Stopped | Status::Dead | Status::Failed)
            && node
                .requires
                .iter()
                .all(|&id| self.node(id).status == Status::Running)
            && node
                .after
                .iter()
                .all(|&id| !matches!(self.node(id).status, Status::Stopped | Status::Starting))
    }

    fn push(&mut self, service: Service) -> Result<(), Error> {
        if self.ids.contains_key(&service.name) {
            return Err(Error::Duplicate(service.name));
        }
        self.ids
            .insert(service.name.clone(), NodeId(self.nodes.len()));
        self.nodes.push(Node {
            service,
            status: Status::Stopped,
            requires: Vec::new(),
            after: Vec::new(),
        });
        Ok(())
    }

    /// Rebuilds the edges and the order from the names in the services.
    fn link(&mut self) -> Result<(), Error> {
        for index in 0..self.nodes.len() {
            let service = &self.nodes[index].service;
            let requires = service
                .requires
                .iter()
                .map(|name| {
                    self.id(name).map_err(|_| Error::MissingDependency {
                        service: service.name.clone(),
                        dependency: name.clone(),
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            // Unknown services in `after` are ignored.
            let after = service
                .after
                .iter()
                .filter_map(|name| self.ids.get(name).copied())
                .collect();
            self.nodes[index].requires = requires;
            self.nodes[index].after = after;
        }

        let mut order = Vec::with_capacity(self.nodes.len());
        let mut done = vec![false; self.nodes.len()];
        let mut path = Vec::new();
        for index in 0..self.nodes.len() {
            self.visit(NodeId(index), &mut done, &mut path, &mut order)?;
        }
        self.order = order;
        Ok(())
    }

    /// Depth-first topological sort. `path` holds the nodes being visited, to find cycles.
    fn visit(
        &self,
        id: NodeId,
        done: &mut [bool],
        path: &mut Vec<usize>,
        order: &mut Vec<NodeId>,
    ) -> Result<(), Error> {
        if done[id.0] {
            return Ok(());
        }
        if let Some(start) = path.iter().position(|&index| index == id.0) {
            let cycle = path[start..].iter().chain([&id.0]);
            let names = cycle.map(|&i| self.nodes[i].service.name.clone());
            return Err(Error::Cycle(names.collect()));
        }
        path.push(id.0);
        let node = self.node(id);
        for &next in node.requires.iter().chain(&node.after) {
            self.visit(next, done, path, order)?;
        }
        path.pop();
        done[id.0] = true;
        order.push(id);
        Ok(())
    }

    /// Updates `DependencyFailed` everywhere. Returns the active services that just failed.
    fn propagate(&mut self) -> Vec<String> {
        let mut interrupted = Vec::new();
        for i in 0..self.order.len() {
            let id = self.order[i];
            let node = self.node(id);
            let failed = node
                .requires
                .iter()
                .any(|&dep| self.node(dep).status.is_failed());
            let status = match node.status {
                Status::Dead | Status::Failed => node.status,
                _ if failed => Status::DependencyFailed,
                Status::DependencyFailed => Status::Stopped,
                status => status,
            };
            if status == Status::DependencyFailed
                && matches!(node.status, Status::Starting | Status::Running)
            {
                interrupted.push(node.service.name.clone());
            }
            self.nodes[id.0].status = status;
        }
        interrupted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(name: &str, requires: &[&str], after: &[&str]) -> Service {
        let list = |names: &[&str]| names.iter().map(|n| n.to_string()).collect();
        Service {
            name: name.into(),
            description: String::new(),
            command: String::new(),
            args: Vec::new(),
            env: BTreeMap::new(),
            cwd: None,
            restart: Default::default(),
            requires: list(requires),
            after: list(after),
        }
    }

    fn startable(graph: &Graph) -> Vec<&str> {
        graph.startable().map(|s| s.name.as_str()).collect()
    }

    fn run(graph: &mut Graph, name: &str) {
        graph.start(name).unwrap();
        graph.started(name).unwrap();
    }

    /// c requires b, which requires a. They are given in reverse order.
    fn chain() -> Graph {
        Graph::new(vec![
            service("c", &["b"], &[]),
            service("b", &["a"], &[]),
            service("a", &[], &[]),
        ])
        .unwrap()
    }

    #[test]
    fn dependencies_start_first() {
        let mut graph = chain();
        assert_eq!(startable(&graph), ["a"]);
        graph.start("a").unwrap();
        assert!(startable(&graph).is_empty());
        graph.started("a").unwrap();
        assert_eq!(startable(&graph), ["b"]);
        assert_eq!(graph.start("c"), Err(Error::NotStartable("c".into())));
    }

    #[test]
    fn death_reaches_every_dependent_and_is_undone_by_a_restart() {
        let mut graph = chain();
        for name in ["a", "b", "c"] {
            run(&mut graph, name);
        }
        assert_eq!(graph.kill("a").unwrap(), ["b", "c"]);
        assert_eq!(graph.status("a"), Ok(Status::Dead));
        assert_eq!(graph.status("c"), Ok(Status::DependencyFailed));
        assert_eq!(startable(&graph), ["a"]);

        run(&mut graph, "a");
        assert_eq!(graph.status("c"), Ok(Status::Stopped));
        assert_eq!(startable(&graph), ["b"]);
    }

    #[test]
    fn stopping_is_not_a_failure() {
        let mut graph = chain();
        for name in ["a", "b", "c"] {
            run(&mut graph, name);
        }
        assert_eq!(graph.stopped("a").unwrap(), ["c", "b"]);
        assert_eq!(graph.status("a"), Ok(Status::Stopped));
        assert_eq!(graph.status("b"), Ok(Status::Running));
        assert_eq!(startable(&graph), ["a"]);
    }

    #[test]
    fn stopping_a_dead_service_clears_the_failure() {
        let mut graph = chain();
        run(&mut graph, "a");
        graph.kill("a").unwrap();
        assert!(graph.stopped("a").unwrap().is_empty());
        assert_eq!(graph.status("c"), Ok(Status::Stopped));
    }

    #[test]
    fn a_failed_start_blocks_dependents_until_retried() {
        let mut graph = chain();
        assert_eq!(graph.failed("a"), Err(Error::NotStarting("a".into())));
        graph.start("a").unwrap();
        graph.failed("a").unwrap();
        assert_eq!(graph.status("a"), Ok(Status::Failed));
        assert_eq!(graph.status("c"), Ok(Status::DependencyFailed));
        assert_eq!(startable(&graph), ["a"]);
        run(&mut graph, "a");
        assert_eq!(graph.status("c"), Ok(Status::Stopped));
    }

    #[test]
    fn after_orders_without_depending() {
        let mut graph = Graph::new(vec![
            service("log", &[], &[]),
            service("web", &[], &["log", "absent"]),
        ])
        .unwrap();
        assert_eq!(startable(&graph), ["log"]);
        assert!(graph.kill("log").unwrap().is_empty());
        assert_eq!(graph.status("web"), Ok(Status::Stopped));
        assert_eq!(startable(&graph), ["log", "web"]);
    }

    #[test]
    fn insert_links_the_new_service() {
        let mut graph = Graph::new(vec![service("web", &[], &["log"])]).unwrap();
        graph.insert(service("log", &[], &[])).unwrap();
        assert_eq!(startable(&graph), ["log"]);

        graph.kill("log").unwrap();
        graph.insert(service("audit", &["log"], &[])).unwrap();
        assert_eq!(graph.status("audit"), Ok(Status::DependencyFailed));
    }

    #[test]
    fn rejected_insert_changes_nothing() {
        let mut graph = Graph::new(vec![service("a", &[], &["b"])]).unwrap();
        assert!(matches!(
            graph.insert(service("b", &["a"], &[])),
            Err(Error::Cycle(_))
        ));
        assert_eq!(graph.status("b"), Err(Error::Unknown("b".into())));
        assert_eq!(startable(&graph), ["a"]);
    }

    #[test]
    fn rejects_bad_input() {
        let new = |services| Graph::new(services).unwrap_err();
        assert!(matches!(
            new(vec![service("a", &["x"], &[])]),
            Error::MissingDependency { .. }
        ));
        assert_eq!(
            new(vec![service("a", &[], &[]), service("a", &[], &[])]),
            Error::Duplicate("a".into())
        );
        assert!(matches!(
            new(vec![service("a", &["a"], &[])]),
            Error::Cycle(_)
        ));
    }
}
