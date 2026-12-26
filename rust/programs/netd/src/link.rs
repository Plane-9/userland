//! One interface with its addresses and sockets.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::Ipv4Addr;
use std::time::Duration;

use fsp_server::{FileSystemError, Result};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{dhcpv4, dns};
use smoltcp::time::Instant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol,
    EthernetRepr, HardwareAddress, IpAddress, IpCidr, Ipv4Cidr,
};

use crate::device::{self, Device};

const MAX_SERVERS: usize = 4;
/// Maximum polls in a row while the loopback keeps receiving.
const ROUNDS: usize = 64;
/// How long smoltcp remembers a neighbour.
const NEIGHBOR_LIFETIME: Duration = Duration::from_secs(60);
const MAX_NEIGHBORS: usize = 64;

pub struct Link {
    pub name: String,
    pub iface: Interface,
    pub sockets: SocketSet<'static>,
    pub dns: SocketHandle,
    pub up: bool,
    pub gateway: Option<Ipv4Addr>,
    pub device: Device,
    /// `None` if the addresses are set by hand.
    dhcp: Option<SocketHandle>,
    leased_servers: Vec<IpAddress>,
    /// Set by hand, used instead of the leased ones.
    chosen_servers: Vec<IpAddress>,
    /// When each neighbour was last asked for.
    asked: BTreeMap<Ipv4Addr, Instant>,
}

/// Changes requested by a write to `ctrl`.
#[derive(Debug, Default, PartialEq)]
pub struct Changes {
    up: Option<bool>,
    dhcp: Option<bool>,
    address: Option<Option<Ipv4Cidr>>,
    gateway: Option<Option<Ipv4Addr>>,
    dns: Option<Vec<IpAddress>>,
}

impl Changes {
    pub fn parse(text: &str) -> Option<Self> {
        let mut changes = Changes::default();
        for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
            let (key, value) = line.split_once('=')?;
            match (key, value) {
                ("state", "up") => changes.up = Some(true),
                ("state", "down") => changes.up = Some(false),
                ("config", "dhcp") => changes.dhcp = Some(true),
                ("config", "static") => changes.dhcp = Some(false),
                ("address", "") => changes.address = Some(None),
                ("address", value) => changes.address = Some(Some(parse_cidr(value)?)),
                ("gateway", "") => changes.gateway = Some(None),
                ("gateway", value) => {
                    let gateway = value.parse().ok().filter(is_unicast)?;
                    changes.gateway = Some(Some(gateway));
                }
                ("dns", value) => {
                    let servers = value
                        .split_whitespace()
                        .map(|s| s.parse().ok().filter(is_unicast).map(IpAddress::Ipv4))
                        .collect::<Option<Vec<_>>>()?;
                    changes.dns = Some(servers).filter(|s| s.len() <= MAX_SERVERS);
                    changes.dns.as_ref()?;
                }
                _ => return None,
            }
        }
        let by_hand = changes.address.is_some() || changes.gateway.is_some();
        (!(changes.dhcp == Some(true) && by_hand)).then_some(changes)
    }
}

fn is_unicast(address: &Ipv4Addr) -> bool {
    IpAddress::Ipv4(*address).is_unicast()
}

fn parse_cidr(text: &str) -> Option<Ipv4Cidr> {
    let (address, prefix) = text.split_once('/')?;
    let address = address.parse().ok().filter(is_unicast)?;
    let prefix = prefix.parse().ok().filter(|&prefix| prefix <= 32)?;
    Some(Ipv4Cidr::new(address, prefix))
}

impl Link {
    pub fn loopback(seed: u64) -> Self {
        let mut link = Link::new("lo", HardwareAddress::Ip, Device::loopback(), seed);
        link.set_addresses([IpCidr::new(IpAddress::v4(127, 0, 0, 1), 8)]);
        link
    }

    /// Enables `/dev/<name>` and configures it by DHCP.
    pub fn ethernet(name: &str, seed: u64) -> std::result::Result<Self, Box<dyn Error>> {
        let ctrl = device::read_ctrl(name)?;
        let mac = device::value(&ctrl, "mac")
            .and_then(parse_mac)
            .ok_or("bad MAC address")?;
        let mtu = device::value(&ctrl, "mtu")
            .and_then(|mtu| mtu.parse().ok())
            .ok_or("bad MTU")?;
        device::write_ctrl(name, "state=up")?;
        let device = Device::ethernet(name, mtu)?;
        let mut link = Link::new(name, HardwareAddress::Ethernet(mac), device, seed);
        link.set_dhcp(true);
        Ok(link)
    }

    fn new(name: &str, address: HardwareAddress, mut device: Device, seed: u64) -> Self {
        let mut config = Config::new(address);
        config.random_seed = seed;
        let iface = Interface::new(config, &mut device, Instant::ZERO);
        let mut sockets = SocketSet::new(Vec::new());
        let dns = sockets.add(dns::Socket::new(&[], Vec::new()));
        Link {
            name: name.to_string(),
            iface,
            sockets,
            dns,
            up: true,
            gateway: None,
            device,
            dhcp: None,
            leased_servers: Vec::new(),
            chosen_servers: Vec::new(),
            asked: BTreeMap::new(),
        }
    }

    pub fn is_loopback(&self) -> bool {
        self.device.fd().is_none()
    }

    pub fn poll(&mut self, now: Instant) {
        if !self.up {
            return;
        }
        for _ in 0..ROUNDS {
            if let Err(error) = self.device.fill() {
                eprintln!("netd: {}: {error}", self.name);
            }
            self.iface.poll(now, &mut self.device, &mut self.sockets);
            self.take_lease(now);
            if !self.device.has_received() {
                break;
            }
        }
    }

    /// Returns how long until the next `poll`, or `None` to wait for a packet.
    pub fn next(&mut self, now: Instant) -> Option<Duration> {
        if !self.up {
            return None;
        }
        if self.device.has_received() {
            return Some(Duration::ZERO);
        }
        self.iface.poll_delay(now, &self.sockets).map(Into::into)
    }

    /// Asks for the hardware address of the next hop to `to`,
    /// as smoltcp only asks for one per second.
    pub fn discover(&mut self, to: Ipv4Addr, now: Instant) {
        if self.is_loopback() {
            return;
        }
        let HardwareAddress::Ethernet(mac) = self.iface.hardware_addr() else {
            return;
        };
        let near = |cidr: &IpCidr| cidr.contains_addr(&IpAddress::Ipv4(to));
        let next_hop = match self.iface.ip_addrs().iter().any(near) {
            true => Some(to),
            false => self.gateway,
        };
        let Some(next_hop) = next_hop.filter(|_| is_unicast(&to)) else {
            return;
        };
        let Some(IpAddress::Ipv4(from)) = self.iface.get_source_address(&next_hop.into()) else {
            return;
        };
        self.asked
            .retain(|_, at| now < *at + NEIGHBOR_LIFETIME.into());
        if self.asked.contains_key(&next_hop) || self.asked.len() >= MAX_NEIGHBORS {
            return;
        }
        self.asked.insert(next_hop, now);
        self.device.transmit_frame(arp_request(mac, from, next_hop));
    }

    fn take_lease(&mut self, now: Instant) {
        let Some(handle) = self.dhcp else {
            return;
        };
        let lease = match self.sockets.get_mut::<dhcpv4::Socket>(handle).poll() {
            None => return,
            Some(dhcpv4::Event::Deconfigured) => None,
            Some(dhcpv4::Event::Configured(config)) => {
                let servers: Vec<_> = config.dns_servers.iter().copied().collect();
                Some((config.address, config.router, servers))
            }
        };
        match lease {
            Some((address, router, servers)) => {
                self.set_addresses([IpCidr::Ipv4(address)]);
                self.set_gateway(router);
                self.leased_servers = servers.into_iter().map(IpAddress::Ipv4).collect();
                self.update_servers();
                if let Some(router) = router {
                    self.discover(router, now);
                }
            }
            None => self.forget_addresses(),
        }
    }

    pub fn apply(&mut self, changes: Changes) -> Result<()> {
        if self.is_loopback() {
            return Err(FileSystemError::Unsupported);
        }
        let dhcp = match (changes.dhcp, changes.address) {
            (Some(dhcp), _) => dhcp,
            (None, Some(_)) => false,
            (None, None) => self.dhcp.is_some(),
        };
        if dhcp && changes.gateway.is_some() {
            return Err(FileSystemError::InvalidArgument);
        }

        if let Some(up) = changes.up
            && up != self.up
        {
            let state = if up { "state=up" } else { "state=down" };
            device::write_ctrl(&self.name, state).map_err(|_| FileSystemError::IoError)?;
            self.up = up;
            if self.dhcp.is_some() {
                // The network may change while the link is down.
                self.set_dhcp(false);
                self.set_dhcp(true);
            }
        }
        if dhcp != self.dhcp.is_some() {
            self.set_dhcp(dhcp);
        }
        if let Some(address) = changes.address {
            self.set_addresses(address.map(IpCidr::Ipv4));
        }
        if let Some(gateway) = changes.gateway {
            self.set_gateway(gateway);
        }
        if let Some(servers) = changes.dns {
            self.chosen_servers = servers;
            self.update_servers();
        }
        Ok(())
    }

    fn set_dhcp(&mut self, on: bool) {
        if let Some(handle) = self.dhcp.take() {
            self.sockets.remove(handle);
        }
        self.forget_addresses();
        if on {
            self.dhcp = Some(self.sockets.add(dhcpv4::Socket::new()));
        }
    }

    fn forget_addresses(&mut self) {
        self.set_addresses([]);
        self.set_gateway(None);
        self.leased_servers.clear();
        self.update_servers();
    }

    /// Sets the addresses, ignoring those beyond the limit of smoltcp.
    pub fn set_addresses(&mut self, addresses: impl IntoIterator<Item = IpCidr>) {
        // smoltcp forgets its neighbours too.
        self.asked.clear();
        self.iface.update_ip_addrs(|current| {
            current.clear();
            for address in addresses {
                if current.push(address).is_err() {
                    break;
                }
            }
        });
    }

    fn set_gateway(&mut self, gateway: Option<Ipv4Addr>) {
        self.gateway = gateway;
        let routes = self.iface.routes_mut();
        routes.remove_default_ipv4_route();
        if let Some(gateway) = gateway {
            // Fails only if the table is full, and this is its only route.
            let _ = routes.add_default_ipv4_route(gateway);
        }
    }

    pub fn servers(&self) -> &[IpAddress] {
        match self.chosen_servers.is_empty() {
            true => &self.leased_servers,
            false => &self.chosen_servers,
        }
    }

    fn update_servers(&mut self) {
        let servers = self.servers().to_vec();
        self.sockets
            .get_mut::<dns::Socket>(self.dns)
            .update_servers(&servers);
    }

    /// Returns the contents of the `ctrl` file.
    pub fn text(&self) -> String {
        let list = |items: Vec<String>| items.join(" ");
        let mut text = String::new();
        let mut add = |key: &str, value: &str| text.push_str(&format!("{key}={value}\n"));
        if !self.is_loopback() {
            let ctrl = device::read_ctrl(&self.name).unwrap_or_default();
            for key in ["mac", "mtu", "link"] {
                add(key, device::value(&ctrl, key).unwrap_or_default());
            }
        }
        add("state", if self.up { "up" } else { "down" });
        let config = if self.dhcp.is_some() {
            "dhcp"
        } else {
            "static"
        };
        add("config", config);
        let addresses = self.iface.ip_addrs().iter().map(IpCidr::to_string);
        add("address", &list(addresses.collect()));
        let gateway = self.gateway.map(|gateway| gateway.to_string());
        add("gateway", &gateway.unwrap_or_default());
        let servers = self.servers().iter().map(IpAddress::to_string);
        add("dns", &list(servers.collect()));
        text
    }
}

fn arp_request(mac: EthernetAddress, from: Ipv4Addr, to: Ipv4Addr) -> Vec<u8> {
    let ethernet = EthernetRepr {
        src_addr: mac,
        dst_addr: EthernetAddress::BROADCAST,
        ethertype: EthernetProtocol::Arp,
    };
    let arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: mac,
        source_protocol_addr: from,
        target_hardware_addr: EthernetAddress::BROADCAST,
        target_protocol_addr: to,
    };
    let mut bytes = vec![0; ethernet.buffer_len() + arp.buffer_len()];
    let mut frame = EthernetFrame::new_unchecked(&mut bytes);
    ethernet.emit(&mut frame);
    arp.emit(&mut ArpPacket::new_unchecked(frame.payload_mut()));
    bytes
}

fn parse_mac(text: &str) -> Option<EthernetAddress> {
    let bytes = text
        .split(':')
        .map(|byte| u8::from_str_radix(byte, 16).ok())
        .collect::<Option<Vec<_>>>()?;
    let mac = EthernetAddress(bytes.try_into().ok()?);
    mac.is_unicast().then_some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_are_all_valid_or_refused() {
        let changes = Changes::parse("address=10.0.0.2/24\ngateway=10.0.0.1\ndns=1.1.1.1 8.8.8.8");
        let changes = changes.unwrap();
        assert_eq!(
            changes.address,
            Some(Some(Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 2), 24)))
        );
        assert_eq!(changes.dns.unwrap().len(), 2);
        assert_eq!(Changes::parse("gateway=").unwrap().gateway, Some(None));

        for bad in [
            "address=10.0.0.2",
            "address=10.0.0.2/33",
            "address=224.0.0.1/4",
            "gateway=0.0.0.0",
            "dns=nowhere",
            "dns=1.1.1.1 1.1.1.2 1.1.1.3 1.1.1.4 1.1.1.5",
            "config=dhcp\naddress=10.0.0.2/24",
            "state=up\ncolour=red",
            "up",
        ] {
            assert_eq!(Changes::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_arp_request_asks_everyone_for_the_neighbour() {
        let mac = EthernetAddress([0x52, 0x54, 0, 0x12, 0x34, 0x56]);
        let (from, to) = (Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::new(10, 0, 0, 1));
        let bytes = arp_request(mac, from, to);
        let frame = EthernetFrame::new_checked(&bytes).unwrap();
        assert_eq!(frame.dst_addr(), EthernetAddress::BROADCAST);
        assert_eq!(frame.src_addr(), mac);
        assert_eq!(frame.ethertype(), EthernetProtocol::Arp);
        let packet = ArpPacket::new_checked(frame.payload()).unwrap();
        let ArpRepr::EthernetIpv4 {
            operation,
            source_protocol_addr,
            target_protocol_addr,
            ..
        } = ArpRepr::parse(&packet).unwrap()
        else {
            unreachable!()
        };
        assert_eq!(operation, ArpOperation::Request);
        assert_eq!((source_protocol_addr, target_protocol_addr), (from, to));
    }

    #[test]
    fn mac_addresses() {
        assert_eq!(
            parse_mac("52:54:00:12:34:56"),
            Some(EthernetAddress([0x52, 0x54, 0, 0x12, 0x34, 0x56]))
        );
        assert_eq!(parse_mac("52:54:00:12:34"), None);
        assert_eq!(parse_mac("ff:ff:ff:ff:ff:ff"), None);
    }
}
