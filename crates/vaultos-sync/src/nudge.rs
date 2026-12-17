//! A notification has exactly one meaning: fetch through the regular signed
//! Git path. A listener never replies and a sender never waits for a reply.
//! Only a local Tailscale interface can supply a production bind address.

use super::{Store, Sync};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket};

pub const PORT: u16 = 41739;
pub const CHANGED: &[u8] = &[1];
pub const DEFAULT_INTERVAL: u64 = 30;

fn tailscale(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..128).contains(&b) && ip != Ipv4Addr::new(100, 100, 100, 100)
}

/// No wildcard or external override, including on machines without a
/// Tailscale interface. Loopback is opt-in for local tests only.
pub fn local_address() -> Option<SocketAddrV4> {
    local_address_from(std::env::var_os("VAULTOS_SYNC_NUDGE").as_deref(), || {
        #[cfg(unix)]
        return Some(
            nix::ifaddrs::getifaddrs()
                .ok()?
                .filter_map(|iface| {
                    let addr = iface.address?;
                    let ip = addr
                        .as_sockaddr_in()
                        .map(|a| IpAddr::V4(a.ip()))
                        .or_else(|| addr.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())))?;
                    Some((iface.interface_name, ip))
                })
                .collect(),
        );
        #[cfg(not(unix))]
        None
    })
}

fn local_address_from(
    setting: Option<&OsStr>,
    discover: impl FnOnce() -> Option<Vec<(String, IpAddr)>>,
) -> Option<SocketAddrV4> {
    if let Some(value) = setting {
        return value
            .to_str()?
            .parse::<SocketAddrV4>()
            .ok()
            .filter(|addr| *addr.ip() == Ipv4Addr::LOCALHOST && addr.port() >= 1024);
    }
    // macOS uses numbered utun interfaces for several VPNs. Match the
    // Tailscale IPv6 prefix on the same interface as its CGNAT IPv4 address.
    let interfaces = discover()?;
    interfaces.iter().find_map(|(name, addr)| {
        let IpAddr::V4(ip) = addr else { return None };
        let tailnet = name == "tailscale0"
            || (name.starts_with("utun")
                && interfaces.iter().any(|(other, v6)| {
                    other == name
                        && matches!(v6, IpAddr::V6(ip)
                        if ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0])
                }));
        (tailnet && tailscale(*ip)).then_some(SocketAddrV4::new(*ip, PORT))
    })
}

pub fn valid_source(local: SocketAddrV4, from: Ipv4Addr) -> bool {
    if *local.ip() == Ipv4Addr::LOCALHOST {
        from == Ipv4Addr::LOCALHOST
    } else {
        tailscale(*local.ip()) && tailscale(from)
    }
}

fn valid_target(local: SocketAddrV4, remote: SocketAddrV4) -> bool {
    // In loopback mode the operator has selected that exact test port.
    // Even a signed advertisement cannot redirect a packet elsewhere.
    if *local.ip() == Ipv4Addr::LOCALHOST {
        return remote == local;
    }
    local.port() == PORT
        && remote.port() == PORT
        && remote != local
        && valid_source(local, *remote.ip())
}

#[derive(Clone, Debug)]
pub(super) struct Targets {
    local: SocketAddrV4,
    peers: BTreeSet<SocketAddrV4>,
}

impl Targets {
    pub fn verified(sync: &Sync, store: &Store) -> Option<Self> {
        let local = local_address()?;
        let peers = sync
            .read_peers(store)
            .ok()?
            .into_iter()
            .filter(|peer| peer["verified"] == true)
            .filter_map(|peer| peer["nudge"].as_str()?.parse().ok())
            .filter(|addr| valid_target(local, *addr))
            .collect::<BTreeSet<_>>();
        (!peers.is_empty()).then_some(Self { local, peers })
    }

    pub fn send(&self) {
        let Ok(socket) = UdpSocket::bind((*self.local.ip(), 0)) else {
            return;
        };
        if socket.set_nonblocking(true).is_ok() {
            for peer in &self.peers {
                let _ = socket.send_to(CHANGED, peer);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_listener_requires_a_tailnet_ipv4_on_the_matching_interface() {
        let address = |interfaces: &[(&str, &str)]| {
            local_address_from(None, || {
                Some(
                    interfaces
                        .iter()
                        .map(|(name, ip)| {
                            (name.to_string(), ip.parse().expect("synthetic address"))
                        })
                        .collect(),
                )
            })
        };
        let v4 = "100.64.1.2";
        let v6 = "fd7a:115c:a1e0::123";
        let listen = Some(SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 2), PORT));
        assert_eq!(
            address(&[("eth0", "100.64.1.1"), ("tailscale0", v4)]),
            listen
        );
        assert_eq!(address(&[("utun3", v6), ("utun3", v4)]), listen);
        assert_eq!(local_address_from(None, || None), None);
        assert_eq!(address(&[]), None);
        assert_eq!(address(&[("eth0", v4), ("eth0", v6)]), None);
        assert_eq!(address(&[("utun1", v4), ("utun2", v6)]), None);
        assert_eq!(
            address(&[("utun1", v4), ("utun1", "fd7a:115c:a1e1::1")]),
            None
        );
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "192.0.2.1",
            "100.100.100.100",
            "100.128.0.1",
        ] {
            assert_eq!(
                address(&[("tailscale0", ip), ("utun0", ip), ("utun0", v6)]),
                None
            );
        }
    }

    #[test]
    fn a_peer_cannot_select_a_public_address_a_loopback_service_or_another_port() {
        let local = SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 1), PORT);
        let peer = Ipv4Addr::new(100, 127, 2, 2);
        assert!(valid_target(local, SocketAddrV4::new(peer, PORT)));
        assert!(!valid_target(local, SocketAddrV4::new(peer, PORT + 1)));
        for ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::BROADCAST,
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(100, 63, 1, 1),
            Ipv4Addr::new(100, 128, 1, 1),
            Ipv4Addr::new(100, 100, 100, 100),
        ] {
            assert!(!valid_source(local, ip));
            assert!(!valid_target(local, SocketAddrV4::new(ip, PORT)));
        }
        let test = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);
        assert!(valid_target(test, test));
        assert!(!valid_target(test, local));
        assert!(!valid_target(
            test,
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT + 1)
        ));
    }
}
