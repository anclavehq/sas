use super::nlsock::{self, NetError, NetlinkSocket, NETLINK_ROUTE};
use crate::netlink::Message;
use crate::rtnl::{self, NextHop};

const REQUEST_SEQ: u32 = 1;
const REQUEST_BUFFER: usize = 128;
const ESRCH: i32 = 3;

/// Original default route, captured before wg0 takes it over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uplink {
    pub gateway: [u8; 4],
    pub oif: u32,
}

#[derive(Clone, Copy)]
pub enum Via {
    Gateway(Uplink),
    Interface(u32),
}

fn send_acked(message: Option<&[u8]>) -> Result<(), NetError> {
    let bytes = message.ok_or(NetError::BufferTooSmall)?;
    nlsock::request(NETLINK_ROUTE, bytes, REQUEST_SEQ)
}

fn dump(message: Option<&[u8]>, f: impl FnMut(&Message)) -> Result<(), NetError> {
    let bytes = message.ok_or(NetError::BufferTooSmall)?;
    let socket = NetlinkSocket::open(NETLINK_ROUTE)?;
    socket.send(bytes)?;
    socket.read_dump(REQUEST_SEQ, f)
}

pub fn detect_uplink() -> Result<Uplink, NetError> {
    let mut buf = [0u8; REQUEST_BUFFER];
    let mut found = None;
    dump(rtnl::dump_routes(&mut buf, REQUEST_SEQ), |message| {
        if found.is_none() {
            found = rtnl::parse_default_gateway(message.payload);
        }
    })?;
    let (gateway, oif) = found.ok_or(NetError::Protocol)?;
    Ok(Uplink { gateway, oif })
}

/// Dumps every link instead of asking by name: a lookup by name answers with a single
/// reply or an ENODEV error, and `NetlinkSocket` only reads ACKs or full dumps.
fn find_link(name: &[u8]) -> Result<Option<(u32, bool)>, NetError> {
    let mut buf = [0u8; REQUEST_BUFFER];
    let mut found = None;
    dump(rtnl::dump_links(&mut buf, REQUEST_SEQ), |message| {
        if let Some(link) = rtnl::parse_link(message.payload)
            && found.is_none()
            && link.name == name
        {
            found = Some((link.index, link.is_up()));
        }
    })?;
    Ok(found)
}

pub fn link_index(name: &[u8]) -> Result<Option<u32>, NetError> {
    Ok(find_link(name)?.map(|(index, _)| index))
}

pub fn is_up(name: &[u8]) -> Result<bool, NetError> {
    Ok(find_link(name)?.is_some_and(|(_, up)| up))
}

pub fn create_wireguard_link(name: &[u8]) -> Result<u32, NetError> {
    let mut buf = [0u8; REQUEST_BUFFER];
    send_acked(rtnl::new_wireguard_link(&mut buf, REQUEST_SEQ, name))?;
    link_index(name)?.ok_or(NetError::Protocol)
}

pub fn set_mtu(index: u32, mtu: u32) -> Result<(), NetError> {
    let mut buf = [0u8; REQUEST_BUFFER];
    send_acked(rtnl::set_link_mtu(&mut buf, REQUEST_SEQ, index, mtu))
}

pub fn set_up(index: u32) -> Result<(), NetError> {
    let mut buf = [0u8; REQUEST_BUFFER];
    send_acked(rtnl::set_link_up(&mut buf, REQUEST_SEQ, index))
}

pub fn replace_address(index: u32, ip: [u8; 4], prefix: u8) -> Result<(), NetError> {
    let mut buf = [0u8; REQUEST_BUFFER];
    send_acked(rtnl::replace_address(
        &mut buf,
        REQUEST_SEQ,
        index,
        ip,
        prefix,
    ))
}

pub fn replace_route(destination: [u8; 4], prefix: u8, via: Via) -> Result<(), NetError> {
    let next_hop = match via {
        Via::Gateway(uplink) => NextHop::Gateway {
            gateway: uplink.gateway,
            oif: uplink.oif,
        },
        Via::Interface(index) => NextHop::Interface(index),
    };
    let mut buf = [0u8; REQUEST_BUFFER];
    send_acked(rtnl::replace_route(
        &mut buf,
        REQUEST_SEQ,
        destination,
        prefix,
        next_hop,
    ))
}

pub fn delete_route(destination: [u8; 4], prefix: u8) -> Result<(), NetError> {
    let mut buf = [0u8; REQUEST_BUFFER];
    match send_acked(rtnl::delete_route(
        &mut buf,
        REQUEST_SEQ,
        destination,
        prefix,
    )) {
        Err(NetError::Rejected { errno: ESRCH, .. }) => Ok(()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    const TEST_LINK: &[u8] = b"wgtest0";

    fn ip(args: &[&str]) -> String {
        let output = Command::new("ip")
            .args(args)
            .output()
            .expect("iproute2 is installed in the test container");
        assert!(output.status.success(), "ip {args:?} failed");
        let text = String::from_utf8(output.stdout).expect("ip prints UTF-8");
        println!("$ ip {}\n{text}", args.join(" "));
        text
    }

    /// Puts the namespace back as the test found it, so the kill switch tests that run
    /// after it still have their default route via the uplink.
    struct Restore(Uplink);

    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = Command::new("ip").args(["link", "del", "wgtest0"]).output();
            let _ = delete_route([192, 168, 77, 0], 24);
            let _ = replace_route([0; 4], 0, Via::Gateway(self.0));
        }
    }

    #[test]
    #[ignore = "needs CAP_NET_ADMIN, kernel WireGuard and iproute2"]
    fn wireguard_link_address_and_routes_reach_the_kernel() {
        let uplink = detect_uplink().expect("container has a default route");
        let _restore = Restore(uplink);
        let default_route = ip(&["-4", "route", "show", "default"]);
        let gateway = uplink.gateway.map(|b| b.to_string()).join(".");
        assert!(default_route.contains(&format!("via {gateway}")));

        assert_eq!(link_index(TEST_LINK), Ok(None));
        assert_eq!(is_up(TEST_LINK), Ok(false));

        let index = create_wireguard_link(TEST_LINK).expect("link created");
        assert_eq!(link_index(TEST_LINK), Ok(Some(index)));
        assert!(matches!(
            create_wireguard_link(TEST_LINK),
            Err(NetError::Rejected { errno: 17, .. })
        ));
        set_mtu(index, 1420).expect("mtu set");
        for _ in 0..2 {
            replace_address(index, [10, 5, 0, 2], 32).expect("address replaced");
        }
        assert_eq!(is_up(TEST_LINK), Ok(false));
        set_up(index).expect("link up");
        assert_eq!(is_up(TEST_LINK), Ok(true));

        let link = ip(&["-d", "link", "show", "wgtest0"]);
        assert!(link.contains("mtu 1420") && link.contains("wireguard") && link.contains(",UP"));
        let address = ip(&["-4", "addr", "show", "wgtest0"]);
        assert_eq!(address.matches("inet ").count(), 1);
        assert!(address.contains("inet 10.5.0.2/32"));

        let host = [203, 0, 113, 7];
        let lan = [192, 168, 77, 0];
        for _ in 0..2 {
            replace_route(host, 32, Via::Gateway(uplink)).expect("host route");
            replace_route(lan, 24, Via::Gateway(uplink)).expect("lan route");
        }
        replace_route([0; 4], 0, Via::Interface(index)).expect("default via wg");

        let routes = ip(&["-4", "route", "show"]);
        assert!(routes.contains(&format!("203.0.113.7 via {gateway} dev eth0 proto static")));
        assert!(routes.contains(&format!(
            "192.168.77.0/24 via {gateway} dev eth0 proto static"
        )));
        assert!(routes.contains("default dev wgtest0 proto static"));
        assert_eq!(routes.matches("default").count(), 1);
        assert_eq!(detect_uplink(), Err(NetError::Protocol));

        for _ in 0..2 {
            delete_route(host, 32).expect("missing route is not an error");
        }
        assert!(!ip(&["-4", "route", "show"]).contains("203.0.113.7"));
    }
}
