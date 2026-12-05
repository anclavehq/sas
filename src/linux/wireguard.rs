use super::nlsock::{NetError, NetlinkSocket, NETLINK_GENERIC};
use crate::wg;

pub use crate::wg::Peer;

const FAMILY_SEQ: u32 = 1;
const REQUEST_SEQ: u32 = 2;
const ENOENT: i32 = 2;
const SET_DEVICE_BUFFER: usize = 512;
const SMALL_REQUEST_BUFFER: usize = 64;

fn wireguard_family(socket: &NetlinkSocket) -> Result<u16, NetError> {
    let mut buf = [0u8; SMALL_REQUEST_BUFFER];
    let request = wg::get_families(&mut buf, FAMILY_SEQ).ok_or(NetError::BufferTooSmall)?;
    socket.send(request)?;
    let mut family = None;
    socket.read_dump(FAMILY_SEQ, |message| {
        if message.kind == wg::GENL_ID_CTRL {
            family = family.or(wg::wireguard_family_id(message.payload));
        }
    })?;
    family.ok_or(NetError::Rejected {
        errno: ENOENT,
        seq: FAMILY_SEQ,
    })
}

/// Volatile so the compiler cannot drop the stores to a buffer that is dead afterwards.
fn wipe(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, exclusive reference.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub fn set_device(ifname: &[u8], private_key: &[u8; 32], peer: &Peer) -> Result<(), NetError> {
    let socket = NetlinkSocket::open(NETLINK_GENERIC)?;
    let family = wireguard_family(&socket)?;
    let mut buf = [0u8; SET_DEVICE_BUFFER];
    let sent = match wg::set_device(&mut buf, REQUEST_SEQ, family, ifname, private_key, peer) {
        Some(request) => socket.send(request),
        None => Err(NetError::BufferTooSmall),
    };
    wipe(&mut buf);
    sent?;
    socket.wait_acks(REQUEST_SEQ..REQUEST_SEQ + 1)
}

/// Newest handshake and total traffic across the peers of `ifname`.
pub fn device_stats(ifname: &[u8]) -> Result<wg::DeviceStats, NetError> {
    let socket = NetlinkSocket::open(NETLINK_GENERIC)?;
    let family = wireguard_family(&socket)?;
    let mut buf = [0u8; SMALL_REQUEST_BUFFER];
    let request =
        wg::get_device(&mut buf, REQUEST_SEQ, family, ifname).ok_or(NetError::BufferTooSmall)?;
    socket.send(request)?;
    let mut stats = wg::DeviceStats::default();
    socket.read_dump(REQUEST_SEQ, |message| {
        if message.kind == family {
            stats = stats.merge(wg::device_stats(message.payload));
        }
    })?;
    Ok(stats)
}

/// Unix seconds of the newest handshake across peers; None if no handshake ever happened.
pub fn last_handshake_unix_seconds(ifname: &[u8]) -> Result<Option<u64>, NetError> {
    device_stats(ifname).map(|stats| stats.last_handshake)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::base64::decode_key;
    use crate::linux::sys::unix_time;
    use std::process::Command;

    fn run(program: &str, args: &[&str]) -> String {
        let output = Command::new(program)
            .args(args)
            .output()
            .expect("command starts");
        assert!(
            output.status.success(),
            "{program} {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf-8 output")
    }

    struct Keypair {
        private_text: String,
        public_text: String,
    }

    impl Keypair {
        fn generate() -> Keypair {
            let private_text = run("wg", &["genkey"]).trim().to_string();
            let output = Command::new("sh")
                .args(["-c", "printf %s \"$0\" | wg pubkey", &private_text])
                .output()
                .expect("wg pubkey starts");
            assert!(output.status.success(), "wg pubkey failed");
            let public_text = String::from_utf8(output.stdout).expect("utf-8 key");
            Keypair {
                private_text,
                public_text: public_text.trim().to_string(),
            }
        }

        fn private(&self) -> [u8; 32] {
            decode_key(self.private_text.as_bytes()).expect("wg genkey output is a key")
        }

        fn public(&self) -> [u8; 32] {
            decode_key(self.public_text.as_bytes()).expect("wg pubkey output is a key")
        }
    }

    struct Link(&'static str);

    impl Link {
        fn wireguard(name: &'static str) -> Link {
            let _ = Command::new("ip").args(["link", "del", name]).output();
            run("ip", &["link", "add", name, "type", "wireguard"]);
            Link(name)
        }
    }

    impl Drop for Link {
        fn drop(&mut self) {
            let _ = Command::new("ip").args(["link", "del", self.0]).output();
        }
    }

    #[test]
    #[ignore = "needs a Linux kernel with WireGuard, CAP_NET_ADMIN, iproute2 and wireguard-tools"]
    fn set_device_is_visible_in_wg_show_dump() {
        let link = Link::wireguard("wgtest0");
        let private_key = Keypair::generate().private();
        let peer = Peer {
            public_key: Keypair::generate().public(),
            preshared_key: Some([0x33; 32]),
            endpoint: [192, 0, 2, 7],
            port: 51820,
            keepalive_seconds: 25,
        };
        let cases: [Option<[u8; 32]>; 2] = [Some([0x33; 32]), None];
        for preshared_key in cases {
            let peer = Peer {
                preshared_key,
                ..peer
            };
            set_device(link.0.as_bytes(), &private_key, &peer).expect("set_device");
            let dump = run("wg", &["show", link.0, "dump"]);
            let mut lines = dump.lines();
            let interface: Vec<&str> = lines.next().expect("interface line").split('\t').collect();
            assert!(
                decode_key(interface[0].as_bytes()) == Ok(private_key),
                "private key differs"
            );
            let fields: Vec<&str> = lines.next().expect("one peer").split('\t').collect();
            assert!(lines.next().is_none(), "exactly one peer");
            assert!(
                decode_key(fields[0].as_bytes()) == Ok(peer.public_key),
                "public key differs"
            );
            match preshared_key {
                Some(psk) => assert!(decode_key(fields[1].as_bytes()) == Ok(psk), "psk differs"),
                None => assert_eq!(fields[1], "(none)"),
            }
            assert_eq!(fields[2], "192.0.2.7:51820");
            assert_eq!(fields[3], "0.0.0.0/0,::/0");
            assert_eq!(fields[4], "0", "no handshake yet");
            assert_eq!(fields[7], "25");
        }
        assert_eq!(last_handshake_unix_seconds(link.0.as_bytes()), Ok(None));
    }

    /// Both ends live in the test's network namespace: CAP_NET_ADMIN alone cannot
    /// mount the namespaces `ip netns` needs, and a handshake needs no routed reply.
    #[test]
    #[ignore = "needs a Linux kernel with WireGuard, CAP_NET_ADMIN, iproute2 and wireguard-tools"]
    fn handshake_with_wg_configured_server_is_reported() {
        let server = Link::wireguard("wgtestsrv");
        let client = Link::wireguard("wgtestcli");
        let server_keys = Keypair::generate();
        let client_keys = Keypair::generate();
        let key_file = std::env::temp_dir().join("wgtestsrv.key");
        std::fs::write(&key_file, &server_keys.private_text).expect("write key file");
        run(
            "wg",
            &[
                "set",
                server.0,
                "listen-port",
                "51999",
                "private-key",
                key_file.to_str().expect("path"),
                "peer",
                &client_keys.public_text,
                "allowed-ips",
                "10.201.0.1/32",
            ],
        );
        std::fs::remove_file(&key_file).expect("remove key file");
        run("ip", &["link", "set", server.0, "up"]);

        let peer = Peer {
            public_key: server_keys.public(),
            preshared_key: None,
            endpoint: [127, 0, 0, 1],
            port: 51999,
            keepalive_seconds: 0,
        };
        set_device(client.0.as_bytes(), &client_keys.private(), &peer).expect("set_device");
        run("ip", &["link", "set", client.0, "up"]);
        assert_eq!(last_handshake_unix_seconds(client.0.as_bytes()), Ok(None));

        let _ = Command::new("ping")
            .args([
                "-c",
                "3",
                "-i",
                "0.5",
                "-W",
                "1",
                "-I",
                client.0,
                "10.201.0.2",
            ])
            .output()
            .expect("ping starts");

        let reported = last_handshake_unix_seconds(client.0.as_bytes())
            .expect("dump")
            .expect("handshake happened");
        let (now, _) = unix_time();
        assert!(
            now.abs_diff(reported) <= 10,
            "handshake {reported} vs now {now}"
        );
        let latest = run("wg", &["show", client.0, "latest-handshakes"]);
        let wg_seconds: u64 = latest
            .split('\t')
            .nth(1)
            .expect("timestamp field")
            .trim()
            .parse()
            .expect("number");
        assert_eq!(reported, wg_seconds);

        let stats = device_stats(client.0.as_bytes()).expect("dump");
        let transfer = run("wg", &["show", client.0, "transfer"]);
        let fields: Vec<u64> = transfer
            .split('\t')
            .skip(1)
            .map(|field| field.trim().parse().expect("number"))
            .collect();
        assert!(stats.rx_bytes > 0 && stats.tx_bytes > 0, "{stats:?}");
        assert_eq!([stats.rx_bytes, stats.tx_bytes], fields[..], "{transfer}");
    }
}
