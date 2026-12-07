use super::*;
use std::io::{ErrorKind, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::time::Duration;

const ENDPOINT: [u8; 4] = [192, 0, 2, 10];
const ENDPOINT_PORT: u16 = 51820;

fn nft(args: &[&str], script: Option<&str>) -> String {
    let mut child = Command::new("nft")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("nft is installed");
    let mut stdin = child.stdin.take().expect("piped stdin");
    stdin
        .write_all(script.unwrap_or("").as_bytes())
        .expect("write nft script");
    drop(stdin);
    let out = child.wait_with_output().expect("nft runs");
    assert!(
        out.status.success(),
        "nft {args:?} failed: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        script.unwrap_or("")
    );
    String::from_utf8(out.stdout).expect("utf-8 output")
}

fn reset() {
    nft(&["flush", "ruleset"], None);
}

fn list() -> String {
    nft(&["list", "ruleset"], None)
}

fn apply_ours(encoded: Result<Encoded<'_>, BuildError>) {
    let encoded = encoded.expect("ruleset fits");
    crate::linux::killswitch::apply(&encoded).expect("kernel accepts the batch");
}

fn template(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn ip(address: [u8; 4]) -> Ipv4Addr {
    Ipv4Addr::from(address)
}

fn rule_lines(lines: impl IntoIterator<Item = String>) -> String {
    lines
        .into_iter()
        .map(|line| format!("        {line}\n"))
        .collect()
}

fn expanded_full(rules: &FullRuleset) -> String {
    let ports = |prefix: &str, ports: &[u16]| {
        rule_lines(["tcp", "udp"].into_iter().flat_map(|proto| {
            ports
                .iter()
                .map(move |p| format!("{prefix}{proto} dport {p} accept"))
        }))
    };
    let subnets = |prefix: &str, direction: &str| {
        rule_lines(rules.outbound_subnets.iter().map(|&(address, length)| {
            format!("{prefix}ip {direction} {}/{length} accept", ip(address))
        }))
    };
    template("killswitch.nft.tmpl")
        .replace("__ENDPOINT_IP__", &ip(rules.endpoint).to_string())
        .replace("__EP_PORT__", &rules.endpoint_port.to_string())
        .replace(
            "__VPN_INPUT_PORTS_RULE__",
            &ports("iifname \"wg0\" ", rules.vpn_input_ports),
        )
        .replace(
            "__INPUT_PORTS_RULE__",
            &ports("iifname != \"wg0\" ", rules.input_ports),
        )
        .replace(
            "__SUBNET_IN_RULE__",
            &subnets("iifname != \"wg0\" ", "saddr"),
        )
        .replace("__SUBNET_OUT_RULE__", &subnets("", "daddr"))
}

fn expanded_bootstrap(dns: Option<[u8; 4]>, api_ips: &[[u8; 4]]) -> String {
    let dns_rules = |address: &str, port: &str| {
        let filter = match dns {
            Some(server) => format!("ip {address} {} ", ip(server)),
            None => String::new(),
        };
        rule_lines(
            ["udp", "tcp"]
                .into_iter()
                .map(|proto| format!("{filter}{proto} {port} 53 accept")),
        )
    };
    let https_rules = |address: &str, port: &str| {
        rule_lines(
            api_ips
                .iter()
                .map(|&api| format!("ip {address} {} tcp {port} 443 accept", ip(api))),
        )
    };
    template("killswitch.bootstrap.nft.tmpl")
        .replace("__DNS_RULES_IN__", &dns_rules("saddr", "sport"))
        .replace("__DNS_RULES_OUT__", &dns_rules("daddr", "dport"))
        .replace("__HTTPS_RULES_IN__", &https_rules("saddr", "sport"))
        .replace("__HTTPS_RULES_OUT__", &https_rules("daddr", "dport"))
}

fn full_cases() -> [FullRuleset<'static>; 3] {
    [
        FullRuleset {
            endpoint: ENDPOINT,
            endpoint_port: ENDPOINT_PORT,
            input_ports: &[],
            vpn_input_ports: &[],
            outbound_subnets: &[],
            outbound_allowlist: &[],
        },
        FullRuleset {
            endpoint: [203, 0, 113, 7],
            endpoint_port: 1194,
            input_ports: &[8000, 8081],
            vpn_input_ports: &[6881, 51413],
            outbound_subnets: &[],
            outbound_allowlist: &[],
        },
        FullRuleset {
            endpoint: ENDPOINT,
            endpoint_port: ENDPOINT_PORT,
            input_ports: &[8080],
            vpn_input_ports: &[],
            outbound_subnets: &[
                ([192, 168, 1, 0], 24),
                ([10, 1, 2, 3], 8),
                ([172, 16, 0, 0], 12),
                ([100, 64, 0, 0], 10),
                ([198, 51, 100, 4], 32),
                ([0, 0, 0, 0], 0),
            ],
            outbound_allowlist: &[],
        },
    ]
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
fn full_lists_like_nft_template() {
    for rules in full_cases() {
        reset();
        let mut buf = vec![0u8; 1 << 16];
        apply_ours(full(&mut buf, &rules));
        let ours = list();
        let endpoint_rule = format!(
            "ip daddr {} udp dport {} accept",
            ip(rules.endpoint),
            rules.endpoint_port
        );
        assert!(ours.contains(&endpoint_rule), "{ours}");
        assert!(ours.contains("oifname \"wg0\" masquerade"), "{ours}");
        reset();
        nft(&["-f", "-"], Some(&expanded_full(&rules)));
        assert_eq!(ours, list());
    }
    reset();
}

type BootstrapCase = (Option<[u8; 4]>, &'static [[u8; 4]]);

#[test]
#[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
fn bootstrap_lists_like_nft_template() {
    let cases: [BootstrapCase; 5] = [
        (None, &[]),
        (Some([9, 9, 9, 9]), &[]),
        (None, &[[104, 16, 0, 1]]),
        (Some([1, 1, 1, 1]), &[[104, 16, 0, 1]]),
        (Some([1, 1, 1, 1]), &[[104, 16, 0, 1], [104, 16, 0, 2]]),
    ];
    for (dns, api_ips) in cases {
        reset();
        let mut buf = vec![0u8; 1 << 16];
        apply_ours(bootstrap(&mut buf, dns, api_ips));
        let ours = list();
        assert!(ours.contains("table inet ks_bootstrap"), "{ours}");
        assert!(ours.contains("udp dport 53 accept"), "{ours}");
        reset();
        nft(&["-f", "-"], Some(&expanded_bootstrap(dns, api_ips)));
        assert_eq!(ours, list(), "dns {dns:?}, api {api_ips:?}");
    }
    reset();
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
fn full_after_bootstrap_closes_the_hole() {
    let api_ips = [[104, 16, 0, 1], [104, 16, 0, 2]];
    let rules = &full_cases()[1];
    reset();
    let mut buf = vec![0u8; 1 << 16];
    apply_ours(bootstrap(&mut buf, Some([1, 1, 1, 1]), &api_ips));
    assert!(list().contains("ks_bootstrap"));
    apply_ours(full(&mut buf, rules));
    let ours = list();
    assert!(!ours.contains("ks_bootstrap"), "{ours}");
    assert!(!ours.contains("dport 443 accept"), "{ours}");
    assert!(!ours.contains("dport 53 accept"), "{ours}");

    reset();
    nft(
        &["-f", "-"],
        Some(&expanded_bootstrap(Some([1, 1, 1, 1]), &api_ips)),
    );
    nft(&["-f", "-"], Some(&expanded_full(rules)));
    assert_eq!(ours, list());
    reset();
}

fn udp_send(to: SocketAddr) -> std::io::Result<usize> {
    let bind: SocketAddr = if to.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid address")
    } else {
        "[::]:0".parse().expect("valid address")
    };
    UdpSocket::bind(bind)?.send_to(b"probe", to)
}

/// UDP over IPv6 must be dropped. A documentation prefix is routed through a dummy
/// link so the send reaches the output hook and fails with EPERM. Without IPv6 in
/// the namespace (net.ipv6.conf.default.disable_ipv6=1) the route cannot exist and
/// the send can only fail with ENETUNREACH, which proves nothing about the ruleset.
fn ip_command(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .status()
        .is_ok_and(|status| status.success())
}

fn assert_v6_dropped() {
    let v6: SocketAddr = "[2001:db8::1]:53".parse().expect("valid address");
    let routed = ip_command(&["link", "add", "v6probe0", "type", "dummy"])
        && ip_command(&["link", "set", "v6probe0", "up"])
        && ip_command(&["-6", "route", "replace", "2001:db8::/32", "dev", "v6probe0"]);
    let error = udp_send(v6).expect_err("udp over ipv6 must fail");
    ip_command(&["link", "del", "v6probe0"]);
    if routed {
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "udp to {v6}");
    } else {
        println!("no IPv6 in this namespace: only checked that udp to {v6} fails");
    }
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
fn baseline_lists_like_nft_template() {
    reset();
    let mut buf = vec![0u8; 1 << 16];
    apply_ours(baseline(&mut buf));
    let ours = list();
    reset();
    nft(
        &["-f", "-"],
        Some(&template("killswitch.baseline.nft.tmpl")),
    );
    assert_eq!(ours, list());
    reset();
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
fn baseline_blocks_everything_but_loopback() {
    reset();
    let mut buf = vec![0u8; 1 << 16];
    apply_ours(baseline(&mut buf));

    let loopback: SocketAddr = "127.0.0.1:9".parse().expect("valid address");
    assert!(udp_send(loopback).is_ok(), "udp to {loopback} must pass");
    let denied: [SocketAddr; 3] = [
        SocketAddr::from((ENDPOINT, ENDPOINT_PORT)),
        "1.1.1.1:53".parse().expect("valid address"),
        "172.17.0.1:53".parse().expect("valid address"),
    ];
    for to in denied {
        let error = udp_send(to).expect_err("udp send must be dropped");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "udp to {to}");
    }
    assert_v6_dropped();

    let to: SocketAddr = "1.1.1.1:443".parse().expect("valid address");
    let error =
        TcpStream::connect_timeout(&to, Duration::from_secs(2)).expect_err("tcp connect must fail");
    assert!(
        matches!(
            error.kind(),
            ErrorKind::PermissionDenied | ErrorKind::TimedOut
        ),
        "tcp to {to}: {error}"
    );
    reset();
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
fn full_blocks_everything_but_endpoint_loopback_and_subnets() {
    let subnet = [([203, 0, 113, 0], 24)];
    let rules = FullRuleset {
        endpoint: ENDPOINT,
        endpoint_port: ENDPOINT_PORT,
        input_ports: &[8080],
        vpn_input_ports: &[6881],
        outbound_subnets: &subnet,
        outbound_allowlist: &[],
    };
    reset();
    let mut buf = vec![0u8; 1 << 16];
    apply_ours(full(&mut buf, &rules));

    let endpoint = SocketAddr::from((ENDPOINT, ENDPOINT_PORT));
    let allowed: [SocketAddr; 3] = [
        endpoint,
        "127.0.0.1:9".parse().expect("valid address"),
        "203.0.113.5:53".parse().expect("valid address"),
    ];
    for to in allowed {
        assert!(udp_send(to).is_ok(), "udp to {to} must pass");
    }

    let denied: [SocketAddr; 4] = [
        SocketAddr::from((ENDPOINT, ENDPOINT_PORT + 1)),
        "198.51.100.1:53".parse().expect("valid address"),
        "1.1.1.1:443".parse().expect("valid address"),
        "203.0.114.5:53".parse().expect("valid address"),
    ];
    for to in denied {
        let error = udp_send(to).expect_err("udp send must be dropped");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "udp to {to}");
    }
    assert_v6_dropped();

    for to in [endpoint, "1.1.1.1:443".parse().expect("valid address")] {
        let error = TcpStream::connect_timeout(&to, Duration::from_secs(2))
            .expect_err("tcp connect must fail");
        assert!(
            matches!(
                error.kind(),
                ErrorKind::PermissionDenied | ErrorKind::TimedOut
            ),
            "tcp to {to}: {error}"
        );
    }
    reset();
}

const ALLOWLIST: [Destination; 2] = [
    Destination {
        address: [203, 0, 113, 0],
        length: 24,
        port: None,
    },
    Destination {
        address: [198, 51, 100, 7],
        length: 32,
        port: Some(443),
    },
];

fn allowlist_rules() -> FullRuleset<'static> {
    FullRuleset {
        outbound_allowlist: &ALLOWLIST,
        ..full_cases()[0]
    }
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and nft; run in a privileged container"]
fn allowlist_lists_like_nft_script() {
    let rules = allowlist_rules();
    reset();
    let mut buf = vec![0u8; FULL_LIMIT];
    apply_ours(full(&mut buf, &rules));
    let ours = list();

    let listed = rule_lines([
        "oifname \"wg0\" ip daddr 203.0.113.0/24 accept".to_string(),
        "oifname \"wg0\" ip daddr 198.51.100.7 tcp dport 443 accept".to_string(),
        "oifname \"wg0\" ip daddr 198.51.100.7 udp dport 443 accept".to_string(),
    ]);
    let own = rule_lines([std::format!(
        "oifname \"wg0\" meta mark {OWN_TRAFFIC_MARK:#x} accept"
    )]);
    let unrestricted = rule_lines(["oifname \"wg0\" accept".to_string()]);
    let mut script = expanded_full(&FullRuleset {
        outbound_allowlist: &[],
        ..rules
    });
    let output = script.find(&unrestricted).expect("output rule");
    script.replace_range(output..output + unrestricted.len(), &(own + &listed));
    let forward = script.find(&unrestricted).expect("forward rule");
    script.replace_range(forward..forward + unrestricted.len(), &listed);
    reset();
    nft(&["-f", "-"], Some(&script));
    assert_eq!(ours, list());
    reset();
}

#[test]
#[ignore = "needs CAP_NET_ADMIN, nft and a dummy link; run in a privileged container"]
fn allowlist_lets_only_listed_destinations_and_own_traffic_out() {
    use std::os::fd::AsRawFd;
    ip_command(&["link", "del", "wg0"]);
    assert!(
        ip_command(&["link", "add", "wg0", "type", "dummy"])
            && ip_command(&["link", "set", "wg0", "up"])
    );
    for net in ["203.0.113.0/24", "198.51.100.0/24"] {
        assert!(
            ip_command(&["route", "replace", net, "dev", "wg0"]),
            "route {net}"
        );
    }
    reset();
    let mut buf = vec![0u8; FULL_LIMIT];
    apply_ours(full(&mut buf, &allowlist_rules()));

    let allowed: [SocketAddr; 2] = [
        "203.0.113.5:53".parse().expect("valid address"),
        "198.51.100.7:443".parse().expect("valid address"),
    ];
    for to in allowed {
        assert!(udp_send(to).is_ok(), "udp to {to} must pass");
    }
    let denied: [SocketAddr; 2] = [
        "198.51.100.7:53".parse().expect("valid address"),
        "198.51.100.8:443".parse().expect("valid address"),
    ];
    for to in denied {
        let error = udp_send(to).expect_err("udp send must be dropped");
        assert_eq!(error.kind(), ErrorKind::PermissionDenied, "udp to {to}");
    }

    let own = UdpSocket::bind("0.0.0.0:0").expect("bind");
    let fd = crate::linux::sys::Fd(own.as_raw_fd());
    crate::linux::sys::mark_own_traffic(&fd);
    std::mem::forget(fd);
    own.send_to(b"probe", "198.51.100.8:443")
        .expect("marked traffic of SAS must pass");

    reset();
    assert!(ip_command(&["link", "del", "wg0"]));
}
