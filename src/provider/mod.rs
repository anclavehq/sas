//! VPN providers SAS can pick servers from by country (`SERVER_COUNTRIES`). A provider
//! only describes its HTTPS API: which paths to fetch from `api_host` and how to read
//! the JSON answers. The caller opens the kill switch hole and sends the requests, so
//! this module stays free of syscalls and runs in the host's unit tests.
//!
//! Adding one: a module next to `nordvpn`, a variant in `Provider`, its name in
//! `from_name` and `UNSUPPORTED`. See `docs/project/providers.md`.

pub mod nordvpn;

use crate::json::Event;
use crate::list::List;

/// Most servers a provider returns for one selection.
pub const MAX_CANDIDATES: usize = 10;

/// Error for a `VPN_SERVICE_PROVIDER` that `from_name` does not know.
pub const UNSUPPORTED: &str = "VPN_SERVICE_PROVIDER not supported (only 'nordvpn')";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    NordVpn,
}

/// A WireGuard server reachable with the user's own private key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Server {
    pub ip: [u8; 4],
    pub public_key: [u8; 32],
}

pub type Servers = List<Server, MAX_CANDIDATES>;

/// Sends one HTTPS GET for `path` to the provider's `api_host` and feeds every JSON
/// event of the answer to the callback.
pub type Fetch<'a> = dyn FnMut(&str, &mut dyn FnMut(&Event)) -> Result<(), &'static str> + 'a;

impl Provider {
    /// Matches `VPN_SERVICE_PROVIDER`, ignoring ASCII case.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        if name.eq_ignore_ascii_case(b"nordvpn") {
            return Some(Provider::NordVpn);
        }
        None
    }

    /// Resolved at boot; the bootstrap ruleset opens HTTPS to its addresses only.
    pub fn api_host(self) -> &'static str {
        match self {
            Provider::NordVpn => nordvpn::API_HOST,
        }
    }

    /// Servers recommended in `country`, never empty on success.
    pub fn servers(self, country: &[u8], fetch: &mut Fetch) -> Result<Servers, &'static str> {
        let servers = match self {
            Provider::NordVpn => nordvpn::servers(country, fetch)?,
        };
        if servers.as_slice().is_empty() {
            return Err("no WireGuard server recommended");
        }
        Ok(servers)
    }
}

/// Picks among servers not in `exclude`, falling back to the first one when every
/// server is excluded (the caller then sees an excluded IP and keeps the current one).
pub fn pick<T: Copy>(
    items: &[T],
    ip_of: impl Fn(&T) -> [u8; 4],
    exclude: &[[u8; 4]],
    random: u32,
) -> Option<T> {
    let eligible = items
        .iter()
        .filter(|s| !exclude.contains(&ip_of(s)))
        .count();
    if eligible == 0 {
        return items.first().copied();
    }
    items
        .iter()
        .filter(|s| !exclude.contains(&ip_of(s)))
        .nth(random as usize % eligible)
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::Parser;

    const KEY_B64: &str = "L4lAEBHYdmBpCQXsIz9VNHh/aYmD3KQ0wtU0jtADBz4=";

    /// Runs `provider` against canned answers, one per request in order, each checked
    /// against the expected path prefix. Also returns how many requests were sent.
    fn servers_from(
        provider: Provider,
        country: &[u8],
        answers: &[(&str, String)],
    ) -> (Result<Servers, &'static str>, usize) {
        let mut sent = 0;
        let result = provider.servers(country, &mut |path, on_event| {
            let (prefix, doc) = answers.get(sent).ok_or("unexpected request")?;
            sent += 1;
            assert!(
                path.starts_with(prefix),
                "{path} does not start with {prefix}"
            );
            let mut parser = Parser::new();
            parser
                .feed(doc.as_bytes(), &mut |e| on_event(&e))
                .map_err(|_| "invalid JSON")?;
            parser.finish().map_err(|_| "invalid JSON")
        });
        (result, sent)
    }

    #[test]
    fn names_match_ignoring_case() {
        assert_eq!(Provider::from_name(b"NordVPN"), Some(Provider::NordVpn));
        assert_eq!(Provider::from_name(b"mullvad"), None);
    }

    #[test]
    fn nordvpn_resolves_the_country_then_its_recommendations() {
        let answers = [
            (
                nordvpn::COUNTRIES_PATH,
                r#"[{"id":153,"name":"Netherlands"}]"#.into(),
            ),
            (
                "/v1/servers/recommendations?filters%5Bcountry_id%5D=153&",
                std::format!(
                    r#"[{{"station":"1.2.3.4","technologies":[{{"identifier":"wireguard_udp","metadata":[{{"name":"public_key","value":"{KEY_B64}"}}]}}]}}]"#
                ),
            ),
        ];
        let (servers, sent) = servers_from(Provider::NordVpn, b"netherlands", &answers);
        let servers = servers.expect("servers");
        assert_eq!(sent, 2);
        assert_eq!(servers.as_slice()[0].ip, [1, 2, 3, 4]);
    }

    #[test]
    fn unknown_country_and_empty_answers_are_errors() {
        let answers = [(nordvpn::COUNTRIES_PATH, "[]".into())];
        let (result, _) = servers_from(Provider::NordVpn, b"Atlantis", &answers);
        assert_eq!(result.err(), Some("unknown country on NordVPN side"));

        let answers = [
            (
                nordvpn::COUNTRIES_PATH,
                r#"[{"id":1,"name":"France"}]"#.into(),
            ),
            ("/v1/servers/recommendations", "[]".into()),
        ];
        let (result, _) = servers_from(Provider::NordVpn, b"France", &answers);
        assert_eq!(result.err(), Some("no WireGuard server recommended"));
    }

    type PickCase = (&'static [[u8; 4]], u32, [u8; 4]);

    #[test]
    fn pick_skips_excluded_and_falls_back_to_first() {
        let ips = [[1, 1, 1, 1], [2, 2, 2, 2], [3, 3, 3, 3]];
        let cases: [PickCase; 4] = [
            (&[], 4, [2, 2, 2, 2]),
            (&[[1, 1, 1, 1]], 0, [2, 2, 2, 2]),
            (&[[1, 1, 1, 1], [2, 2, 2, 2]], 7, [3, 3, 3, 3]),
            (&[[1, 1, 1, 1], [2, 2, 2, 2], [3, 3, 3, 3]], 2, [1, 1, 1, 1]),
        ];
        for (exclude, random, expected) in cases {
            assert_eq!(pick(&ips, |ip| *ip, exclude, random), Some(expected));
        }
    }
}
