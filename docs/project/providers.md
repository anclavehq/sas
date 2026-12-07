---
title: Adding a provider
description: When a provider needs its own code in SAS, and what to write for it.
---

SAS picks a server by country only for providers that have code in `src/provider/`. Today that is NordVPN. Every other provider already works through [wg-quick files](../configure/servers.md#wg-quick-files), with failover between them.

## Check whether wg-quick files are enough

Most providers let you download one WireGuard file per server. SAS reads a directory of them and moves between them on failure. This needs no new code and no API call.

Provider code is worth adding when users would otherwise have to download and refresh many files by hand, and when the provider has an HTTPS API that returns servers with their public key. Each provider adds JSON parsing of answers from the internet to a process that runs with `CAP_NET_ADMIN`. Keep that code small.

## What a provider can and cannot do

A provider in SAS answers one question. Given a country name, it returns up to 10 servers, each an IPv4 address and a WireGuard public key. SAS connects to them with the user's own `WIREGUARD_PRIVATE_KEY`.

The provider does not open sockets. SAS resolves `api_host()`, opens HTTPS to those addresses only in the firewall, and sends the requests the provider asks for. The provider gets the answers as a stream of JSON events and reads what it needs from them.

A provider that needs something else, such as registering a key on the user's account before connecting, does not fit this model. Open an issue before writing code for it.

## Writing one

1. Add `src/provider/<name>.rs` with a function `pub(super) fn servers(country: &[u8], fetch: &mut Fetch) -> Result<Servers, &'static str>`. Call `fetch(path, &mut |event| ...)` once per request. `src/provider/nordvpn.rs` makes two requests, one for the country id and one for the servers.
2. In `src/provider/mod.rs`, add a variant to `Provider`, match its name in `from_name`, and return its host in `api_host` and its servers in `servers`. Add the name to the `UNSUPPORTED` message.
3. Add tests next to the NordVPN ones in `src/provider/mod.rs`. They feed canned JSON answers through `fetch` and run on any machine with `cargo test`. Cover an unknown country and an answer without usable servers.
4. Document the name of `VPN_SERVICE_PROVIDER` in [Environment variables](../configure/environment.md) and the country mode in [Choosing servers](../configure/servers.md).

The JSON parser does not build a tree. It calls you with each value, its key and its depth, so parse with a small state machine. `ServerCollector` in `nordvpn.rs` shows how to read nested fields without assuming their order.
