---
title: Documentation
description: Run SAS, configure it and understand what it guarantees.
---

## Start

- [Quickstart](start/quickstart.md): run SAS with Docker Compose and check that nothing leaks.
- [Moving from Gluetun](start/gluetun.md): what carries over and what does not.
- [Kubernetes](start/kubernetes.md): run SAS as a sidecar that a pod waits for.

## Configure

- [Choosing servers](configure/servers.md): by country, ProtonVPN and other wg-quick files, one fixed server, or your own list.
- [Environment variables](configure/environment.md): every variable with its default.

## Reference

- [Control server](reference/control-server.md): the HTTP API and the health check.

## Project

- [Security](project/security.md): how the kill switch works and how it is tested.
- [Benchmarks](project/benchmarks.md): size, memory and speed against the previous version.
- [Adding a provider](project/providers.md): when a provider needs its own code, and what to write.
