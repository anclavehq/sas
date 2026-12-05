---
title: Benchmarks
description: Image size, memory, CPU and speed of SAS against its previous version.
---

SAS was rewritten from a Tokio-based Rust program into a single-threaded binary with no C library. The figures below compare the two on the same machine.

| | Previous version | SAS |
|---|---|---|
| Image size | 23.9 MB | 1.3 MB |
| Memory (RSS) | about 2.7 MB | about 740 kB |
| Threads | 8 | 1 |
| CPU when idle, ticks per minute | 7 to 9 | 0 to 1 |
| `/health` requests per second | 23,000 to 32,000 | 50,000 to 66,000 |
| Server rotation | 1 to 1.4 s | 0.2 s |
| Start to healthy tunnel | about 2.3 s | about 2.3 s |

## Method

- Machine: Docker Desktop on Apple Silicon, `linux/arm64` images, tunnel to a self-hosted WireGuard server.
- Memory: `VmRSS` from `/proc/1/status` after start.
- Idle CPU: `utime` + `stime` of the process over 60 seconds, tunnel up.
- `/health`: ApacheBench, 5,000 requests with 8 concurrent connections, from a container sharing the network of SAS.
- Rotation: from `POST /v1/vpn/rotate` to `/v1/vpn/status` reporting the new server as running.

The tunnel itself runs in the kernel, so throughput depends on the server and the link, not on SAS. A test against a NordVPN server in Amsterdam measured 22 to 29 MB/s.

The `linux/amd64` image was only run under emulation, so its figures are not listed.
