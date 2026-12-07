---
title: Kubernetes
description: Run SAS as a sidecar so that a pod's traffic leaves through the VPN or not at all.
---

All containers of a pod share one network, so SAS can protect a pod the same way it protects a Docker Compose service. [`deploy/kubernetes/sas-sidecar.yaml`](../../deploy/kubernetes/sas-sidecar.yaml) is a complete example.

## SAS as a native sidecar

SAS is declared in `initContainers` with `restartPolicy: Always`. Kubernetes 1.29 and later treat such a container as a sidecar: it keeps running next to the application, and the kubelet starts the application containers only once the sidecar's startup probe passes.

The startup probe calls `/health`, which answers `200` once the tunnel is up and the public address is verified. The application therefore never runs before the tunnel exists, and never sees the network open. A plain container in `containers` gives no such order: the application can start before SAS has closed the firewall.

A readiness probe on the same route takes the pod out of its Services while the tunnel is down. There is no liveness probe: SAS reconnects on its own, and restarting it during a short outage gains nothing.

## Cluster networks

Once the tunnel is up, the default route of the pod goes through it. Cluster DNS and the kubelet probes would follow it and fail. List the pod and service networks of your cluster in `FIREWALL_OUTBOUND_SUBNETS`, so they stay reachable outside the tunnel. The example uses the k3s defaults, `10.42.0.0/16` and `10.43.0.0/16`. Check yours with:

```sh
kubectl cluster-info dump | grep -m1 -E 'cluster-cidr|service-cluster-ip-range'
```

## Permissions

SAS needs only `NET_ADMIN`. The example drops every other capability, forbids privilege escalation and mounts the root filesystem read-only. It sets no sysctl.

The `baseline` and `restricted` Pod Security Standards do not allow `NET_ADMIN`. A namespace that enforces one of them refuses the pod, so run it in a namespace labelled `pod-security.kubernetes.io/enforce: privileged`.

## Key

The example keeps the NordLynx key in a Secret. Create it from the command line rather than writing the key in a file:

```sh
kubectl create secret generic sas --from-literal=WIREGUARD_PRIVATE_KEY=<your NordLynx key>
```

Then remove the Secret from the manifest before applying it.
