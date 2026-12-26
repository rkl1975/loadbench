# LoadBench Kubernetes & Docker Compose Deployment

This directory contains Kubernetes manifests for running a distributed `loadbench` cluster (coordinator `Job` + headless `Service` + `parallelism` worker `Job`) with mandatory mTLS and CA-pinned join-token bootstrap.

## Prerequisites

- A `loadbench` container image built with the `cluster` feature enabled (`ghcr.io/rkl1975/loadbench:v1.0.0` is built with `CARGO_FEATURES=all`, which already includes `cluster`; custom builds need at least `CARGO_FEATURES=cluster`).
- `kubectl` configured for a dedicated target namespace (examples below use `loadbench`):

```bash
kubectl create namespace loadbench
```

## 1. Generate mTLS Certificates & CA Pin

Generate the cluster CA, coordinator cert (with the headless service DNS SANs), and worker client cert:

```bash
loadbench certs \
  --out-dir ./certs \
  --coordinator-san loadbench-coordinator,loadbench-coordinator.loadbench.svc.cluster.local,localhost,127.0.0.1 \
  --workers loadbench-worker-pool
```

Note the `ca_pin_sha256` value printed by `loadbench certs`.

## 2. Create Kubernetes TLS Secrets

```bash
kubectl create secret generic loadbench-coordinator-tls -n loadbench \
  --from-file=ca.crt=./certs/ca.crt \
  --from-file=coordinator.crt=./certs/coordinator.crt \
  --from-file=coordinator.key=./certs/coordinator.key

kubectl create secret generic loadbench-worker-tls -n loadbench \
  --from-file=ca.crt=./certs/ca.crt \
  --from-file=worker.crt=./certs/loadbench-worker-pool.crt \
  --from-file=worker.key=./certs/loadbench-worker-pool.key
```

## 3. Configure CA Pin & Join Token

Update `deploy/k8s/ca-pin-configmap.yaml` (which defines both the `loadbench-ca-pin` `ConfigMap` for `COORDINATOR_ENDPOINT`/`CA_PIN_SHA256` and the `loadbench-join-token` `Secret` for `JOIN_TOKEN` as `ca256:<ca_pin_sha256>:<secret>`), then apply:

```bash
kubectl apply -f deploy/k8s/ca-pin-configmap.yaml -n loadbench
```

## 4. Apply the Default-Deny NetworkPolicy

The network policies are part of the canonical install path, not an optional hardening step:

```bash
kubectl apply -f deploy/k8s/networkpolicy.yaml -n loadbench
```

They default-deny pod traffic, allow coordinator ingress on `50051`, permit DNS and `80`/`443` egress for coordinator and worker pods (excluding `operator`), exclude link-local/IMDS (`169.254.0.0/16`), Alibaba metadata (`100.100.100.200/32`), and Azure wireserver (`168.63.129.16/32`), and permit operator-to-API-server egress.

## 5. Deploy Coordinator & Workers

```bash
kubectl apply -f deploy/k8s/coordinator-service.yaml -n loadbench
kubectl apply -f deploy/k8s/coordinator-job.yaml -n loadbench
kubectl apply -f deploy/k8s/worker-job.yaml -n loadbench
```

Workers discover the coordinator via the headless `loadbench-coordinator` `Service`, verify the coordinator CA against `CA_PIN_SHA256`, and authenticate over mTLS using `JOIN_TOKEN`.

## Image Pinning & Updates

- Shipped manifests (`coordinator-job.yaml`, `worker-job.yaml`, and `../operator/deployment.yaml`) pin the explicit release tag (`:v1.0.0`) rather than `:latest`. Update them alongside `[workspace.package].version` in release PRs (enforced by `manifest_tests.rs`).
- For production deployments, resolve immutable digests (`@sha256:<digest>`) from the release `stage-manifest.json` or `docker buildx imagetools inspect` and verify them with `cosign verify` and `gh attestation verify` (see [`SECURITY.md`](../../SECURITY.md)).
- Digest pins are content-integrity pins, not a post-quantum signing guarantee.

## Local Docker Compose Cluster

To test a 1-coordinator + 2-worker mTLS cluster locally:

```bash
docker compose -f deploy/docker-compose.yml up --build
```

Pass a raw shared secret via `JOIN_TOKEN=<secret>` in your environment (defaults to `local-dev-join-token`). Do **not** pass `JOIN_TOKEN=ca256:<sha256>:<secret>` before `certs-init` runs, because `certs-init` generates a fresh random CA on startup and the pin will not match. To enforce CA pinning with Compose, either pre-generate certificates with `loadbench certs` and mount them into `/certs`, or start `certs-init` first, read `ca_pin_sha256` from `docker compose -f deploy/docker-compose.yml logs certs-init`, and then start `coordinator` and workers with `JOIN_TOKEN=ca256:<sha256>:<secret>`.
