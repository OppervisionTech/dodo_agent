# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.6](https://github.com/OppervisionTech/dodo_agent/compare/v0.3.5...v0.3.6) (2026-11-30)


### Bug Fixes

* **deps:** url 2.5.9 (RUSTSEC-2026-0592) ([f3908e7](https://github.com/OppervisionTech/dodo_agent/commit/f3908e7cee4726e30eac6a0f33d6bb35325e13bc))
* **otel:** decode OTLP histogram count and buckets as fixed64 ([b49f563](https://github.com/OppervisionTech/dodo_agent/commit/b49f563929c3795d5c38a40afa6e4190d40e2df3))

## [Unreleased]

### Changed
- Each collector's `interval_seconds` now sets its cadence (it used to be ignored: every collector ran at its built-in interval). Without the field, or with it empty, the collector keeps its default. A change applies on reload without a restart, except for `security` (#87).
- A collector `interval_seconds` outside the collector's range now stops the agent at startup, and a reload that carries one is rejected while the running config stays. Ranges, in seconds: `cpu`, `memory`, `network`, `disk` and `self_metrics` 1–3600; `logs` 1–60; `otel` 1; `heartbeat` 10–30; `process` 10–3600; `security` and `kubernetes` 15–300; `certs` and `inventory` 3600–86400; `docker` and `redis` 10–3600; `postgres`, `mongodb`, `mysql` and `nginx` 15–3600; `kafka` 30–3600; any other name 1–86400. The configs written by the installers and the Helm chart are inside these ranges (#87).
- Upgrade note: an interval outside its range now keeps the agent from starting, so check every `interval_seconds` before updating. With auto-update, a config with an out-of-range interval makes the service restart in a loop (#87).
- The logs collector's `max_lines_per_sec` holds per second of elapsed time at any interval, with at most 100,000 lines in one pass. The effective limit is the lower of `max_lines_per_sec` and 100,000 divided by the interval: at the default 10,000 lines/s, an interval above 10 s drops lines below `max_lines_per_sec` (at 60 s, above about 1,667 lines/s). The "log rate limit reached" WARN says which limit cut the pass, in `cap` (`per_sec` or `per_pass`) (#87).
- The Kubernetes pod/node resources and cluster state go out on the first pass and then on the first pass at least 60 s after the last one, by the clock: every 60 s when the interval divides 60 (15, 20 or 30 s), every 90 s at 45 s, and on every pass at 60 s or more (#87).
- The reported `config_hash` changes once after the upgrade: entries without `interval_seconds` no longer count as `0` (#87).

## [0.3.5] - 2026-11-16

### Fixed
- Batches are sent in chunks under 3 MB, so the ingestor no longer rejects large log batches (#37).
- A failed batch no longer freezes the agent: disk buffering runs off the async workers, writes one file per priority (max ~1 MB) with one fsync, and keeps its size cached (#38).
- Disk buffer eviction never deletes higher-priority data, no longer spins forever when space is short, and leftover temporary files are removed (#38).

## [0.1.0] - 2026-03-01

### Added
- 13 collectors: CPU, Memory, Disk, Network, Process, Security, Certificates, Logs, OTEL, SDK, Kubernetes, Inventory, Self-metrics
- Linux standard variant with eBPF support (kernel >= 5.8)
- Linux lite variant for IoT/Edge (< 20MB RAM, lz4 compression)
- Windows variant with ETW (replaces eBPF)
- Static musl binaries for Linux (amd64, arm64)
- gRPC + mTLS transport to Kong/AegisOps backend with zstd compression
- Local disk buffer for resilience (512MB default, priority queue: security > heartbeat > metrics > logs)
- Config hot reload every 60s without restart
- Permanent agent_id (UUID v4) persisted on first boot
- Multi-arch Docker image (linux/amd64, linux/arm64)
- One-liner install script
