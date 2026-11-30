# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.6](https://github.com/OppervisionTech/dodo_agent/compare/v0.3.5...v0.3.6) (2026-11-30)


### Bug Fixes

* **deps:** url 2.5.9 (RUSTSEC-2026-0592) ([f3908e7](https://github.com/OppervisionTech/dodo_agent/commit/f3908e7cee4726e30eac6a0f33d6bb35325e13bc))
* **otel:** decode OTLP histogram count and buckets as fixed64 ([b49f563](https://github.com/OppervisionTech/dodo_agent/commit/b49f563929c3795d5c38a40afa6e4190d40e2df3))

## [Unreleased]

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
