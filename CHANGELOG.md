# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0](https://github.com/OppervisionTech/dodo_agent/compare/v0.4.0...v0.5.0) (2026-12-24)


### Features

* **release:** publica só no GHCR e grava image.digest no PR do chart ([#106](https://github.com/OppervisionTech/dodo_agent/issues/106)) ([0005320](https://github.com/OppervisionTech/dodo_agent/commit/00053204ab635ee362509453ce55b9297ad70857))

## [0.4.0](https://github.com/OppervisionTech/dodo_agent/compare/v0.3.6...v0.4.0) (2026-12-23)


### Features

* **agent:** DODO_ENROLLMENT_CA_FILE for enrollment behind a private CA ([a8ec5ac](https://github.com/OppervisionTech/dodo_agent/commit/a8ec5ac085705dec0028fcd70915f64930ca4aaf))
* **agent:** per-statement stats for PostgreSQL and MySQL ([c6c7e95](https://github.com/OppervisionTech/dodo_agent/commit/c6c7e957d8d35dee94f0f8955a0a367f8bf75adc))
* **db:** per-statement stats for PostgreSQL (pg_stat_statements) and MySQL (digests) ([6aa2cfd](https://github.com/OppervisionTech/dodo_agent/commit/6aa2cfd799b79cc91e06e9006f7292afd9ed3f27))
* **enrollment:** trust an optional private CA via DODO_ENROLLMENT_CA_FILE ([c147647](https://github.com/OppervisionTech/dodo_agent/commit/c147647b0d013a90e63de32c436b67adf35d478a))
* **HU280:** aplicar a config nova sem restart e reportar o hash efetivo ([0727a03](https://github.com/OppervisionTech/dodo_agent/commit/0727a03c8ba5f7f28d0fecb793c5413c34168324))
* **HU280:** hot reload da config e config_hash efetivo no heartbeat ([cb4f337](https://github.com/OppervisionTech/dodo_agent/commit/cb4f3376e16eb79e81741529839c3b3c3b59188f))
* **HU280:** loader e watcher com config efetiva, overrides e hash Result ([71f52ee](https://github.com/OppervisionTech/dodo_agent/commit/71f52ee3d7abfbb17c8c55018e966b1857b013c8))
* **HU280:** Supervisor reconcilia coletores um a um ([6c72d2f](https://github.com/OppervisionTech/dodo_agent/commit/6c72d2f573592b2bcd6c7c2a4e3974a30e84c648))


### Bug Fixes

* **deps:** serde_json 1.0.157 (RUSTSEC-2026-0650, -0649, -0659) ([de865b5](https://github.com/OppervisionTech/dodo_agent/commit/de865b515affe666130139546445dcbe7a2572fe))
* **deps:** serde_json 1.0.157 (RUSTSEC-2026-0650, -0649, -0659) ([f2a0186](https://github.com/OppervisionTech/dodo_agent/commit/f2a0186ab5f3e9416be2263ad31c98dbfcc1bd38))
* **HU279:** códigos gRPC dos resets HTTP/2, CA inválida e causa do erro ([3664844](https://github.com/OppervisionTech/dodo_agent/commit/366484420059abe07e5fa3409ceb74f69dc86bb4))
* **HU279:** config_hash sobre JSON canônico ([cb5fcc2](https://github.com/OppervisionTech/dodo_agent/commit/cb5fcc22d4dd5400213cb5a737918417cb89fb74))
* **HU279:** erro da chave sem a chave; testes do T1 que pegam mutantes ([16086eb](https://github.com/OppervisionTech/dodo_agent/commit/16086eb98689843a0754649b934d74370f1238dc))
* **HU279:** ordenar as chaves no config_hash ([0441e42](https://github.com/OppervisionTech/dodo_agent/commit/0441e42f6aa8ffb5263dc3bb1d7f5f93263e7e1d))
* **HU279:** parse_yaml compatível com o serde_yaml 0.9 ([d117eea](https://github.com/OppervisionTech/dodo_agent/commit/d117eeab83b0fcf4c11c0b4af5f382d02d325ca1))
* **HU280:** achados do review de concorrência do [#80](https://github.com/OppervisionTech/dodo_agent/issues/80) ([1787fc9](https://github.com/OppervisionTech/dodo_agent/commit/1787fc9ac62091a4a25cb76c17426e40d8071203))
* **HU280:** achados do review de segurança do [#80](https://github.com/OppervisionTech/dodo_agent/issues/80) ([76ddb69](https://github.com/OppervisionTech/dodo_agent/commit/76ddb69e1bd16a1d9461db3c30e475ea5f5f5e54))
* **HU281:** envio cancelável e dreno do shutdown limitado ([dbc3a73](https://github.com/OppervisionTech/dodo_agent/commit/dbc3a73121875c3839b691562793464e70409a4b))
* **HU281:** ordem do laço, tolerância de 2 s e orçamento do dreno ([5f89be0](https://github.com/OppervisionTech/dodo_agent/commit/5f89be07dd72090834a0209b6fa2ed200cb5b0e9))
* **HU281:** prazo de 10 s para o connect gRPC inteiro ([f1590a6](https://github.com/OppervisionTech/dodo_agent/commit/f1590a6cdc3efaf7eb39a33babf0cec6300ccb25))
* **HU281:** prazo de 10 s para o connect gRPC inteiro e envio cancelável ([0e9df68](https://github.com/OppervisionTech/dodo_agent/commit/0e9df684c719dc54caafc5bb8c8fe10935849ea9))
* **HU281:** prazo por tentativa e upstream mudo sem retry ([0864f31](https://github.com/OppervisionTech/dodo_agent/commit/0864f3170dc4a40cdb0af1bd5830f8723fcf8993))
* **HU285:** recusa definitiva do ingestor sem buffer nem replay, com sondas e backoff ([#85](https://github.com/OppervisionTech/dodo_agent/issues/85)) ([42f70c3](https://github.com/OppervisionTech/dodo_agent/commit/42f70c3d1daadec48921072b22a068a592ee5cd0))
* **HU286:** intervalos dos coletores pela config e retime sem restart ([#87](https://github.com/OppervisionTech/dodo_agent/issues/87)) ([0e08c6d](https://github.com/OppervisionTech/dodo_agent/commit/0e08c6ddedbbc15a17f21330c0b51a7d820dc468))
* **HU287:** identidade do host publicada sem corrida no primeiro início ([#84](https://github.com/OppervisionTech/dodo_agent/issues/84)) ([0723c4d](https://github.com/OppervisionTech/dodo_agent/commit/0723c4df88eaea1b1c1df3a5af8b824985a78d1e))
* **HU292:** captura de log dos testes do watcher sem corrida com o cache do tracing ([#89](https://github.com/OppervisionTech/dodo_agent/issues/89)) ([d1b9c68](https://github.com/OppervisionTech/dodo_agent/commit/d1b9c684f2e2eb7c82a106048c416e28792dff84))
* **HU301:** identidade do host resolvida uma vez por processo ([#91](https://github.com/OppervisionTech/dodo_agent/issues/91)) ([8e2c185](https://github.com/OppervisionTech/dodo_agent/commit/8e2c1854f0cc614bf4cdfc42f4fbbfb0184d2f43))
* **HU306:** identidade do agent criada sem sobrescrever ([#93](https://github.com/OppervisionTech/dodo_agent/issues/93)) ([0ff71af](https://github.com/OppervisionTech/dodo_agent/commit/0ff71af934f681e781d7a57141464002f7e1767a))
* **HU307:** agent recusado no boot não reinicia em ciclo ([#94](https://github.com/OppervisionTech/dodo_agent/issues/94)) ([1d01c23](https://github.com/OppervisionTech/dodo_agent/commit/1d01c23b3db4e4bcc9e85d9f560bd5b760e8b27d))
* **HU311:** reabrir o stream de comandos quando o JWT é renovado ([#95](https://github.com/OppervisionTech/dodo_agent/issues/95)) ([ab7498c](https://github.com/OppervisionTech/dodo_agent/commit/ab7498c97e2b73a3ff1203dece10cdc8cb5c1d45))
* **release:** chart-bump confere a versão do chart no GHCR (dGvyZVta) ([ebd0723](https://github.com/OppervisionTech/dodo_agent/commit/ebd07237550c65c5675e5ee69b748b602b629220))
* **release:** chart-bump confere a versão do chart no GHCR, não em tag git ([710a289](https://github.com/OppervisionTech/dodo_agent/commit/710a2895748fca5bb6aad06079ce8e78eb22f46d))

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
