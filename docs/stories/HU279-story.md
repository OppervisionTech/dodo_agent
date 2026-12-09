# HU279 — Remover crates sem manutenção (rustls-pemfile e unsafe-libyaml)

## Contexto

| Campo | Valor |
|-------|-------|
| Card | Trello, board Dodo Monitoring: [US] Remover crates sem manutenção do dodo_agent (https://trello.com/c/Ki1SQ7M8) |
| Track | **Security-Critical** (Gate 1 aprovado em 2026-12-09; obrigatório neste repo). Toca o enrollment do mTLS e a camada de transporte gRPC com TLS |
| Repos | `dodo_agent`; `dodo_gitops` (tag da imagem no DaemonSet, para validar) |
| Branches | `fix/HU279-crates-sem-manutencao` (story), `fix/HU279-yaml-saphyr` (PR 1), `fix/HU279-tls-pki-types` (PR 2), todas a partir de `develop` (o CLAUDE.md diz main-first, mas o repo trabalha na `develop`; desvio já registrado na HU264) |
| Referências | RUSTSEC-2025-0134 (rustls-pemfile), RUSTSEC-2024-0449 (unsafe-libyaml); HU anterior do serde_json: #76 |

---

## User Story

**Como** time de engenharia da Oppervision
**Quero** o dodo_agent sem dependências sem manutenção
**Para** não depender de código que não recebe correção de segurança, principalmente no TLS do agent, que roda como DaemonSet em todo host monitorado

### Deve
- Ler os PEMs do enrollment (certificado e chave de renovação) pelo `rustls-pki-types`, substituto oficial do `rustls-pemfile`
- Subir o `tonic` de 0.12.3 para 0.13.1, primeira versão sem `rustls-pemfile` e que mantém o `prost` 0.13
- Trocar o `serde_yaml` (deprecated, usa `unsafe-libyaml`) por um parser mantido
- Manter enrollment, renovação de certificado, mTLS e leitura de config com o mesmo comportamento
- Validar no staging, contra o ingestor real

### Não faz parte desta HU
- Subir o `tonic` para 0.14 (tira o `prost` do `tonic` e exige mudar os clientes escritos à mão)
- Trocar o provedor criptográfico (`ring`)

---

## Situação atual (medida em 2026-12-09, `develop` em `e0f0e04`)

- `cargo audit` sem vulnerabilidades desde o #76, mas com 6 avisos:
  - **RUSTSEC-2025-0134**: `rustls-pemfile` 2.2.0 sem manutenção;
  - **RUSTSEC-2024-0449**: `unsafe-libyaml` 0.2.11 sem manutenção;
  - 4 versões yanked: `serde`, `serde_core` e `serde_derive` 1.0.229, `pin-project-lite` 0.2.17.
- **De onde vem o `rustls-pemfile`** (`cargo tree -i`):
  - **direto**: `crates/agent-transport/src/enrollment.rs`, em dois pontos:
    - `cert_needs_renewal()` lê o certificado PEM para checar a validade (`rustls_pemfile::certs`);
    - `refresh_proof()` lê a chave privada que **assina a prova de posse na renovação do certificado** (`rustls_pemfile::private_key`, seguida de `ring::signature::EcdsaKeyPair::from_pkcs8`);
  - **transitivo**: `tonic` 0.12.3, com as features `tls` e `tls-roots`.
- **De onde vem o `unsafe-libyaml`**: `serde_yaml` 0.9.34+deprecated, usado em `crates/agent-config`:
  - `loader.rs`, na leitura da config (`from_str`) e no `config_hash()` (`to_string`);
  - `lib.rs`, no tipo de erro;
  - `watcher.rs`, nos testes.

  O `crates/agent-core` declara o `serde_yaml`, mas não o usa no código.
- **`config_hash()`** é o SHA-256 do YAML serializado. Serve ao watcher local (detecção de mudança) e vai no heartbeat para o backend.
- **gRPC:** o agent não usa `tonic-build`. Tipos e clientes estão escritos à mão em `crates/agent-transport/src/proto/mod.rs`, e os clientes usam `tonic::body::BoxBody`, que a 0.13 removeu.
- **TLS** em `crates/agent-transport/src/tls.rs`: `ClientTlsConfig`, `Certificate`, `Identity`. No lock: `rustls-pki-types` 1.16.0, `rustls` 0.23.46, `tokio-rustls` 0.26.6, `ring` 0.17.14.
- **Testes do enrollment** (6): renovação com certificado ausente, corrompido, expirado e válido; CA privada; refresh recusado refaz o enrollment com a mesma chave; enrollment HTTP real e refresh no restart; respostas rejeitadas não trocam certificados; renovação mantém a chave e prova posse.
- **Staging:** DaemonSet `aegis-agent` nos 3 nós, com a imagem fixada à mão (`sha-bbdbdd4`). Os certificados ficam num hostPath (`/var/lib/rancher/k3s/storage/aegis-agent`), então um restart do pod não refaz o enrollment. O enrollment usa o `DODO_API_KEY` do Secret.

---

## Decisões Técnicas

| # | Decisão | Justificativa | Referência |
|---|---------|---------------|------------|
| D1 | **Dois PRs**: PR 1 YAML (com as yanked) e PR 2 TLS | Risco diferente. O PR do YAML não toca rede nem criptografia e pode entrar antes. O do TLS tem validação mais pesada | — |
| D2 | **`serde-saphyr` 3.x** no lugar do `serde_yaml`. Plano B: `serde_norway` | Rust puro (sem a tradução de C do `unsafe-libyaml`), mantido (versão de 2026-12-06), 22 milhões de downloads em 90 dias. O `serde_norway` resolve o aviso, mas está parado desde 2024-12. O `serde_yaml_ng` **não serve**, porque ainda usa o `unsafe-libyaml`. A API do saphyr não é idêntica à do `serde_yaml`: se faltar serialização para o que o código usa, entra o plano B | crates.io |
| D3 | **Tirar o `serde_yaml` do `agent-core`** | Dependência declarada e sem uso | `crates/agent-core/Cargo.toml` |
| D4 | **Fixtures de referência antes da troca**: com o `serde_yaml` atual, gravar em JSON o resultado do parse de `config/agent.yaml`, `config/agent-dev.yaml` e da config do ConfigMap do staging. Depois da troca, o parse precisa dar exatamente o mesmo JSON | Não dá para manter os dois parsers lado a lado (o antigo, mesmo como dev-dependency, deixaria o aviso no `Cargo.lock`). As fixtures congelam o comportamento atual | — |
| D5 | **`config_hash()` passa a usar o JSON da config** (`serde_json::to_string`), não o YAML | Tira o hash da dependência da biblioteca de YAML. **Custo aceito**: o hash enviado no heartbeat muda uma vez no upgrade, mesmo sem mudança de config. Os consumidores no backend são verificados antes (Task 6) | `loader.rs:168`, `heartbeat.rs:57` |
| D6 | **PEM pelo `rustls-pki-types`** (`PemObject`; na 1.16 não existe feature `pem`: o módulo vem com `alloc`, e a `std` é declarada para o erro implementar `std::error::Error`): `CertificateDer::pem_slice_iter` em `cert_needs_renewal()` e `PrivateKeyDer::from_pem_slice` em `refresh_proof()` | É o substituto indicado pelo próprio projeto rustls, e o crate já está no lock (1.16.0). Mesma semântica: o primeiro certificado válido e a primeira chave privada do arquivo | `enrollment.rs`: `cert_needs_renewal()` e `signing_key()` |
| D7 | **`tonic` 0.13.1** com `tls-ring` e `tls-native-roots` (equivalentes ao `tls` e ao `tls-roots` da 0.12), **sem as features padrão**: `channel`, `server`, `codegen` e `prost`. Fica fora o `router`, que traria o `axum` 0.8 sem uso. O `server` fica porque a 0.13 só converte erro HTTP/2 em código gRPC com ele (sem ele, um REFUSED_STREAM vira `Unknown` e o retry desiste; achado do review do PR 2). Nos clientes de `proto/mod.rs`, `tonic::body::BoxBody` vira `tonic::body::Body` | Menor salto que tira o `rustls-pemfile`. Mantém o `ring` como provedor e o `prost` 0.13 | `Cargo.toml`, `proto/mod.rs:96`, `proto/mod.rs:253` |
| D8 | **Atualizar as yanked** (`cargo update -p serde -p pin-project-lite`) no PR 1 | Versões retiradas do registry, troca de patch dentro do semver | — |
| D9 | **Validação no staging em duas etapas**: (a) PR no dodo_gitops fixando a imagem nova no DaemonSet, com rollout nos 3 nós; (b) num nó só, mover o diretório de certificados para o lado e reiniciar o pod, para provar o enrollment do zero | A etapa (a) prova o mTLS com os certificados que já existem e a leitura de config. A (b) prova o enrollment com o código novo de PEM. A volta é recolocar o diretório e a tag anterior. **Revisado em 2026-12-09:** a etapa (b) não é possível num agent já registrado, porque o ingestor fixa a chave pública por `agent_id` e responde 409 a uma chave nova (ver AC5) |
| D10 | **`parse_yaml` com opções de compatibilidade do `serde-saphyr`**: `null_as_string`, chave duplicada `PassThrough` (vale a última), `<<` como chave comum, só `true`/`false` como bool, sem `_` em número e sem snippet no erro | Achado do review adversarial do PR 1: com as opções padrão, valor vazio ou null em campo string, seção vazia ou com os filhos comentados e chave duplicada viravam erro de parse (o agent não subiria depois do upgrade, T4); o `<<` mudava a config sem erro; e o erro copiava as linhas vizinhas do arquivo, que podem ter segredo. Com as opções, 91 de 92 casos de borda ficam iguais ao `serde_yaml`; a única diferença aceita é `!!int "5000"`, que o novo aceita. Os limites de budget do saphyr (profundidade 64, 250 mil nós, aliases) ficam ligados: nenhuma config real chega perto | `loader.rs`, `tests/parse_compat.rs` |
| D11 | **CA inválida continua falhando fechado** (`check_ca_pem()` em `tls.rs`) e **erro de conexão com a cadeia de causas** | O tonic 0.13 descarta em silêncio o certificado de CA que não parseia (a 0.12 recusava). A confiança não se amplia, mas um `ca.pem` corrompido deixaria de aparecer na montagem do canal. A mensagem de erro do tonic é só "transport error"; com a cadeia aparece o motivo (por exemplo `UnknownIssuer`), o que também prova no SAC1 que a recusa é de TLS | `tls.rs` |

---

## Threat Assessment (STRIDE)

| # | Categoria | Ameaça | Risco | Mitigação |
|---|-----------|--------|-------|-----------|
| T1 | Spoofing | O parser novo de PEM escolhe outra chave ou outro certificado do arquivo, e a prova de posse da renovação sai com a chave errada (renovação recusada, ou identidade errada) | Médio | Mesma semântica (D6). Os testes atuais "renewal keeps private key and refresh proves possession" e "real HTTP enrollment then warm restart refresh" continuam. SAC3 |
| T2 | Tampering | Arquivo PEM corrompido ou adulterado no disco derruba o agent, ou é aceito | Médio | Comportamento atual de falha segura (renovação pedida quando o certificado não lê; erro quando a chave não lê). Teste atual de certificado corrompido, mais SAC2 |
| T3 | Information Disclosure | Mapeamento errado das features de TLS do `tonic` 0.13 muda a verificação do servidor (roots nativas no lugar da CA privada, ou sem verificação) | **Alto** | D7, com as features equivalentes. Teste de que um servidor com certificado fora da CA configurada é recusado (SAC1). O caminho sem TLS continua só com `tls_enabled = false` |
| T4 | Denial of Service | Diferença entre os parsers de YAML faz a config de produção não carregar, e o agent não sobe em nenhum host depois do rollout | **Alto** | Fixtures de referência com as três configs reais (D4, AC2). Rollout primeiro no staging (D9) |
| T5 | Tampering (cadeia de suprimentos) | Crate novo (`serde-saphyr` e dependências) traz código com problema | Médio | Revisar a árvore de dependências nova no PR (SAC4). `cargo audit` limpo. Versões fixadas no `Cargo.lock` |
| T6 | Repudiation | O hash de config muda no upgrade e parece uma mudança de config feita por alguém | Baixo | D5, documentado no PR e no card. Task 6 confere se algum alerta ou auditoria do backend reage ao `config_hash` |

---

## Acceptance Criteria

### AC1 — Audit limpo
**DADO** os dois PRs mergeados na `develop`
**QUANDO** o `cargo audit` roda
**ENTÃO** não aparecem o RUSTSEC-2025-0134, o RUSTSEC-2024-0449 nem avisos de versão yanked, e o `rustls-pemfile`, o `unsafe-libyaml` e o `serde_yaml` não estão no `Cargo.lock`

### AC2 — Config lida igual
**DADO** as fixtures JSON geradas com o `serde_yaml` antes da troca
**QUANDO** o parser novo lê `config/agent.yaml`, `config/agent-dev.yaml` e a config do ConfigMap do staging
**ENTÃO** o resultado é idêntico às fixtures, e um YAML inválido continua retornando erro de config (não panic)

### AC3 — Enrollment igual
**DADO** os 6 testes atuais do enrollment e o teste de TLS do `tls.rs`
**QUANDO** rodam com o código novo
**ENTÃO** passam sem mudar nenhuma expectativa

### AC4 — Staging: mTLS e dados
**DADO** a imagem nova fixada no DaemonSet do staging
**QUANDO** o rollout termina
**ENTÃO** os 3 agents conectam por mTLS ao `grpc.stg.dodo.oppervision.com.br`, os heartbeats chegam e o ingestor recebe envelopes dos 3 hosts em até 10 minutos, sem erro de TLS no log

### AC5 — Staging: PEM novo no enrollment e no refresh (revisado em 2026-12-09)
**DADO** o agent novo num nó do staging
**QUANDO** o pod reinicia com os certificados existentes
**ENTÃO** `cert_needs_renewal()` lê o `agent.pem` real sem pedir enrollment, e o refresh do JWT, assinado com a chave lida por `signing_key()`, é aceito pelo servidor
**E QUANDO** o diretório de certificados não existe
**ENTÃO** o agent pede o enrollment, e o servidor recusa trocar a chave de um `agent_id` já registrado (409 "agent identity conflict"), sem afetar o agent depois que o diretório volta

> Texto original: "um nó com o diretório de certificados movido para o lado; o agent se registra com o `DODO_API_KEY`, grava certificado e chave novos". A premissa estava errada: o ingestor fixa a chave pública de cada `agent_id` (`RegisterAgent`, `ErrAgentIdentityConflict`), então o enrollment do zero só existe para identidade nova. A emissão do certificado do zero fica coberta pelo teste `real_http_enrollment_then_warm_restart_refresh_preserves_identity` (servidor HTTP local). Decisão do dev em 2026-12-09.

### AC6 — CI verde
**DADO** cada PR
**QUANDO** o CI roda
**ENTÃO** os 11 jobs passam (3 variantes, clippy, Windows cross, testes, cobertura, formato, audit)

---

## Security Acceptance Criteria

### SAC1 — Servidor fora da CA é recusado
**DADO** um servidor gRPC local com certificado assinado por uma CA diferente da `ca_cert_path`
**QUANDO** o agent tenta conectar com TLS
**ENTÃO** a conexão falha com erro de TLS, sem fallback para texto puro

### SAC2 — PEM inválido falha seguro
**DADO** arquivos de certificado e de chave vazios, corrompidos ou com o tipo errado (chave no lugar do certificado e vice-versa)
**QUANDO** `cert_needs_renewal()` e `refresh_proof()` os leem
**ENTÃO** `cert_needs_renewal()` retorna `true`, `refresh_proof()` retorna erro, e nada entra em panic

### SAC3 — Prova de posse só com a chave certa
**DADO** a chave do agent e outra chave P-256 qualquer
**QUANDO** a prova de renovação é gerada com o arquivo da chave do agent
**ENTÃO** a assinatura verifica com a chave pública do agent e não verifica com a da outra chave

### SAC4 — Dependências novas revisadas
**DADO** o PR 1
**QUANDO** se compara o `cargo tree` antes e depois
**ENTÃO** o PR lista cada crate novo (nome, versão, licença, downloads), e nenhum aparece no `cargo audit`

---

## Tasks

1. **PR 1, fixtures (primeiro commit):** teste que gera e confere o JSON de referência do parse das três configs com o `serde_yaml` atual. A config do staging é copiada do ConfigMap do dodo_gitops. → AC2
2. **PR 1, troca:** `serde-saphyr` no `agent-config` (`loader.rs`, `lib.rs`, testes do `watcher.rs`), `config_hash()` sobre JSON (D5), remoção do `serde_yaml` do `agent-core` e do workspace, e update das yanked (D8). Se o saphyr não cobrir a serialização usada nos testes, plano B (D2). → AC1 (parte), AC2, SAC4
3. **PR 2, PEM:** `enrollment.rs` com `PemObject` (D6), `rustls-pki-types` (com `std`) e remoção do `rustls-pemfile`. Testes novos de SAC2 e SAC3. → AC3, SAC2, SAC3
4. **PR 2, tonic:** 0.13.1 com `tls-ring` e `tls-native-roots`, `BoxBody` → `Body` em `proto/mod.rs` e ajustes de API que o compilador apontar. Teste de SAC1. → AC1, AC3, SAC1
5. **Review adversarial** de cada PR (2 revisores, checklist de segurança, como exige o CLAUDE.md do repo), seguido de **CI e merge** na `develop`, com aprovação. → AC6
6. **Hash de config:** conferir no backend (`dodo_health_monitor`, `dodo_ingestor`, `dodo_query_api`, `dodo_dashboard`) quem lê o `config_hash` do heartbeat e se uma mudança dele dispara alerta ou auditoria. → T6
7. **Staging:** PR no dodo_gitops com a tag nova no DaemonSet; validar o AC4; depois, num nó só, o AC5 (com cópia do diretório de certificados para a volta). → AC4, AC5
8. **Fechar:** marcar o card no Trello e registrar no PR o resultado do staging.

---

## Arquivos Envolvidos

**dodo_agent**
- `docs/stories/HU279-story.md` (este arquivo)
- `Cargo.toml`, `Cargo.lock`
- `crates/agent-config/Cargo.toml`, `crates/agent-config/src/{loader.rs,lib.rs,watcher.rs}`
- `crates/agent-config/tests/fixtures/*.json` e o teste de referência (novos)
- `crates/agent-core/Cargo.toml`
- `crates/agent-transport/Cargo.toml`, `crates/agent-transport/src/{enrollment.rs,tls.rs,proto/mod.rs}`

**dodo_gitops**
- `clusters/staging/apps/aegis-agent/daemonset.yaml` (tag da imagem)

---

## Dev Notes

### Padrões a seguir
- Rodar `cargo clippy` nas 3 combinações de feature (`--features linux`, `--no-default-features --features lite`, `--no-default-features --features windows`) e o Windows cross (`--target x86_64-pc-windows-gnu`), como no CI.
- `RUSTFLAGS="-D warnings"`, como no CI.
- Testes e build em container `rust:1` quando a máquina não tem toolchain (padrão usado no #76).
- Sem `unwrap()` em código de produção (CLAUDE.md do repo): `?` ou `expect()` com mensagem.
- Commits `fix(...)`/`test(...)`/`chore(deps)` com `Refs: HU279`.

### Cadeia de suprimentos do `serde-saphyr` (review do PR 1)
- O `serde-saphyr` e o `granit-parser` têm um único dono no crates.io. A 3.0.0 saiu em 2026-12-06, o `granit-parser` 3.0.0 foi yanked e trocado pela 3.0.1 no mesmo dia, e foram três majors entre setembro e dezembro de 2026. O `Cargo.lock` fixa versão e checksum; atualizar só com revisão do diff.
- Entram no binário, via `encoding_rs`, dois crates com `unsafe` (SIMD): `simdutf8` e `core_detect` (este só em x86). O `arraydeque` (buffer do parser) também tem `unsafe` e está sem release desde 2023.
- Próximo passo sugerido, fora desta HU: `cargo deny` ou `cargo vet` no CI.
- Gravador dos casos de compatibilidade: fica fora do repo, porque precisa do `serde_yaml` (que não pode voltar ao `Cargo.lock`). Para gravar casos novos, um projeto descartável com `serde_yaml = "=0.9.34"` e o `agent-config` por path.

### NÃO fazer (anti-patterns)
- Manter o `serde_yaml` como dev-dependency para comparar parsers: o aviso continua no `Cargo.lock`.
- Usar `serde_yaml_ng` ou `serde_yml`: o primeiro ainda usa o `unsafe-libyaml`, e o segundo tem histórico de problemas.
- Mudar a feature de TLS para algo que não use o `ring` sem decisão explícita.
- Rollout do agent fora do staging nesta HU.

---

## Story History

- **2026-12-09:** o #76 corrigiu os advisories do `serde_json` (RUSTSEC-2026-0650 e outros). O mesmo `cargo audit` mostrou os dois crates sem manutenção, que viraram esta HU.
- **2026-12-09, review adversarial do PR 1 (#77):** dois revisores acharam a regressão de parse das opções padrão do saphyr (D10), o snippet com linhas vizinhas no erro, dois crates com `unsafe` faltando na tabela do SAC4 e um teste do hash que pegava o bug só por probabilidade. Tudo corrigido no PR. Também acharam que o hash do `serde_yaml` já variava entre processos (bug anterior, corrigido pelo D5 e pelo `sort_all_objects()`). Ficaram fora do escopo: o `config_hash` do heartbeat não é atualizado depois de um hot reload e o hash inicial inclui os overrides `DODO_*`, que o watcher não inclui.
- **2026-12-09, review adversarial do PR 2 (#78):** dois revisores confirmaram paridade exata do PEM (fuzz de 3 milhões de entradas, 0 diferenças) e mTLS real funcionando no tonic 0.13. Corrigido no PR: feature `server` de volta (D7), CA inválida falhando fechado e cadeia de causas no erro (D11), erro da chave sem a chave (o `{:?}` levava a chave em bytes; já acontecia antes), e testes que pegam quatro mutações do T1 que passavam. Fora do escopo, anterior à HU: o `connect_timeout` do tonic só limita o TCP, e um servidor que não responde ao handshake TLS trava o transporte; e, com arquivos de chave fora do padrão (label desconhecido antes, BOM), o CSR e a prova podem sair de chaves diferentes.
- **2026-12-09, validação no staging** (imagem `sha-5166c09`, dodo_gitops#56):
  - AC4 ok:
    - rollout nos 3 nós sem restart nem erro;
    - mTLS funcionando: em 10 min, os agents enviaram 138, 126 e 127 lotes, e o ingestor processou 138, 127 e 127;
    - health monitor recebendo heartbeats (12/min, 6 agents);
    - o "config change detected" foi de cerca de 5 a cada 10 min para 0, o que confirma o D5 em produção;
    - ConfigMap do staging idêntico à fixture.
  - AC5, no nó `bvn`:
    - sem os certificados, o agent pediu enrollment e recebeu 409 (key pinning);
    - o diretório original foi restaurado (mesmo SHA-256), e a chave órfã gerada no teste foi removida do disco;
    - o JWT refresh de cada boot validou o `signing_key()` de ponta a ponta;
    - o AC5 foi revisado (acima).
