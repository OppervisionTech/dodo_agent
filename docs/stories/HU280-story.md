# HU280 — Hot reload da config e `config_hash` do heartbeat

## Contexto

| Campo | Valor |
|-------|-------|
| Card | Trello, board Dodo Monitoring: [US] Hot reload e config_hash do dodo_agent: aplicar a config nova e reportar o hash certo (https://trello.com/c/5EscP8Nc) |
| Track | **Security-Critical** (obrigatório neste repo). Muda em tempo de execução o que o agent coleta e como faz redaction |
| Repos | `dodo_agent`; `dodo_gitops` (tag da imagem e ConfigMap, para validar) |
| Branch | `fix/HU280-hot-reload`, a partir de `develop` (o repo trabalha na `develop`; desvio do main-first já registrado na HU264) |
| Referências | Achados do review adversarial do #77 (HU279); validação da HU279 no staging (`docs/stories/HU279-story.md`, Story History) |

---

## User Story

**Como** time de SRE/plataforma que opera os agents
**Quero** que a mudança no arquivo de config do agent seja aplicada sem restart e que o `config_hash` do heartbeat mostre a config que está de fato em uso
**Para** confiar no hot reload e conseguir detectar agent com config desatualizada pelo hash

### Deve
- Aplicar a config nova quando o watcher detecta mudança, sem restart
- Atualizar o `config_hash` do heartbeat a cada reload aplicado
- Calcular o hash do boot e o do watcher sobre a mesma base
- Não esconder erro de serialização no `config_hash`
- Decidir o que acontece com arquivo de config presente mas vazio

### Não faz parte desta HU
- Config remota (`AgentConfigService`): não existe servidor em nenhum repo.
- Offset do coletor de logs entre restarts do processo. Hoje o agent relê os arquivos de log a cada boot. É outro problema, com card próprio se o time quiser.
- O campo `labels` da config: não é usado por nenhum código de produção (só testes). Fica como está.
- O `interval_seconds` dos coletores: também não é usado (item 9). Honrar o intervalo muda a cadência do staging em regime normal e ficou para o card https://trello.com/c/PDYcGLqz (decisão do dev em 2026-12-09, já na implementação).

---

## Situação atual (medida em 2026-12-09, `develop` em `5166c09`)

1. **O hot reload detecta e não aplica nada.** O watcher publica a config nova num `watch::channel` cujo receptor é descartado (`_config_rx` em `src/main.rs:343`). Os coletores, o scheduler, a redaction e o logging são montados uma vez no boot e nunca leem o canal. Uma mudança no arquivo só vale depois de um restart, apesar do log "config change detected, applying hot reload".
2. **O `config_hash` do heartbeat nunca muda depois do boot.** Ele é gravado em `agent_state.config_hash` uma vez só (`src/main.rs:188-195`).
3. **Bases diferentes para o hash.** O hash do boot vem de `load_or_default()`, que aplica os overrides `DODO_ENDPOINT`, `DODO_ENROLLMENT_ENDPOINT`, `DODO_ENV` e `DODO_VERSION`. O watcher usa `load_from_file()`, sem eles. Com algum override ligado, o primeiro poll já vê "mudança". O staging não usa esses overrides; instalações com `DODO_ENDPOINT` usam.
4. **A checagem de "campos que exigem restart" não funciona.** Em `watcher.rs` (`check_for_changes`), ela relê o mesmo arquivo e compara a config nova com ela mesma, então nunca avisa quando o endpoint ou o TLS mudam.
5. **Falha silenciosa no hash.** `config_hash()` usa `unwrap_or_default()`: se a serialização falhar, toda config vira o mesmo hash, sem aviso. Hoje não falha.
6. **Arquivo vazio sobe com os defaults.** Um arquivo presente mas vazio, só com comentários ou só com `---` carrega os defaults e passa no `validate()`. Os defaults apontam para o staging. O comentário do `load_or_default()` diz que arquivo presente e inválido nunca deve subir em outro ambiente.
7. **Recriar o coletor de logs relê tudo.** O coletor guarda em memória o offset de cada arquivo e começa do zero. No staging, cada boot gera de 14 a 20 WARN "log rate limit reached" por pod (validação da HU279). Recriar todos os coletores a cada reload duplicaria logs.
8. **Antes da HU279, o reload espúrio acontecia a cada poll.** O hash do `serde_yaml` dependia da ordem do `HashMap`, e o staging registrava cerca de 5 "config change detected" a cada 10 minutos. A HU279 corrigiu o hash, e no staging esse número caiu para 0.

9. **O `interval_seconds` da config é ignorado.** O `run_collector` usa `collector.interval()`, fixo no código de cada coletor. Os instaladores usam os mesmos valores do código, mas o staging pede outros (por exemplo, `cpu` a 15 s, que roda a 5 s).

Nada disso alerta errado hoje: nenhum serviço do backend compara o `config_hash`. O `dodo_health_monitor` registra `agent_config_outdated_total`, mas não incrementa.

---

## Decisões Técnicas

| # | Decisão | Justificativa | Referência |
|---|---------|---------------|------------|
| D1 | **Reconciliação por coletor no scheduler.** Cada coletor roda com um token filho. Na config nova, para só os coletores removidos ou com `CollectorLocalConfig` diferente, sobe os novos ou alterados, e deixa os inalterados rodando | Recriar todos os coletores a cada reload releria os logs (item 7) e zeraria o estado dos outros coletores. Alternativa descartada: recriar o registry inteiro | `crates/agent-core/src/scheduler.rs`, `src/main.rs` (`register_collectors`) |
| D2 | **O que vale sem restart**: `collectors` (entrar ou sair da lista, `enabled` e `parameters`; o `interval_seconds` não é usado, item 9), `logging.level` e `redaction_patterns`. **O que exige restart**: `endpoint.*`, `tls.*`, `enrollment_endpoint`, `buffer.*`, `config_pull_interval_seconds`, `health.*` e `agent_id_path` | Os campos de restart mexem em conexão, identidade, certificados ou estado em disco. Trocá-los em tempo de execução é risco de segurança e de perda de dado. Ficam com WARN listando **só os nomes** dos campos | `crates/agent-config/src/watcher.rs` |
| D3 | **Config efetiva e hash.** O agent guarda a config efetiva: a antiga, com os campos da D2 que valem sem restart trocados pelos novos. O heartbeat reporta o hash da efetiva. Com campo de restart pendente, a efetiva difere do arquivo, e um backend que compare hashes vai ver a divergência | É o que o `heartbeat.proto` define: "hash of the currently active configuration" | `crates/agent-core/src/lib.rs` (`AgentState.config_hash`) |
| D4 | **Mesma base para o hash.** Extrair `apply_env_overrides()` do `load_or_default()`. O watcher carrega o arquivo e aplica os mesmos overrides antes de comparar | Corrige o item 3 sem mudar o que os overrides fazem | `crates/agent-config/src/loader.rs` |
| D5 | **`config_hash()` devolve `Result`.** Erro de serialização vira WARN no watcher, e a config atual continua | Corrige o item 5 | `loader.rs` |
| D6 | **Arquivo presente sem nenhuma chave é erro de config.** No boot, o agent não sobe e diz por quê. No reload, mantém a config atual. Arquivo ausente continua usando os defaults mais os overrides, como hoje | Os defaults apontam para o staging: subir assim mandaria dado de cliente para o ambiente errado. Os instaladores (`get.sh`, `install.sh`, Helm) sempre escrevem a config completa. **Alternativa para o Gate 2:** manter o comportamento atual e só logar WARN | `loader.rs` (`load_or_default`) |
| D7 | **Logging com `tracing_subscriber::reload`** em volta do `EnvFilter`. `RUST_LOG`, quando definido, continua com precedência, e o reload não muda o nível | Sem o handle de reload não dá para trocar o nível. O staging (DaemonSet) e as instalações do `get.sh` (unit systemd) definem `RUST_LOG=info`, então nelas o `logging.level` do arquivo não vale nem no boot | `src/main.rs` (`init_tracing`) |
| D8 | **Redaction.** Com `redaction_patterns` diferente, o agent monta um `RedactionEngine` novo e recria só os coletores que o recebem (hoje, o de processos). Os padrões embutidos continuam sempre ativos | O engine é passado por `Arc` na criação do coletor. Recriar o coletor de processos não perde estado relevante | `crates/agent-collectors/src/process.rs`, `crates/agent-core/src/redaction.rs` |
| D9 | **Validação no staging**: PR no dodo_gitops com a tag nova; depois, desligar e religar um coletor no ConfigMap (não o `logging.level`, por causa do `RUST_LOG`; nem o intervalo, item 9) e conferir que o pod não reinicia, que o agent loga o hash efetivo novo e que os envelopes do coletor param e voltam | Prova o hot reload de ponta a ponta. A volta é reverter o ConfigMap e a tag | — |
| D10 | **Caminhos novos e o coletor `security` exigem restart** (decisão do dev em 2026-12-09, no review do #80). Qualquer mudança na entrada `security` (ligar, desligar, entrar ou sair da lista, parâmetros) e qualquer mudança que faça um coletor ler caminhos novos (`paths`, `scan_paths`, `monitored_files`, `seen_ports_path`) não é aplicada: WARN com o nome da entrada (`collectors.logs#0`), e a config efetiva fica com a versão em execução. Parar de ler (desligar ou remover a entrada) vale sem restart | O review mostrou que, com hot reload, quem edita a config passaria a ler qualquer arquivo legível pelo agent (no staging o pod roda como root; o `get.sh` dá `CAP_DAC_READ_SEARCH`) e a zerar a baseline de integridade do `security` em até 60 s, sem o restart visível que antes era necessário | `watcher.rs` (`classify_collectors`) |

---

## Threat Assessment (STRIDE)

| # | Ameaça | Cenário | Risco | Mitigação |
|---|--------|---------|-------|-----------|
| T1 | Tampering | Quem altera o arquivo de config (acesso ao host ou ao ConfigMap) muda o que o agent coleta sem restart | Médio | O hot reload só antecipa o que já valeria no próximo restart. Passa pelo mesmo `validate()` do boot. Endpoint, TLS e enrollment exigem restart (D2, SAC1). Log INFO com hash antigo, hash novo e os nomes dos campos aplicados. Caminhos novos e o coletor `security` exigem restart (D10) |
| T2 | Denial of Service | Config inválida no reload para coletores e o agent fica sem coletar | Médio | O agent valida e monta os coletores novos **antes** de parar os antigos. Se algo falha, fica tudo como estava (SAC3) |
| T3 | Denial of Service | Arquivo editado várias vezes recria coletores em laço, ou o reload duplica logs | Baixo | Só aplica com hash diferente; reconciliação por coletor (D1); o coletor de logs só é recriado se a config dele mudar |
| T4 | Information Disclosure | Um reload remove padrões de redaction e dado sensível passa a sair do host | Médio | Os padrões embutidos ficam sempre ativos (SAC4). A troca dos padrões configurados é logada (quantidade antes e depois, sem os padrões) |
| T5 | Information Disclosure | O log do reload imprime valores da config (parâmetros de coletor podem ter DSN, senha, token) | Médio | O log traz só hashes e nomes de campos, nunca valores (SAC2) |
| T6 | Repudiation | Config muda sem rastro | Baixo | INFO no reload ("config reload applied", com hash e chaves dos coletores) e hash efetivo no heartbeat (D3). Nenhum serviço do backend guarda o `config_hash` hoje, então o rastro é o log local do agent |
| T7 | Elevation of Privilege | Parâmetros de caminho mudam em tempo de execução: o coletor de logs leria qualquer arquivo legível pelo agent (root no pod; `CAP_DAC_READ_SEARCH` no `get.sh`) e o `security` gravaria em outro caminho | Alto (antes do D10) | D10: caminhos novos e o coletor `security` só com restart. Outros parâmetros não ganham acesso novo |

---

## Acceptance Criteria

### AC1 — Coletor muda sem restart
**DADO** o agent rodando com os coletores `cpu` e `logs` ligados
**QUANDO** o arquivo muda um parâmetro de um coletor, ou liga ou desliga um coletor
**ENTÃO** no poll seguinte a mudança vale sem reiniciar o processo, e o coletor `logs`, que não mudou, continua a mesma task (não relê arquivos)

### AC2 — Nível de log sem restart
**DADO** o agent sem `RUST_LOG`
**QUANDO** `logging.level` muda de `info` para `debug`
**ENTÃO** as mensagens `debug` passam a aparecer sem restart. Com `RUST_LOG` definido, o nível não muda, e um INFO diz por quê

### AC3 — Hash do heartbeat
**DADO** um reload aplicado
**QUANDO** o próximo heartbeat sai
**ENTÃO** ele traz o hash da config efetiva. Sem mudança no arquivo, incluindo um agent com `DODO_ENDPOINT` ou `DODO_ENV`, nenhum poll registra "config change detected"

### AC4 — Campos que exigem restart
**DADO** o agent rodando
**QUANDO** o arquivo muda `endpoint.address`, `tls.*`, `enrollment_endpoint` ou `buffer.*`
**ENTÃO** a mudança não é aplicada, um WARN lista os nomes dos campos, e o hash reportado continua o da config efetiva

### AC5 — Config inválida ou vazia
**DADO** o agent rodando
**QUANDO** o arquivo passa a ter YAML inválido, um valor que não passa no `validate()` ou nenhuma chave
**ENTÃO** a config atual continua, com WARN. No boot, um arquivo presente sem chaves impede a subida com erro claro (D6)

### AC6 — Hash sem falha silenciosa
**DADO** uma config que não serializa
**QUANDO** o hash é calculado
**ENTÃO** volta erro, e o watcher não troca a config nem registra um hash vazio

### AC7 — Staging
**DADO** a imagem nova no DaemonSet do staging
**QUANDO** o ConfigMap desliga um coletor (por exemplo, `self_metrics`) e depois o liga de novo
**ENTÃO** em até 2 polls (120 s) o agent registra o reload aplicado com o hash efetivo novo, os envelopes do coletor param e voltam no ingestor e o `restartCount` dos pods não muda. O health monitor não guarda o `config_hash`, então o hash no heartbeat é provado pelo teste do AC3, não pelo staging

### AC8 — CI verde
**DADO** o PR
**QUANDO** o CI roda
**ENTÃO** os 11 jobs passam

---

## Security Acceptance Criteria

### SAC1 — Conexão e identidade nunca mudam em tempo de execução
**DADO** um reload que altera `endpoint.address`, `tls.ca_cert_path`, `tls.client_cert_path`, `tls.client_key_path`, `tls.verify_server` ou `enrollment_endpoint`
**QUANDO** o reload é processado
**ENTÃO** o canal gRPC, o enrollment e a config efetiva continuam com os valores antigos

### SAC2 — Log do reload sem valores
**DADO** uma config com parâmetro de coletor contendo um segredo
**QUANDO** o reload é aplicado ou recusado
**ENTÃO** nenhuma linha de log contém o valor; só hashes e nomes de campos

### SAC3 — Reload que falha não para nada
**DADO** uma config nova em que um coletor não consegue ser criado (por exemplo, um parâmetro inválido)
**QUANDO** o reload é processado
**ENTÃO** todos os coletores antigos continuam rodando e a config efetiva não muda

### SAC4 — Redaction embutida sempre ativa
**DADO** um reload que remove todos os `redaction_patterns`
**QUANDO** o coletor de processos gera o próximo envelope
**ENTÃO** os padrões embutidos continuam aplicados

### SAC5 — Caminhos novos e `security` só com restart (D10)
**DADO** o agent rodando com os coletores `logs` e `security`
**QUANDO** o arquivo muda `logs.paths`, adiciona um coletor com caminho, ou liga, desliga, remove ou muda um parâmetro do `security`
**ENTÃO** nada disso é aplicado, um WARN cita só a entrada (`collectors.logs#0`) e a config efetiva continua com a versão em execução; desligar o `logs` vale sem restart


---

## Tasks

1. **Loader** (D4, D5, D6): `apply_env_overrides()`, carga efetiva do arquivo, `config_hash()` com `Result`, arquivo sem chaves vira erro. Testes RED primeiro. → AC3, AC5, AC6
2. **Watcher** (D2, D3): comparar com a config efetiva (não com o arquivo de novo), separar campos sem restart dos que exigem restart, logar só nomes e hashes. → AC4, AC5, SAC1, SAC2
3. **Scheduler** (D1): reconciliação por coletor com token filho, montando os novos antes de parar os antigos. → AC1, SAC3
4. **main.rs** (D3, D7, D8): consumir o canal do watcher, aplicar a reconciliação, o reload do nível de log e a redaction nova, e atualizar `agent_state.config_hash`. → AC1, AC2, AC3, SAC4
5. **Testes de integração** dos ACs e SACs, com o arquivo de config num diretório temporário.
6. **Review adversarial** (2 revisores, checklist de segurança), CI e merge na `develop`, com aprovação. → AC8
7. **Staging** (D9): tag nova no DaemonSet, coletor desligado e religado no ConfigMap, conferência do `restartCount`, do log de reload e dos envelopes no ingestor. → AC7
8. **Fechar**: card no Trello e resultado do staging na story.

---

## Arquivos Envolvidos

**dodo_agent**
- `docs/stories/HU280-story.md` (este arquivo)
- `crates/agent-config/src/{loader.rs,watcher.rs,lib.rs}`
- `crates/agent-core/src/{scheduler.rs,registry.rs,lib.rs}`
- `src/main.rs`
- Testes novos em `crates/agent-config`, `crates/agent-core` e `src/main.rs`

**dodo_gitops** (validação)
- `clusters/staging/apps/aegis-agent/daemonset.yaml` (tag da imagem)
- `clusters/staging/apps/aegis-agent/configmap.yaml` (coletor desligado e religado para o AC7)

---

## Dev Notes

### Padrões a seguir
- TDD: teste RED antes de cada mudança, como na HU279.
- Clippy nas 3 features (`--features linux`, `--no-default-features --features lite`, `--no-default-features --features windows`) com `RUSTFLAGS="-D warnings"`, e o cross Windows, como no CI.
- Testes e build em container `rust:1` quando a máquina não tem toolchain.
- Sem `unwrap()` em código de produção: `?` ou `expect()` com mensagem.
- Commits com `Refs: HU280`.

### NÃO fazer (anti-patterns)
- Recriar todos os coletores a cada reload (duplica logs; item 7).
- Aplicar em tempo de execução endpoint, TLS, enrollment ou buffer.
- Logar valores da config no reload (só nomes de campos e hashes).
- Usar `std::process::exit` para "recarregar" reiniciando o processo.
- Parar os coletores antigos antes de os novos estarem montados.

---

## Story History

- **2026-12-09, HU279:**
  - O review adversarial do #77 achou os itens 2, 3, 5 e 6 da situação atual. Ao conferir o código, apareceram o item 1 (canal descartado) e o 4 (checagem de restart comparando a config com ela mesma).
  - A HU279 corrigiu o hash instável (`sort_all_objects()`), e a validação no staging confirmou o fim do reload espúrio. Ela também mostrou a releitura dos logs no boot (item 7).
- **2026-12-09, Gate 2 aprovado** (com o D6). Já na implementação, apareceu o item 9: o `interval_seconds` nunca foi usado. O dev decidiu deixar o intervalo fora desta HU (card https://trello.com/c/PDYcGLqz). O AC1, o AC7, o D2 e o D9 passaram a usar ligar e desligar coletor e mudança de parâmetro.
- **2026-12-09, review adversarial do #80 (segurança):**
  - Bloqueador corrigido: recarregar o coletor `otel` derrubava o receptor OTLP (4317/4318) até o restart, porque o coletor novo, montado antes de o antigo parar (T2), encontrava a porta ocupada. Os servidores OTLP agora tentam o bind de novo por até 5 s; teste de regressão com o coletor real.
  - SAC2: as mensagens do `validate()` passaram a citar posições (`redaction_patterns[1]`, `collectors[0]`), não valores; nome de coletor desconhecido também vai por posição.
  - O `interval_seconds`, que não é usado, saiu da impressão digital do coletor (mudar só ele recriava o coletor e relia os logs).
  - D6 ganhou checagem sobre o valor parseado (`{} # c`, `%YAML 1.2`, `!!map {}`).
  - D10 (caminhos novos e `security` só com restart), por decisão do dev.
  - Menores: o label dos padrões de redaction deixou de vazar memória a cada troca; `is_hot_reloadable`/`requires_restart`, públicas, sem uso e contrárias ao D2, foram removidas.
  - Limitações registradas: o watcher grava a config efetiva antes de o runtime aplicá-la (se o `apply` falhar, o watcher só tenta de novo quando o arquivo mudar; hoje o `apply` não tem caminho de falha alcançável, porque o `validate()` já compila os padrões e o `build_collector` não falha); e o `load_effective` valida depois dos overrides `DODO_*`, então um valor inválido no arquivo, coberto por um override, só aparece quando o override sai.
- **2026-12-09, review adversarial do #80 (concorrência):** confirmou a correção do OTLP. Corrigido no PR:
  - Supervisor: chave repetida não deixa mais task órfã (a primeira vence); task de coletor que morreu (panic) é recriada no reconcile seguinte em vez de seguir como ativa; parar um coletor num reload dá 2 s para a passada em andamento terminar (envelopes esperando canal cheio) antes do abort. O shutdown continua abortando na hora.
  - O bind do OTLP tenta até o cancelamento, com backoff de até 1 s e um WARN se a porta seguir ocupada.
  - Runtime: o coletor recebe sempre o engine de redaction guardado no runtime (volta ao anterior se o reconcile falhar); o hash é publicado antes de os coletores subirem no boot.
  - Testes que faltavam (mutações que passavam): ponta a ponta com o binário (o arquivo muda, o coletor novo reporta sem restart, o log diz "config reload applied") e o `apply` aplicando o `logging.level` pelo handle.
  - Achado anterior à HU, exposto pelo teste novo: sem `/etc/machine-id`, dois agents que sobem juntos no mesmo host disputam o arquivo de identidade do host (`agent-platform`, `read_or_generate_persisted`), e o perdedor pode lê-lo ainda vazio e abortar. O teste novo usa `DODO_HOST_ID` próprio; a correção fica para outra HU.
  - Limitação registrada: as chaves dos coletores são por posição entre entradas com o mesmo nome (`logs#0`, `logs#1`). Com entradas repetidas, remover uma do meio desloca as chaves; com o D10 isso não abre leitura nova (vira "precisa de restart"), e as configs reais não repetem coletor.
- **2026-12-09, validação no staging (AC7 ok):**
  - Imagem `sha-cb4f337` no DaemonSet (dodo_gitops#57). O rollout passou nos 3 nós; em cerca de 75 minutos, cerca de 906 lotes por pod, 0 erros e nenhum reload espúrio.
  - dodo_gitops#58 desligou o `self_metrics`. Em cerca de 1,5 min, os 3 pods registraram "config reload applied" com `stopped: [self_metrics#0]` e os outros 6 coletores mantidos (o `logs#0` não releu os arquivos). O hash efetivo foi de `f65105c2…` para `d6010777…` nos 3, com `restartCount` 0.
  - dodo_gitops#59 religou o coletor, com o ConfigMap igual ao de antes. Os 3 pods aplicaram `started: [self_metrics#0]`, e o hash voltou exatamente a `f65105c2…`, sem restart, erro ou warn.
  - No meio da validação, a API do k3s parou de responder porque o IP de saída do admin mudou. O IP foi liberado no firewall do cluster pelo dodo_terraform#39 (apply com `-target`).

