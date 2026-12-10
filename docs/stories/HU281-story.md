# HU281 — Prazo para o connect gRPC inteiro (TCP, TLS e HTTP/2)

## Contexto

| Campo | Valor |
|-------|-------|
| Card | Trello, board Dodo Monitoring: [US] Timeout no handshake TLS do dodo_agent: o transporte pode travar sem cair no buffer (https://trello.com/c/Q6Rjivgr) |
| Track | **Security-Critical** (obrigatório neste repo). Mexe na conexão mTLS com o Kong e no caminho de falha do transporte |
| Repos | `dodo_agent`; `dodo_gitops` (tag da imagem, para validar) |
| Branch | `fix/HU281-tls-handshake-timeout`, a partir de `develop` |
| Referências | Achado 4 do review adversarial do #78 (HU279), com reprodução nas duas versões do tonic |

---

## User Story

**Como** time de SRE/plataforma que opera os agents
**Quero** que a conexão gRPC do agent tenha limite de tempo também nos handshakes TLS e HTTP/2, não só no TCP
**Para** que um servidor que aceita a conexão e não responde (LB travado, firewall stateful, Kong sobrecarregado) não trave o envio de telemetria

### Deve
- Limitar o tempo total do `connect()`: TCP, TLS e HTTP/2
- Cair no buffer em disco quando o connect estoura o tempo, em vez de travar
- Ter teste com servidor que aceita TCP e não responde ao ClientHello

### Não faz parte desta HU
- Timeouts do enrollment e do refresh de token (`reqwest`, com timeouts próprios).
- ~~Tornar cancelável um envio que já passou do connect~~: entrou na implementação como D7 (ver Story History).

---

## Situação atual (medida em 2026-12-09, `develop` em `cb4f337`)

1. **O `connect_timeout(10s)` só vale para o TCP.** Ele está em `crates/agent-transport/src/tls.rs` (linhas 305 e 360). O tonic aplica esse limite no `HttpConnector` (`tonic-0.13.1/src/transport/channel/endpoint.rs:431`), e os handshakes TLS e HTTP/2 que vêm depois não têm limite. O review do #78 reproduziu nas duas versões do tonic: contra um servidor que aceita TCP e não responde, o `build_grpc_channel` continuava pendurado aos 14 s.
2. **Os comentários dizem o contrário.** Em `tls.rs`, o texto junto do `connect_timeout` fala de "a hung TCP/TLS handshake" como coberto.
3. **O laço de envio trava junto.** O `run_transport` (`src/main.rs`) espera o `submit_batch` dentro do braço do `select!`. Enquanto o connect trava:
   - o laço não lê novos lotes nem vê o cancelamento;
   - o canal de lotes (100) enche, depois o canal de envelopes (10 mil), e os coletores param no `send`;
   - nada vai para o buffer em disco.
4. **O lock do canal fica preso.** O `GrpcClient::ensure_connected` (`crates/agent-transport/src/grpc_client.rs:53`) segura o mutex do canal durante o connect, então nenhum outro envio passa.
5. **O shutdown perde dados.** Ao receber SIGTERM nesse estado, o `main` espera 10 s (`shutdown_timeout`, `src/main.rs:380`) e sai. O que estava em memória se perde.
6. **O canal de comandos tem o mesmo problema.** `crates/agent-command/src/channel.rs:178` usa o mesmo `build_grpc_channel`, e um connect pendurado impede o laço de reconexão com backoff de andar.

---

## Decisões Técnicas

| # | Decisão | Justificativa | Referência |
|---|---------|---------------|------------|
| D1 | **Prazo total no `connect()`**: `tokio::time::timeout(CONNECT_DEADLINE, endpoint.connect())` nos dois caminhos do `build_grpc_channel` (TLS e texto puro em loopback). `CONNECT_DEADLINE` = 10 s, o mesmo que o `connect_timeout` pretendia | Cobre TCP, TLS e HTTP/2 de uma vez. Um só ponto para o transporte e o canal de comandos. O `connect_timeout` de 10 s fica como limite redundante do TCP (com os dois em 10 s, a mensagem que aparece costuma ser a do prazo total). **Revisado no review:** o prazo cobre o TCP e o TLS do connect inicial; o tonic não espera o HTTP/2 no connect, e as reconexões internas do canal em cache ficam com o D9 | `tls.rs` (`build_grpc_channel`) |
| D2 | **Estouro do prazo vira `TransportError::Unresponsive`** (variante nova, revisada no review), com mensagem fixa: endereço e "timed out after 10s". O retry não repete `Unresponsive` | Sem isso, o retry repetia o estouro: com `retry_max: 3` (staging), 4 × 10 s mais backoff = 47 s por lote. O lote vai para o disco e o replay tenta depois. Nunca cai para texto puro nem afrouxa a verificação | `lib.rs`, `retry.rs`, `grpc_client.rs`, `src/main.rs`, `agent-command/src/channel.rs` |
| D3 | **O lock do canal continua no `ensure_connected`** | Com o connect limitado, a espera no lock também fica limitada (no máximo o prazo). Trocar o desenho do lock não é necessário para o objetivo | `grpc_client.rs:53` |
| D4 | **Prazo fixo, sem campo novo na config** | 10 s é folgado para TCP, TLS e HTTP/2 mesmo em link ruim, e um estouro não perde dado (vai para o disco). Um campo novo exigiria classificação no hot reload (HU280) e validação. Se o staging mostrar falso positivo, vira config numa HU própria | — |
| D5 | **Comentários do `tls.rs` corrigidos** para dizer o que cada limite cobre | Item 2 | `tls.rs` |
| D6 | **Validação no staging**: imagem nova no DaemonSet e conferência de que nada muda no caminho feliz (conexão, lotes, heartbeats). O caminho de falha é provado pelos testes | Simular um Kong mudo no staging afetaria os outros agents e serviços | — |
| D7 | **Envio do `run_transport` com prioridade e tolerância** (da implementação, revisado no review). O `select!` é `biased` na ordem cancelamento > lote ao vivo > replay. Um envio em andamento, ao vivo ou replay, só é cortado `SHUTDOWN_SEND_BUDGET` (2 s) depois do cancelamento: o lote ao vivo cortado vai para o disco; o replay cortado fica no disco sem ack | Com o replay na frente, um replay mais lento que o intervalo de 5 s ganhava sempre, e os lotes ao vivo não eram lidos com o upstream fora. Cortar na hora duplicava lotes que o servidor já tinha recebido | `src/main.rs` (`run_transport`) |
| D8 | **Dreno do shutdown limitado**: cada envio tem até 2 s, o dreno inteiro tem 6 s (`SHUTDOWN_DRAIN_BUDGET`), e, quando o upstream não responde (qualquer erro que não seja a rejeição do lote), o resto vai direto para o disco | Os 2 s de tolerância mais os 6 s do dreno cabem nos 10 s do shutdown do `main`; antes, 7 envios lentos mas válidos passavam de 12 s | `src/main.rs` |
| D9 | **Prazo por tentativa no `GrpcClient`** (do review): cada tentativa (conectar + enviar) tem `CONNECT_DEADLINE + timeout_ms` (30 s quando não há `timeout_ms`). Ao estourar, o canal em cache é descartado e o erro é `Unresponsive` | Achado bloqueante do review: o canal em cache reconecta sozinho quando a conexão cai, e essa reconexão não tinha prazo nenhum (o `timeout_ms` só começa depois que o canal fica pronto). Com o agent já conectado e o Kong reiniciando com o TLS mudo, o envio ficava pendurado para sempre | `grpc_client.rs` |

---

## Threat Assessment (STRIDE)

| # | Ameaça | Cenário | Risco | Mitigação |
|---|--------|---------|-------|-----------|
| T1 | Denial of Service | Um LB, firewall ou atacante no caminho aceita o TCP e segura o handshake. O agent para de coletar e de mandar dados, e um SIGTERM perde o que está em memória | **Alto** (situação atual) | D1, D2: o connect falha em 10 s, o lote vai para o disco e o laço segue vivo. AC1, AC2, AC3 |
| T2 | Spoofing / Tampering | O tratamento do estouro de prazo cai para texto puro ou afrouxa a verificação do servidor para "conseguir conectar" | Médio | D2: erro, sem fallback. SAC1 |
| T3 | Denial of Service | Prazo curto demais em link lento derruba conexões que dariam certo, e o agent fica só gravando em disco | Baixo | 10 s (D4). O disco absorve, o replay manda depois. Validação no staging (AC5) |
| T4 | Information Disclosure | A mensagem de erro do estouro de prazo leva dado da conexão para o log | Baixo | Mensagem fixa com endereço e prazo (o endereço já aparece nos logs de conexão). SAC2 |

---

## Acceptance Criteria

### AC1 — Handshake TLS mudo
**DADO** um servidor que aceita TCP e nunca responde ao ClientHello
**QUANDO** o `build_grpc_channel` tenta conectar com TLS
**ENTÃO** volta `TransportError::Connection` em até 10 s (com folga de execução), com a causa "timed out"

### AC2 — HTTP/2 mudo em texto puro (revisado na implementação)
**DADO** um servidor em loopback que aceita TCP e nunca responde
**QUANDO** o `build_grpc_channel` conecta sem TLS
**ENTÃO** o connect volta dentro do prazo. Sem TLS, o `connect()` do tonic não espera a resposta HTTP/2 do servidor e devolve o canal logo depois do TCP; a primeira chamada fica limitada pelo `timeout_ms`. O texto original esperava um erro, mas a premissa não vale para texto puro

### AC3 — O lote cai no disco e o laço segue vivo
**DADO** o `run_transport` com buffer em disco e a config do staging (`retry_max: 3`), apontado para um servidor TLS mudo
**QUANDO** chega um lote
**ENTÃO**:
- o lote é gravado no buffer em disco em até cerca de 10 s;
- o laço segue lendo lotes;
- um cancelamento termina o laço sem esperar outro prazo inteiro.

### AC4 — Canal de comandos
**DADO** o canal de comandos apontado para um servidor mudo
**QUANDO** ele tenta conectar
**ENTÃO** a tentativa falha dentro do prazo e o laço entra no backoff de reconexão, em vez de ficar parado

### AC5 — Staging sem regressão
**DADO** a imagem nova no DaemonSet do staging
**QUANDO** o rollout termina
**ENTÃO** os 3 agents conectam por mTLS e os lotes e heartbeats chegam como antes, sem erro de conexão no log em 10 minutos

### AC6 — CI verde
**DADO** o PR
**QUANDO** o CI roda
**ENTÃO** os 11 jobs passam

---

## Security Acceptance Criteria

### SAC1 — Estouro de prazo nunca afrouxa a conexão
**DADO** um servidor TLS mudo
**QUANDO** o prazo estoura
**ENTÃO** nenhuma conexão em texto puro é tentada e nenhum canal é devolvido; o erro é o único resultado

### SAC2 — Erro sem dado sensível
**DADO** o estouro de prazo
**QUANDO** o erro é logado
**ENTÃO** a mensagem traz só o endereço e o prazo

---

## Tasks

1. **Servidor mudo de teste** em `tests/support/network.rs`: aceita TCP e segura o socket sem responder. → AC1, AC2
2. **Testes RED** em `tls.rs`: TLS mudo e texto puro mudo, com limite de tempo e checagem de erro e mensagem. → AC1, AC2, SAC1, SAC2
3. **D1, D2, D5**: prazo total no `connect()` e comentários corrigidos. → GREEN
4. **AC3**: teste do `run_transport` com servidor mudo (o lote vai para o disco e o cancelamento encerra), junto dos testes de transporte que já existem em `src/main.rs`.
5. **AC4**: teste do canal de comandos contra servidor mudo, em `crates/agent-command`.
6. **Review adversarial** (2 revisores, checklist de segurança), CI e merge na `develop`, com aprovação. → AC6
7. **Staging** (D6): tag nova no DaemonSet; conferir conexão, lotes e heartbeats por 10 minutos. → AC5
8. **Fechar**: card no Trello e resultado na story.

---

## Arquivos Envolvidos

**dodo_agent**
- `docs/stories/HU281-story.md` (este arquivo)
- `crates/agent-transport/src/tls.rs` (prazo, comentários, testes)
- `tests/support/network.rs` (servidor mudo)
- `src/main.rs` (teste do `run_transport`)
- `crates/agent-command/src/channel.rs` (teste do canal de comandos; sem mudança de código esperada)

**dodo_gitops** (validação)
- `clusters/staging/apps/aegis-agent/daemonset.yaml` (tag da imagem)

---

## Dev Notes

### Padrões a seguir
- TDD: teste RED antes da mudança.
- Clippy nas 3 features com `RUSTFLAGS="-D warnings"` e o cross Windows, como no CI.
- Testes e build em container `rust:1` (com `CARGO_INCREMENTAL=0`: o disco da VM do Docker encheu na HU280).
- Sem `unwrap()` em código de produção. Commits com `Refs: HU281`.
- Testes de tempo com margem (o prazo é 10 s; os testes aceitam até uns 13 s) e sem `sleep` fixo para esperar condição.

### NÃO fazer (anti-patterns)
- Fallback para texto puro ou para `verify_server = false` quando o TLS não completa.
- Tentar de novo dentro do `build_grpc_channel`: quem chama já tem retry, buffer e backoff.
- Trocar o `connect()` por `connect_lazy()` sem medir: muda quando a conexão é feita e o efeito no `GrpcClient`.
- Campo novo na config para o prazo (D4).

---

## Story History

- **2026-12-09, HU279:** o review adversarial do #78 achou e reproduziu o connect pendurado (achado 4), anterior ao PR. Virou o card Q6Rjivgr.
- **2026-12-09, HU280:** o `Supervisor` novo para os coletores com tolerância de 2 s, mas não toca no transporte; este problema continua igual.
- **2026-12-09, implementação (Gate 2 aprovado com o D4):**
  - O RED confirmou o connect TLS pendurado: contra um servidor mudo, o `build_grpc_channel` não devolvia nada nem em 15 s. Com o prazo, devolve "timed out after 10s" em cerca de 10 s.
  - Em texto puro, o `connect()` do tonic não espera o servidor, então o AC2 foi revisado: o teste agora garante só que o connect não passa do prazo.
  - O teste do AC3 mostrou que, mesmo com o prazo, o laço podia levar mais 10 s para ver o cancelamento (o replay do disco tenta conectar de novo). Daí o D7 e o D8.
  - O teste do AC4 falha com o código antigo e passa com o novo.
- **2026-12-09, review adversarial do #82 (2 revisores):**
  - Bloqueador (D9): o canal em cache reconecta sozinho e essa reconexão não tinha prazo. Reproduzido com um servidor TLS que atende a 1ª conexão e fica mudo depois; corrigido com prazo por tentativa e descarte do canal.
  - O retry multiplicava o prazo (47 s por lote com `retry_max: 3`); corrigido com `Unresponsive` não repetido (D2).
  - O `biased` com o replay na frente deixava os lotes ao vivo sem vez; corrigido com a ordem cancelamento > lote ao vivo > replay (D7).
  - Cortar o envio na hora duplicava lotes já recebidos pelo servidor, e nada no pipeline deduplica (o agent manda `sequence_id` 0; logs em MergeTree; métricas por `CopyFrom`). Agora há a tolerância de 2 s (D7). A entrega continua "pelo menos uma vez": um envio cortado depois da tolerância, ou no limite do dreno, ainda pode duplicar.
  - O dreno passou a ter orçamento total (D8), e só o upstream sem resposta liga o modo offline.
  - Teste do AC2 reescrito (o anterior passava mesmo sem o prazo); testes novos para o lado ao vivo do D7 e para o D8.
  - Para outra HU: um modo offline (circuit breaker) que mande os lotes ao vivo direto para o disco enquanto o upstream estiver fora; e um prazo até o primeiro cabeçalho no stream de comandos, que hoje só o keepalive do HTTP/2 limita.
- **2026-12-09, validação no staging (AC5 ok):**
  - Imagem `sha-0e9df68` no DaemonSet (dodo_gitops#62). O rollout terminou nos 3 nós em cerca de 20 s.
  - Em cerca de 10 minutos, os 3 agents enviaram 116, 108 e 111 lotes, sem nenhuma falha de envio, erro, estouro de prazo ou falha de conexão, e com 0 restarts. O ingestor recebeu os lotes dos 3, e o health monitor seguiu recebendo heartbeats. Os únicos WARN são o rate limit do coletor de logs no boot, como antes.
  - Vistos no ingestor na mesma janela, sem relação com esta HU:
    - "failed to unmarshal EventPayload for sub-routing" nos 3 agents. Já acontecia antes do rollout, desde as 18:16, e é sobre o formato do payload de eventos.
    - PermissionDenied para o agent `0429854b…`, de fora do cluster (status "replaced" no backend), a partir das 19:36.

