# HU285 — Recusa definitiva do ingestor: o lote recusado não vai para o disco e o agent para de repetir o pedido recusado

## Contexto

| Campo | Valor |
|-------|-------|
| Card | Trello, board Dodo Monitoring: [US] dodo_agent: lote recusado com PermissionDenied vai para o disco e o refresh recusado se repete a cada 30 s (https://trello.com/c/y8S0XQmg) |
| Track | **Security-Critical** (obrigatório neste repo). Mexe no tratamento das recusas de autenticação e autorização, no buffer em disco, no refresh do token e no canal de comandos |
| Repos | `dodo_agent`. O `dodo_ingestor` foi lido para mapear o contrato e não muda nesta HU (Q5) |
| Branch | `fix/HU285-permanent-refusals`, a partir de `develop` (`c143819`) |
| Referências | `dodo_ingestor` HU282 (D3, D4, D5, T1 e validação no staging), dodo_agent `9d61a4b` (cadastro novo depois do 403 no refresh), HU281 (D2, D7, D8) |

---

## User Story

**Como** time de SRE que opera os agents
**Quero** que o agent trate como erro permanente as recusas definitivas do ingestor (agent revogado, desativado ou suspenso, substituído por outro cadastro, org suspensa, chave revogada, identidade que não confere)
**Para** que ele não encha o buffer em disco com lotes que nunca serão aceitos nem fique repetindo o mesmo pedido recusado

### Deve
- Não mandar para o buffer nem para o replay o lote recusado com PermissionDenied, logando um ERROR claro sem repetir a cada lote.
- Repetir o refresh de token recusado (403) com backoff crescente em vez de a cada 30 s.
- Decidir o caso da org suspensa (pode ser temporário: descartar ou guardar com limite).
- Ter testes para envio e refresh recusados.

### Não faz parte desta HU
- Mudanças no `dodo_ingestor`: o 503 no refresh quando o verificador de chave está fora virou card próprio no Gate 2 (Q5a); motivo estruturado na recusa (`google.rpc.ErrorInfo`) não será feito (Q5b).
- Recadastro automático com o agent rodando (D9).
- Mudar o recadastro no boot depois do 403 no refresh (`9d61a4b`, HU282 D4), além de trocar a detecção por texto pelo tipo do erro (D6).
- O crash loop no boot de um agent cujo cadastro é recusado (409 para revogado, desativado ou suspenso; 402 para limite de hosts): card próprio, decidido no Gate 2 (Q4).
- Unauthenticated que nunca vai passar (chave apagada, agent apagado) fora do modo recusado: continua indo para o disco, como hoje (D5).
- Modo offline (circuit breaker) para upstream fora do ar, citado na HU281: aqui o modo é só para recusa.
- Pausar os coletores durante a recusa, mudar o `/readyz` ou o `/healthz`.
- O backoff normal do canal de comandos, que nunca zera depois de um stream que funcionou (item 6).

---

## Situação atual (medida em 2026-12-10, `develop` em `c143819`)

1. **PermissionDenied vira `RetryExhausted`.** O `is_non_retryable_code` (`crates/agent-transport/src/retry.rs:18`) não inclui PermissionDenied. O `with_retry` não repete o código (`retry.rs:74`), mas sai do laço como `RetryExhausted { attempts: 1 }` (`retry.rs:130`). Confirmado com um teste descartável em `c143819`: `Err(RetryExhausted { attempts: 1, last_error: "... was replaced by a newer registration on the same host" })`.
2. **Todo erro de envio vai para o disco.** No `run_transport` (`src/main.rs:1162`), qualquer `Err` do `submit_batch` grava o lote no disco ("batch send failed, buffering to disk"), inclusive `NotRetryable`. O dreno do shutdown faz o mesmo (`src/main.rs:1125`).
3. **O replay não tem fim.** A cada 5 s (`src/main.rs:1066`) o replay lê 500 registros do disco e reenvia. Na falha, mantém os registros ("disk replay failed; retaining unacknowledged records", `src/main.rs:1206`). Com o agent recusado:
   - cada lote ao vivo e cada replay é um envio recusado, sem fim;
   - o buffer cresce até 512 MB e depois apaga os arquivos mais antigos das prioridades mais baixas para caber mais dado recusado, com fsync a cada gravação;
   - na validação da HU282 no staging (2026-12-10), um agent substituído com só o coletor `self_metrics` somou 41 recusas no ingestor em cerca de 2 minutos, com "disk replay failed" sem fim.
4. **O refresh recusado se repete a cada 30 s.** O `run_token_refresh` (`src/main.rs:975`) trata toda falha igual: WARN e nova tentativa em 30 s (`src/main.rs:988`). O `refresh_token` transforma qualquer resposta não 2xx em texto: "token refresh endpoint returned 403 Forbidden" (`crates/agent-transport/src/enrollment.rs:386`). A rota de cadastro do Kong tem limite por IP, e agents atrás do mesmo NAT dividem esse limite: cada agent recusado gasta 2 pedidos por minuto, para sempre.
5. **O recadastro no boot depende do texto.** No boot, o `enroll_if_needed` cadastra de novo quando o erro do refresh contém "403" (`enrollment.rs:222`, `e.to_string().contains("403")`).
   - O cadastro reativa um agent `replaced` e derruba o outro do mesmo host (é o caminho de volta aceito na HU282 D4).
   - Para revogado, desativado ou suspenso, o ingestor responde 409. O `enroll_with_retry` tenta 6 vezes (cerca de 45 s), cada vez com um refresh e um cadastro, e o processo sai. Com o systemd (`Restart=always`, `RestartSec=5`), isso se repete para sempre: cerca de 12 pedidos recusados a cada 50 s (Q4).
6. **O canal de comandos tenta de novo a cada minuto.** Qualquer erro do CommandStream vira texto (`CommandError::Transport(e.to_string())`, `crates/agent-command/src/channel.rs:203`, `:229` e `:277`) e a reconexão espera de 1 s até 60 s (`channel.rs:143` e `:193`). Um agent recusado abre o stream e é recusado uma vez por minuto. O backoff nunca volta a 1 s, embora o comentário em `channel.rs:233` diga que sim.
7. **Depois que o JWT expira, a recusa muda de código.** Com o refresh recusado, o JWT (55 min) expira. A partir daí, o Kong recusa o token com 401, que chega como Unauthenticated. Esse código vai para o disco e para o replay, como no item 2. Corrigir só o PermissionDenied faria o agent recusado voltar a encher o disco uns 55 minutos depois do último refresh aceito.

---

## O que o agent pode receber (dodo_ingestor `7051fe1`, em staging)

### SubmitBatch (gRPC unário, atrás do plugin jwt do Kong)

| Código | Mensagem | Quando | Nesta HU |
|--------|----------|--------|----------|
| PermissionDenied | `agent <id> is revoked` / `is disabled` / `is suspended` | `validateStatus` (`internal/auth/auth.go`) | Recusa |
| PermissionDenied | `agent <id> has unknown status "<s>"` | status fora da lista | Recusa |
| PermissionDenied | `agent <id> was replaced by a newer registration on the same host` | `replaced` depois da janela de 10 min; só o último substituído de cada grupo tem janela | Recusa |
| PermissionDenied | `agent key identity or scope mismatch` | chave sem `ingest:write`, ou org/chave da chave diferente da do JWT (`internal/auth/principal.go`) | Recusa |
| PermissionDenied | `agent registration identity mismatch` | org/chave do cadastro diferente da do JWT | Recusa |
| PermissionDenied | `API key revoked` | marca de revogação da chave no Redis (`internal/auth/apikey.go`) | Recusa |
| PermissionDenied | `organization is suspended — contact support` | limites do plano em `enforce` (`internal/server/handler.go`) | Recusa (D10) |
| PermissionDenied | texto do Kong ou de um proxy | HTTP 403 sem `grpc-status` (o tonic converte 403 em PermissionDenied, `tonic-0.13.1/src/status.rs:753`), ou o plugin jwt do Kong com `maximum_expiration` | Recusa (T1) |
| Unauthenticated | token ausente, expirado ou inválido (Kong 401, `signed agent token required`, `agent token identity mismatch`), `agent API key required`, `invalid API key`, `agent <id> not found`, `missing key identity` | — | Disco, como hoje; recusa se o transporte já está em modo recusado (D5) |
| Unavailable | `agent authentication unavailable`, `credential verifier unavailable`, `credential revocation check unavailable`, 502/503 do Kong | — | Sem mudança |
| ResourceExhausted, InvalidArgument, Internal | rate limit do agent ou da org, lote inválido, `auth backend error` | — | Sem mudança |

### CommandStream (gRPC bidirecional)
- Na abertura, o ingestor lê o primeiro registro e chama o mesmo `Authenticate` do SubmitBatch: as mesmas PermissionDenied e Unauthenticated, menos a org suspensa (o stream não aplica limites do plano). O erro chega como resposta só com trailers, e o tonic devolve `Err` já no `command_stream(...).await` (`tonic-0.13.1/src/client/grpc.rs:339`).
- Com o stream aberto, o `Authenticate` roda de novo antes de cada comando e de cada resultado. Há também PermissionDenied `result is not a pending command for this agent`, que é sobre um resultado e não sobre a identidade do agent.

### Refresh (`POST /v1/token/refresh`, HTTP, `internal/enrollment/refresh_handler.go`)

| Status | Corpo | Quando | Nesta HU |
|--------|-------|--------|----------|
| 401 | `invalid API key` | qualquer falha do `CheckApiKey`: formato, chave recusada pelo portal, **chave revogada** e também **portal fora do ar** | Falha (ambíguo, Q5) |
| 403 | `refresh scope required` | chave sem `ingest:write` | Recusa |
| 403 | `agent identity not authorized` | agent não encontrado; status diferente de `active` (o `replaced` é recusado logo na substituição, sem a janela, HU282 D3); org ou chave diferente; prova inválida, inclusive relógio do host mais de 60 s fora do relógio do ingestor | Recusa |
| 400, 429, 500, 503 | | JSON inválido, rate limit do Kong, erro ao emitir, cadastro indisponível | Falha |

A org suspensa não é checada no refresh: o token continua sendo emitido.

---

## Decisões Técnicas

| # | Decisão | Justificativa | Referência |
|---|---------|---------------|------------|
| D1 | **Recusa vem do código, nunca do texto.** É recusa: PermissionDenied no SubmitBatch e na abertura do CommandStream, e HTTP 403 no refresh. A mensagem do servidor só vai para o log (D8) | O código é o contrato do ingestor (`AuthChecker`: "Returns gRPC-coded errors"). Todas as PermissionDenied da tabela só mudam com ação de alguém (admin, billing, operador); nenhuma passa repetindo. As mensagens mudam (a HU282 trocou "unknown status" por "was replaced"), trazem o `agent_id` e não existem no 403 de um proxy. Um motivo estruturado (`ErrorInfo.reason`) exigiria mudar o ingestor (Q5) | `retry.rs`, `grpc_client.rs` |
| D2 | **`TransportError::Refused(String)`, variante nova.** O `do_submit` (`grpc_client.rs:194`), único lugar que converte o `tonic::Status`, devolve `Refused` para PermissionDenied. O `with_retry` devolve `Refused` sem repetir, como já faz com `Unresponsive` | `NotRetryable` continua indo para o disco e tem outro papel no dreno (HU281 D8). Com variante própria, o `run_transport` decide pelo tipo | `lib.rs`, `retry.rs`, `grpc_client.rs` |
| D3 | **Lote recusado é descartado.** No envio ao vivo, na sonda e no dreno do shutdown, o lote recusado não vai para o disco. Os envelopes contam em `envelopes_refused` (novo, no `AgentState`), exportado pelo `self_metrics` como `agent.envelopes.refused_total`. O `envelopes_failed` fica só para o que foi para o disco. Um lote do **replay** recusado continua no disco, sem confirmação, e o replay pausa enquanto durar a recusa | O que está no disco foi gravado antes, numa falha transitória, quando o agent era aceito: é dado legítimo, e apagar seria perda sem ganho (o volume já tem teto de 512 MB). Ele volta a ser enviado quando o ingestor aceitar o agent de novo (reativação, ou recadastro no boot) | `src/main.rs`, `agent-core/src/lib.rs`, `self_metrics.rs` |
| D4 | **Modo recusado com sondas no `run_transport`.** Ao receber `Refused`, o transporte para de enviar: cada lote ao vivo é descartado e contado, sem ir ao servidor, até a hora da próxima sonda. O primeiro lote ao vivo depois dessa hora vai como sonda. Intervalo: 30 s, dobrando até o teto de 15 min, com jitter de ±20% (D11). Sonda aceita: sai do modo, zera o intervalo e o replay volta. Sonda recusada: descarta e dobra. Sonda com outro erro (rede, `Unresponsive`): o lote vai para o disco como hoje, e o modo continua no mesmo intervalo | Hoje é um envio recusado a cada 2 ou 3 s por agent (item 3); com o teto, 4 por hora. 15 min é a maior espera para voltar a enviar depois que alguém reativa o agent ou a org. Um erro de rede não diz nada sobre a recusa, então não muda o intervalo | `src/main.rs` (`run_transport`) |
| D5 | **Em modo recusado, só um lote aceito tira o agent do modo.** Unauthenticated numa sonda conta como recusa (descarta e dobra). Fora do modo recusado, Unauthenticated continua indo para o disco | Item 7: depois que o JWT expira, o agent recusado só recebe 401 do Kong. Fora do modo, Unauthenticated costuma ser token expirado por falha transitória do refresh, que se resolve; o disco guarda até o refresh voltar. Assim, o transporte não precisa de estado compartilhado com o refresh | `src/main.rs` |
| D6 | **Refresh com erro tipado e backoff.** O `refresh_token` devolve `RefreshError::Refused` (403) ou `RefreshError::Failed` (o resto, com o status quando houver), em vez de texto. No `run_token_refresh`: aceito → próximo em 45 min, como hoje, e zera o backoff; 403 → 30 s, dobrando até 15 min; outra falha (rede, timeout, 401, 429, 5xx, 400) → 30 s, dobrando até 2 min. Jitter de ±20% nos dois. O `enroll_if_needed` decide o recadastro do boot pelo tipo (`Refused`), não por `contains("403")` | Pedido do card. O 401 fica com teto curto porque o ingestor devolve 401 também com o portal fora do ar (Q5). Com teto de 2 min, uma falha às 45 min ainda tem cerca de 6 tentativas antes de o token expirar às 55 min (hoje são 20). Procurar "403" no texto depende da formatação do erro (o `Display` do `anyhow` mostra só o contexto de fora) e de nenhum outro erro conter "403" | `enrollment.rs`, `src/main.rs` |
| D7 | **Canal de comandos com a mesma regra.** PermissionDenied antes de o stream entregar o primeiro comando é recusa: `CommandError::Refused`, próxima tentativa pela curva da recusa (30 s até 15 min) e ERROR uma vez. Unauthenticated nessa hora, com a tentativa anterior recusada, também conta como recusa. Qualquer outro fim de tentativa zera a curva da recusa e segue o backoff normal de hoje (1 s até 60 s) | Na abertura, a PermissionDenied é sobre a identidade (mesmo `Authenticate`). Depois de um comando, pode ser sobre um resultado (`result is not a pending command`), que não é recusa do agent; a próxima abertura dirá se a identidade foi recusada | `agent-command/src/channel.rs`, `lib.rs` |
| D8 | **Logs.** ERROR uma vez ao entrar em recusa (transporte, refresh, comandos), com o código, a mensagem do servidor tratada (caracteres de controle trocados, no máximo 256 caracteres), as causas possíveis e o que fazer. WARN a cada sonda ou tentativa recusada, com o total descartado e a próxima espera. DEBUG por lote descartado. INFO na volta, com a duração e o total descartado. No refresh, o corpo do 403 é lido com limite de 512 bytes e tratado do mesmo jeito | Pedido do card: um ERROR claro, sem repetir a cada lote. As causas e o que fazer evitam abrir o código para entender (HU282 T5). Mensagem do servidor tratada evita linha de log forjada | `src/main.rs`, `channel.rs`, `enrollment.rs` |
| D9 | **Sem recadastro com o agent rodando, e o agent não sai do processo ao ser recusado.** O recadastro continua só no boot, como hoje (HU282 D4). O `/healthz` continua 200 | Recadastrar ao ser recusado faria dois agents com o mesmo `host_id` se derrubarem em ciclo, sem restart: cada um se recadastra quando é recusado e é recusado 10 min depois do cadastro do outro. É o revezamento do T1 da HU282 automatizado: dois aceitos quase o tempo todo numa vaga, sem ninguém agir. Sair do processo daria no mesmo, porque o systemd ou o Kubernetes reinicia e o boot recadastra. Parado em modo recusado, a volta exige uma ação (restart), que é o caminho que a HU282 aceitou | `enrollment.rs`, `src/main.rs` |
| D10 | **Org suspensa: descartar, como as outras recusas** (aprovado no Gate 2, Q1) | (a) Sem ler o texto, não dá para separar a org suspensa das outras PermissionDenied (D1). (b) A suspensão é decisão de billing ou de admin: guardar e reenviar depois ingeriria o período suspenso. (c) Numa suspensão longa, o buffer de 512 MB encheria e giraria, que é o problema do card. (d) A volta é automática: a sonda (teto de 15 min) pega a reativação. (e) A recusa fica visível: ERROR no host, `agent.envelopes.refused_total` depois da volta e o status da org no portal. Guardar com limite exigiria ler o texto ou um motivo estruturado do ingestor (Q5) | — |
| D11 | **Um helper de backoff, sem crate novo.** `agent_transport::retry::Backoff` (início, fator 2, teto, `next()`, `reset()`), usado pelo transporte, pelo refresh e pelo canal de comandos. Jitter de ±20% calculado do `agent_id` e do degrau com `sha2` (já é dependência) | O jitter espalha a frota (cada agent tem um `agent_id`), e o teste fica determinístico. Com o jitter, o teto de 15 min chega a 18 min | `retry.rs` |
| D12 | **Sem campo novo na config.** 30 s, 15 min e 2 min fixos | Mesmo motivo da HU281 D4: um campo novo exige classificação no hot reload (HU280) e validação. Se o staging mostrar outro valor melhor, vira config numa HU própria | — |
| D13 | **Validação no staging com dois pods temporários**, como na HU282 D8: mesmo Secret do DaemonSet, `DODO_HOST_ID` sintético, só o coletor `self_metrics`, sem volume, imagem da `develop` depois do merge. Sobe o A, depois o B; o A passa a ser recusado 10 min depois. Os pods são removidos e o agent de teste ativo é revogado no fim | Reproduz a recusa real (`replaced`) sem tocar nos agents do cluster. Os outros casos (revogado, org suspensa, 403 no refresh) ficam com os testes | — |

---

## Threat Assessment (STRIDE)

| # | Ameaça | Cenário | Risco | Mitigação |
|---|--------|---------|-------|-----------|
| T1 | Denial of Service (perda de dado) | Uma PermissionDenied que não é definitiva faz os agents descartarem telemetria em vez de guardar: bug ou deploy ruim no ingestor, Kong ou proxy mal configurado (403), org suspensa por pouco tempo. Hoje esse dado iria para o disco | Médio | Sondas com teto de 15 min: a volta é automática quando o servidor volta a aceitar (D4). O dado já no disco não é apagado (D3). Fora do modo recusado, Unauthenticated e erros transitórios continuam indo para o disco (D5). ERROR no host e `agent.envelopes.refused_total`. Resíduo aceito: o que chega durante a recusa se perde; nos casos definitivos, se perderia de qualquer jeito quando o buffer girasse. AC1, AC3, AC6 |
| T2 | Spoofing / Tampering | Alguém no caminho forja uma PermissionDenied para calar o agent, inclusive os eventos de segurança | Baixo | Com `verify_server` ligado (o padrão), o status vem dentro da sessão TLS com o servidor verificado, sem cair para texto puro (HU281 SAC1). Só o Kong e o ingestor produzem esse status, e quem os controla já controla o dado. A recusa nunca afrouxa a conexão nem mexe na identidade. SAC1 |
| T3 | Elevation of Privilege (billing) | O agent recusado se recadastra sozinho e reabre o revezamento do T1 da HU282: dois agents com o mesmo `host_id` aceitos quase o tempo todo numa vaga | **Alto** se houver recadastro em execução | D9: nenhum recadastro com o agent rodando, e o processo não sai. Teste que conta os pedidos ao `/v1/enroll` (SAC2). O recadastro no boot continua como na HU282 D4, com o mesmo resíduo aceito lá |
| T4 | Denial of Service (servidor e vizinhos) | Agents recusados repetem pedidos sem fim: carga no Kong, no ingestor e no portal, e o limite por IP da rota de cadastro gasto por quem está atrás do mesmo NAT, o que atrasa o refresh dos agents legítimos | Médio (situação atual) | D4, D6 e D7: backoff com teto e jitter. O agent recusado passa de mais de 1.000 pedidos por hora (envios, replays, refresh e stream) para cerca de 12 com o teto. AC3, AC9, AC12 |
| T5 | Denial of Service (disco) | O agent recusado enche o buffer de 512 MB e fica girando com fsync, apagando dado mais antigo que podia ser útil | Médio (situação atual) | D3: lote recusado não vai para o disco; replay pausado. AC1, AC4 |
| T6 | Information Disclosure / Tampering de log | A mensagem do servidor ou o corpo do 403 levam caracteres de controle (linha de log forjada) ou um texto enorme para o log; ou o log de recusa leva a chave de API ou o JWT | Baixo | D8: caracteres de controle trocados, no máximo 256 caracteres, campo estruturado, corpo lido com limite de 512 bytes. A chave de API, o JWT e a chave privada nunca entram no log. SAC3 |
| T7 | Repudiation | O agent descarta dado em silêncio e ninguém sabe por quê | Médio | D8: ERROR na entrada com o motivo do servidor, WARN por sonda com o total, INFO na volta com o total. Contador `agent.envelopes.refused_total`. No servidor, as recusas continuam no log e nas métricas (`status_replaced` e as outras). AC2 |

---

## Acceptance Criteria

### AC1 — Lote recusado não vai para o disco
**DADO** o `run_transport` com buffer em disco e um servidor gRPC de teste que responde PermissionDenied ao SubmitBatch
**QUANDO** chegam 20 lotes em menos de 30 s
**ENTÃO**
- nenhum lote é gravado no disco (`buffer_used_bytes` = 0);
- `envelopes_refused` soma os 20 lotes e `envelopes_failed` não muda;
- o servidor recebe uma chamada só (as outras esperam a sonda).

### AC2 — Um ERROR por recusa, não por lote
**DADO** o cenário do AC1
**QUANDO** o laço roda
**ENTÃO** sai um ERROR só, com o código e a mensagem do servidor, nenhum WARN ou ERROR por lote descartado, e um INFO com o total descartado quando a sonda é aceita

### AC3 — Sondas com backoff e volta
**DADO** o transporte em modo recusado, com tempo pausado e lotes chegando a cada 5 s
**QUANDO** o servidor continua recusando
**ENTÃO** as sondas acontecem perto de 30 s, 1, 2, 4, 8, 15 e 15 min (±20%)
**E QUANDO** o servidor passa a aceitar
**ENTÃO** a primeira sonda seguinte sai do modo, os lotes seguintes são enviados normalmente e o intervalo volta a 30 s numa nova recusa

### AC4 — Replay pausado, disco preservado
**DADO** registros no disco gravados antes, numa falha transitória, e o servidor passando a recusar
**QUANDO** o replay roda
**ENTÃO** o replay recusado não apaga nem confirma os registros, nenhum outro replay acontece durante a recusa, e depois da sonda aceita o replay entrega os registros

### AC5 — Unauthenticated depende do modo
**DADO** o transporte em modo recusado
**QUANDO** a sonda volta Unauthenticated (token expirado)
**ENTÃO** o lote é descartado e o intervalo dobra
**E DADO** o transporte fora do modo recusado
**QUANDO** um envio volta Unauthenticated
**ENTÃO** o lote vai para o disco, como hoje

### AC6 — Erro transitório durante a recusa
**DADO** o transporte em modo recusado
**QUANDO** a sonda volta Unavailable ou `Unresponsive`
**ENTÃO** o lote vai para o disco, o modo continua e o intervalo não muda

### AC7 — Os outros códigos não mudam
**DADO** Unavailable, DeadlineExceeded, `Cancelled("Timeout expired")`, Unauthenticated, ResourceExhausted e InvalidArgument fora do modo recusado
**QUANDO** o envio falha
**ENTÃO** o retry e o disco se comportam como hoje. O teste de `retry.rs` passa a exigir `Refused` para PermissionDenied, com uma chamada só

### AC8 — Dreno do shutdown
**DADO** lotes na fila e o servidor recusando
**QUANDO** o agent recebe SIGTERM
**ENTÃO** os lotes recusados não vão para o disco, os lotes da fila em modo recusado são descartados sem envio, e o dreno cabe no orçamento de 6 s (HU281 D8)

### AC9 — Refresh recusado com backoff
**DADO** um servidor de cadastro que responde 403 ao refresh, com tempo pausado
**QUANDO** o laço de refresh roda
**ENTÃO**
- as tentativas acontecem perto de 30 s, 1, 2, 4, 8, 15 e 15 min (±20%);
- sai um ERROR na primeira recusa e um WARN por tentativa;
- quando o servidor volta a responder 200, o token é trocado, o próximo refresh fica para 45 min e uma nova recusa recomeça em 30 s.

### AC10 — Refresh com falha que não é recusa
**DADO** 401, 429, 503 ou rede fora no refresh
**QUANDO** o refresh falha seguidamente
**ENTÃO** as tentativas acontecem perto de 30 s, 1, 2, 2 e 2 min (±20%), com WARN

### AC11 — Recadastro do boot pelo tipo do erro
**DADO** certificado válido no disco
**QUANDO** o refresh do boot volta 403
**ENTÃO** o agent cadastra de novo, como hoje (o teste `refused_refresh_enrolls_again_with_the_same_key` continua passando)
**E QUANDO** o refresh do boot volta 401, 500 ou erro de rede
**ENTÃO** o agent não cadastra de novo e devolve o erro, como hoje

### AC12 — Canal de comandos
**DADO** um CommandStream que responde PermissionDenied na abertura
**QUANDO** o canal tenta conectar seguidamente
**ENTÃO** as tentativas seguem a curva da recusa (30 s até 15 min), com um ERROR só
**E DADO** um stream que entregou um comando e depois termina com PermissionDenied
**QUANDO** o canal reconecta
**ENTÃO** a espera segue o backoff normal (1 s até 60 s)

### AC13 — Staging
**DADO** a imagem da `develop` com esta HU em dois pods temporários com o mesmo `DODO_HOST_ID` (D13), observados por cerca de 75 minutos a partir do boot do A
**QUANDO** o B se cadastra com o A rodando e a janela de 10 min do A acaba
**ENTÃO**
- o A loga um ERROR de recusa, sem WARN ou ERROR por lote depois disso;
- o buffer do A fica em 0 bytes e não aparece "batch send failed, buffering to disk" nem "disk replay failed";
- no log do ingestor, os SubmitBatch recusados do A nos 30 minutos seguintes ficam em até 10 (hoje, cerca de 1 a cada 3 s);
- no refresh seguinte do A (45 min depois do boot), o 403 gera um ERROR e as tentativas seguintes vêm espaçadas pela curva;
- depois que o JWT do A expira (cerca de 55 min depois do boot) e as sondas passam a voltar Unauthenticated, o buffer continua em 0 bytes (D5);
- os 3 agents do cluster não têm regressão.

### AC14 — CI verde
**DADO** o PR
**QUANDO** o CI roda
**ENTÃO** todos os jobs passam

---

## Security Acceptance Criteria

### SAC1 — Recusa nunca afrouxa a conexão nem mexe na identidade
**DADO** um `Refused` no envio, no stream ou no refresh
**QUANDO** o agent trata
**ENTÃO** não troca de endpoint, não cai para texto puro, não muda `verify_server` e não apaga nem troca certificado, chave privada ou `agent_id`

### SAC2 — Sem recadastro em execução
**DADO** o agent rodando, recusado no SubmitBatch, no CommandStream e no refresh (403) por mais de uma hora simulada
**QUANDO** os laços rodam
**ENTÃO** nenhum pedido vai para `/v1/enroll` e o processo não sai

### SAC3 — Log sem segredo e sem injeção
**DADO** uma mensagem do servidor (ou um corpo de 403) com `\n`, `\r`, ESC e 10 KB
**QUANDO** ela é logada
**ENTÃO** sai numa linha só, sem caracteres de controle e com no máximo 256 caracteres; nenhum log de recusa traz a chave de API, o JWT ou a chave privada

### SAC4 — O código decide, o texto não
**DADO** PermissionDenied com mensagem vazia, arbitrária ou vinda de um HTTP 403 sem `grpc-status`
**QUANDO** chega no envio
**ENTÃO** é tratada como recusa
**E DADO** outro código (Unavailable, Internal) com a mensagem "was replaced by a newer registration on the same host"
**QUANDO** chega
**ENTÃO** não é tratado como recusa

---

## Tasks

1. **RED retry:** PermissionDenied vira `Refused` com uma chamada só; os outros códigos como hoje. → AC7, SAC4
2. **GREEN D2:** variante `Refused` em `lib.rs`, conversão no `do_submit`, passagem direta no `with_retry`. O WARN "batch submission failed" do `grpc_client.rs:130` desce para DEBUG no `Refused` (o log da recusa é do `run_transport`, D8).
3. **Backoff (D11):** helper com testes de curva, teto, `reset()` e jitter determinístico.
4. **Servidor de teste:** `tests/support/network.rs` passa a aceitar `grpc-message` e uma resposta HTTP 403 sem `grpc-status`. → SAC4
5. **RED `run_transport`:** AC1, AC2, AC3, AC4, AC5, AC6 e AC8, com o servidor gRPC de teste e tempo pausado, junto dos testes de transporte que já existem em `src/main.rs`.
6. **GREEN D3, D4, D5, D8:** modo recusado no `run_transport`, `envelopes_refused` no `AgentState`, `agent.envelopes.refused_total` no `self_metrics`, função de tratamento da mensagem. → SAC3
7. **Refresh (D6):** `RefreshError`, curva no `run_token_refresh` e recadastro do boot pelo tipo. → AC9, AC10, AC11, SAC2
8. **Canal de comandos (D7):** `CommandError::Refused` e as duas curvas no `run`. → AC12
9. **Review adversarial** (2 revisores, checklist de segurança), CI e merge na `develop`, com aprovação. → AC14
10. **Staging (D13):** imagem da `develop` nos dois pods temporários; conferir AC13; remover os pods e revogar o agent de teste ativo.
11. **Fechar:** card no Trello e resultado na story.

---

## Arquivos Envolvidos

**dodo_agent**
- `docs/stories/HU285-story.md` (este arquivo)
- `crates/agent-transport/src/lib.rs` (variante `Refused`)
- `crates/agent-transport/src/retry.rs` (`Refused` sem retry, helper de backoff, testes)
- `crates/agent-transport/src/grpc_client.rs` (conversão do PermissionDenied, nível do log)
- `crates/agent-transport/src/enrollment.rs` (`RefreshError`, recadastro do boot pelo tipo, testes)
- `crates/agent-core/src/lib.rs` (`envelopes_refused`)
- `crates/agent-collectors/src/self_metrics.rs` (`agent.envelopes.refused_total`)
- `crates/agent-command/src/lib.rs`, `crates/agent-command/src/channel.rs` (`CommandError::Refused`, curvas, testes)
- `src/main.rs` (`run_transport`, `run_token_refresh`, testes)
- `tests/support/network.rs` (`grpc-message` e 403 sem `grpc-status`)

**Validação:** manifesto temporário fora dos repos (2 pods no namespace `staging`), removido no fim.

---

## Dev Notes

### Padrões a seguir
- TDD: teste RED antes da mudança.
- Clippy nas 3 features com `RUSTFLAGS="-D warnings"` e o cross Windows, como no CI.
- Testes e build em container `rust:1`, com `CARGO_INCREMENTAL=0`.
- **Sem `unwrap()` em código de produção** (`expect()` com mensagem ou `?`). Locks com `unwrap_or_else(|e| e.into_inner())`, como o `SharedToken` já faz.
- Erros com `thiserror` (`RefreshError`, `CommandError::Refused`).
- Testes de tempo com `tokio::time::pause()` / `start_paused`, sem `sleep` real para esperar condição.
- Commits `fix(HU285): ...` com `Refs: HU285`.
- Exemplo do ERROR de entrada (texto final no review): `ingestor refused this agent (PermissionDenied: <mensagem tratada>); telemetry is discarded, not buffered, until it is accepted again; next probe in 30s. Possible causes: replaced by a newer registration on the same host, agent revoked/disabled/suspended, API key revoked or without ingest:write, organization suspended. If it was replaced and should keep monitoring this host, restart it: it registers again and replaces the other registration.` No refresh, as causas do 403 incluem também o relógio do host mais de 60 s fora.
- Um lote dividido em partes (`split_by_size`) pode ter partes aceitas antes da recusa. Contar o lote inteiro como recusado é aceitável: hoje, no disco, as partes aceitas eram reenviadas.

### NÃO fazer (anti-patterns)
- Decidir pelo texto da mensagem (`contains("replaced")`, `contains("403")`).
- Recadastrar, apagar o certificado ou trocar o `agent_id` ao ser recusado (D9, T3).
- Sair do processo ou falhar o `/healthz` ao ser recusado (D9).
- Apagar do disco o que foi gravado antes da recusa (D3).
- Tratar Unauthenticated como recusa fora do modo recusado: token expirado por falha transitória do refresh tem que ir para o disco (D5).
- Logar a chave de API, o JWT, a chave privada ou o corpo inteiro de uma resposta.
- Campo novo na config (D12) ou crate novo para o jitter (D11).

---

## Perguntas para o Gate 2

Gate 2 aprovado pelo dev em 2026-12-10, com as recomendações abaixo (coluna Decisão).

| # | Pergunta | Recomendação | Decisão |
|---|----------|--------------|---------|
| Q1 | Org suspensa: descartar como as outras recusas, ou guardar com limite? | Descartar (D10). Guardar exigiria ler o texto ou um motivo estruturado do ingestor (Q5), e ingeriria o período suspenso | Descartar, como as outras recusas (D10) |
| Q2 | Teto das sondas e do refresh recusado: 15 min? | 15 min. 30 min ou 1 h economizam pouco (4 contra 2 ou 1 pedido por hora por laço) e atrasam a volta depois de uma reativação | 15 min |
| Q3 | Backoff também nas falhas do refresh que não são 403 (teto de 2 min), ou manter 30 s fixos? | Incluir (D6): cobre a chave revogada, que no refresh volta 401, e ainda deixa cerca de 6 tentativas antes de o token expirar | Incluir, com teto de 2 min (D6) |
| Q4 | Crash loop no boot de um agent cujo cadastro é recusado (item 5): nesta HU ou card próprio? | Card próprio. Resolver exige decidir se o agent fica de pé sem token e o que o `/readyz` mostra, e muda o boot. Só falhar rápido pioraria: com `RestartSec=5`, seriam 2 pedidos a cada 6 s (cerca de 20 por minuto) em vez de 12 a cada 50 s (cerca de 14 por minuto) | Card próprio, fora desta HU |
| Q5 | Abrir cards no `dodo_ingestor`? (a) refresh devolver 503, e não 401, quando o verificador de chave está fora; (b) motivo estruturado (`ErrorInfo.reason`) nas recusas | (a) Sim: com ela, o 401 do refresh vira recusa confiável e entra na curva longa. (b) Só se o Q1 for "guardar" | (a) card próprio no `dodo_ingestor`; (b) não será feito |
| Q6 | Validação no staging com dois pods temporários (D13)? | Sim, como na HU282: é o único jeito de ver a recusa real sem tocar nos agents do cluster | Sim, feita pela sessão principal depois do merge (D13, AC13) |

---

## Implementação (Gate 3)

### Testes por AC
| AC | Teste |
|----|-------|
| AC1, AC2 | `refused_batches_are_dropped_and_logged_once_until_a_probe_is_accepted` (`src/main.rs`) |
| AC3 | `refusal_probes_follow_the_curve_and_start_over_after_acceptance` (curva real), `probes_back_off_and_unauthenticated_counts_as_a_refusal_only_during_one` (laço, curva curta) |
| AC4 | `a_refusal_pauses_the_replay_and_keeps_the_disk_until_a_probe_is_accepted` |
| AC5, AC6 | `probes_back_off_and_unauthenticated_counts_as_a_refusal_only_during_one` e o teste da curva real (AC6) |
| AC7 | `permission_denied_is_a_refusal_and_the_code_decides_not_the_text` (`retry.rs`) e os testes de transporte que já existiam |
| AC8 | `the_shutdown_drain_drops_refused_batches_without_sending_the_rest` |
| AC9 | `a_refused_refresh_backs_off_to_fifteen_minutes_and_starts_over_after_acceptance` |
| AC10 | `a_failed_refresh_backs_off_to_two_minutes` |
| AC11 | `refused_refresh_enrolls_again_with_the_same_key` (já existia) e `only_a_refused_boot_refresh_enrolls_again` |
| AC12 | `reconnects_follow_the_refusal_curve_only_while_refused`, `a_refusal_before_the_first_command_is_typed_and_later_ones_are_not` (`channel.rs`) |
| SAC2 | `a_refused_agent_never_enrolls_again_while_running` (uma hora de refresh recusado). O transporte e o canal de comandos não têm caminho para o `/v1/enroll`: o `enroll_if_needed` só é chamado pelo `enroll_with_retry`, no boot |
| SAC3 | `upstream_text_becomes_one_bounded_line` (`lib.rs`), `refresh_refusal_is_typed_by_the_status_and_its_body_is_bounded` (`enrollment.rs`), `a_refusal_from_the_ingestor_or_a_gateway_is_not_retried` (`grpc_client.rs`) |
| SAC4 | `permission_denied_is_a_refusal_and_the_code_decides_not_the_text`, `a_refusal_from_the_ingestor_or_a_gateway_is_not_retried`, `a_refusal_before_the_first_command_is_typed_and_later_ones_are_not` |

### Desvios em relação à story
1. **D2, onde a conversão fica:** o PermissionDenied vira `Refused` no `with_retry` (`classify_rejection`, `retry.rs`), e não no `do_submit`. É onde o `TransportError::Grpc` já vira o erro final, e o efeito é o mesmo: uma chamada só e a mensagem tratada.
2. **Variante `TransportError::Unauthenticated`**, além de `Refused`. O D5 precisa separar Unauthenticated das outras falhas no `run_transport` sem ler texto. Antes, Unauthenticated virava `NotRetryable`. Fora do modo recusado o comportamento é o de hoje: vai para o disco e, no dreno, não marca o upstream como fora.
3. **`CommandError::Unauthenticated`**, além de `Refused`, pelo mesmo motivo (D7).
4. **Helper de backoff:** `Backoff::next_wait()` (na story, `next()`), com `BackoffCurve` e as constantes `REFUSAL_CURVE` (30 s até 15 min) e `FAILURE_CURVE` (30 s até 2 min) em `retry.rs`.
5. **Testes de tempo:**
   - O `run_transport` virou invólucro de `run_transport_with(..., curva)`, e o `run_token_refresh` virou invólucro de `refresh_loop(tentativa, ...)`.
   - Os testes do laço de transporte usam curva curta (centenas de ms) e tempo real. Com o relógio pausado, o tokio avançaria o tempo sozinho enquanto o servidor gRPC de teste, que roda no mesmo runtime, ainda responde.
   - A curva real (30 s até 15 min) é testada na máquina de estado `TransportRefusal`, com instantes explícitos.
   - O refresh é testado com tempo pausado e tentativas simuladas. O teste do SAC2 também usa tempo pausado, com o servidor HTTP real.
6. **Servidor de teste:** além do `grpc-message` e do HTTP 403 planejados, ele manda a mensagem quando há payload, mesmo com status de erro. Isso cobre o caso de um comando entregue seguido de PermissionDenied (AC12).
7. **Log no teste do canal de comandos:** usa um `Subscriber` mínimo escrito no próprio teste. Assim o `tracing-subscriber` não entra nas dev-dependencies do `agent-command`, cujo `Cargo.toml` não estava na lista de arquivos.
8. **Build local:**
   - O target e o registry do cargo ficaram em bind mount no disco do host, e não em volume Docker, porque o disco da VM do Docker encheu.
   - O clippy cross para Windows (`x86_64-pc-windows-gnu`) não rodou localmente: precisa do target e do mingw, e fica com o runner hospedado do CI. Nenhuma mudança tem código por plataforma.

### Riscos residuais
- Uma sonda que volta Unauthenticated (JWT expirado) gera dois WARN: o genérico "batch submission failed" do `grpc_client` e o "still refuses" do laço. É um par por sonda, não por lote.
- O backoff normal do canal de comandos continua sem voltar a 1 s (item 6 da situação atual). O D7 manteve o backoff de hoje.
- Os testes do laço de transporte usam tempo real, com folga de 300 ms nas esperas. Rodaram 4 vezes seguidas sem falha localmente, mas um runner muito lento pode atrasar uma sonda além da folga.
- O T1 continua aceito: o que chega durante uma recusa que não é definitiva se perde.

---

## Story History

- **2026-11-21, `9d61a4b`:** no boot, um 403 no refresh leva a um cadastro novo com a mesma chave, que reativa um agent `replaced`.
- **2026-12-09, validação da HU281:** uma PermissionDenied para um agent de fora do cluster apareceu no ingestor e virou a HU282.
- **2026-12-10, HU282 (`dodo_ingestor`):** o `replaced` passou a ser aceito por 10 minutos e recusado depois com mensagem própria; o refresh continua exigindo `active` (D3); o recadastro do boot ficou como caminho de volta (D4); a parte do agent veio para este card (D5). Na validação no staging, o agent substituído mandou cada lote recusado para o disco e tentou o replay sem fim.
- **2026-12-10, SPEC e THREAT:** esta story. Ao mapear o contrato, apareceram: o 401 do refresh também para portal fora do ar e para chave revogada; o 403 de proxy virando PermissionDenied no tonic; a troca de PermissionDenied por Unauthenticated depois que o JWT expira (item 7, D5); e o crash loop no boot de agent revogado (item 5, Q4).
- **2026-12-10, Gate 2:** aprovado pelo dev com as recomendações: org suspensa descartada como as outras recusas (Q1), teto de 15 min (Q2), backoff também nas falhas do refresh que não são 403, com teto de 2 min (Q3). O crash loop do boot (Q4) e o 503 do refresh no `dodo_ingestor` (Q5a) viraram cards próprios; sem motivo estruturado (Q5b). A validação no staging (Q6) fica para a sessão principal depois do merge.
- **2026-12-10, implementação:** TDD por task (RED e GREEN em commits separados), do texto tratado do upstream até o canal de comandos. Os desvios e os riscos residuais estão em "Implementação (Gate 3)". A validação no staging (AC13) fica para depois do merge.
