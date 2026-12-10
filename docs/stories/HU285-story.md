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
- ~~O backoff normal do canal de comandos, que nunca zera depois de um stream que funcionou (item 6).~~ Resolvido no review: um stream aceito zera o backoff normal (D7, I3).
- Comando para um stream aberto há mais de cerca de 55 min. O ingestor reautentica cada comando e cada resultado com o JWT da abertura do stream (`internal/auth/principal.go:39-40`, que chama o `VerifyAgentToken` com `WithExpirationRequired` em `internal/enrollment/token.go:88`; TTL de 55 min em `token.go:19`). O card mRtvaikN acompanha.. Como o Kong não corta streams ociosos, o comando é recusado ("agent unavailable") e o stream fecha. Com esta HU o agent reconecta em 1 s, mas o comando se perde.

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
| D4 | **Modo recusado com sondas no `run_transport`.** Ao receber `Refused`, o transporte para de enviar: cada lote ao vivo é descartado e contado, sem ir ao servidor, até a hora da próxima sonda. O primeiro envio depois dessa hora vai como sonda: o lote ao vivo ou, sem lote ao vivo, o replay do disco (review M1). Intervalo: 30 s, dobrando até o teto de 15 min, com jitter de ±20% (D11). Sonda aceita: sai do modo, zera o intervalo e o replay volta. Sonda recusada: descarta e dobra; se ela veio depois de uma espera de 60 s ou mais, a próxima sai em 65 s antes de dobrar, uma vez por degrau (D10 f, review I2). Sonda com outro erro (rede, `Unresponsive`): o lote vai para o disco como hoje, e o modo continua no mesmo intervalo. Um refresh aceito libera uma sonda na hora (review I1). A sonda liberada que falha por outro motivo mantém a sonda já marcada, em vez de empurrá-la uma espera inteira (review N2). A resposta de uma sonda só gasta a liberação do token que ela levou: um refresh aceito enquanto ela estava fora continua liberando uma sonda (review N3) | Hoje é um envio recusado a cada 2 ou 3 s por agent (item 3); no teto, cerca de 8 por hora (cada sonda tem uma reconferência em 65 s). Depois de uma reativação, a volta leva no máximo uma curva (até 18 min com o jitter), mais 65 s se a primeira sonda cair numa entrada velha do cache do ingestor. Se o JWT ainda vale, a própria sonda pega a reativação. Se expirou, as sondas voltam Unauthenticated até o refresh ser aceito, e o refresh aceito libera a sonda na hora. Sem essa liberação, o refresh e as sondas tinham curvas independentes e a volta podia levar cerca de 36 min, o dobro do teto. Um erro de rede não diz nada sobre a recusa, então não muda o intervalo e gasta a sonda liberada pelo refresh | `src/main.rs` (`run_transport`, `TransportRefusal`) |
| D5 | **Unauthenticated é recusa em modo recusado ou depois de um refresh recusado.** Em modo recusado, Unauthenticated numa sonda conta como recusa (descarta e dobra). Um estado compartilhado (`CredentialStatus`, no `TransportConfig`: o mesmo `Arc` no refresh, no transporte e no canal de comandos) é marcado no `RefreshError::Refused` e limpo no refresh aceito, que também soma a geração usada pelo D4. Com ele marcado, Unauthenticated é recusa também fora do modo (review I4). Fora dos dois, Unauthenticated continua indo para o disco. A transmissão em modo recusado liga uma segunda flag no mesmo `CredentialStatus`, lida só pelo canal de comandos (D7, review Q5a). Um 403 do refresh com o `Date` da resposta a mais de 50 s do relógio local não é recusa (`RefreshError::ClockSkew`): o estado não muda, o refresh segue a curva das falhas com um ERROR que pede NTP, e o token expirado continua indo para o disco. Sem `Date`, ou com `Date` ilegível, continua recusa (review N1) | Item 7: depois que o JWT expira, o agent recusado só recebe 401 do Kong. Sem o estado compartilhado, uma recusa que só chega como Unauthenticated nunca ligava o modo. Exemplo: ingestor fora por mais de 10 min (ele também atende o refresh), JWT expirado e agent revogado nesse meio tempo. Na volta, o refresh dava 403 (ERROR), mas o SubmitBatch recebia 401 fora do modo: disco, replay a cada 5 s, buffer até 512 MB e o canal reconectando a cada 60 s. Fora dos dois, Unauthenticated costuma ser token expirado por falha transitória do refresh, que se resolve; o disco guarda até o refresh voltar. O ingestor rejeita a prova do refresh com `proof_timestamp` fora de ±60 s (`verifyRefreshProof`) com o mesmo 403 "agent identity not authorized" da recusa. Sem olhar o `Date`, um host com o relógio fora descartava a telemetria quando o JWT expirava; antes desta HU ela ia para o disco e era reenviada depois que o NTP corrigia o relógio. O limite de 50 s deixa margem para a latência e a resolução de 1 s do `Date` | `src/main.rs`, `agent-transport/src/lib.rs`, `enrollment.rs`, `channel.rs` |
| D6 | **Refresh com erro tipado e backoff.** O `refresh_token` devolve `RefreshError::Refused` (403) ou `RefreshError::Failed` (o resto, com o status quando houver), em vez de texto. No `run_token_refresh`: aceito → próximo em 45 min, como hoje, e zera o backoff; 403 → 30 s, dobrando até 15 min; outra falha (rede, timeout, 401, 429, 5xx, 400) → 30 s, dobrando até 2 min. Jitter de ±20% nos dois. O `enroll_if_needed` decide o recadastro do boot pelo tipo (`Refused`, e também `ClockSkew`: o cadastro não tem prova de horário, então o agent sobe e guarda no disco até o NTP), não por `contains("403")` | Pedido do card. O 401 fica com teto curto porque o ingestor devolve 401 também com o portal fora do ar (Q5). Com teto de 2 min, uma falha às 45 min ainda tem cerca de 6 tentativas antes de o token expirar às 55 min (hoje são 20). Procurar "403" no texto depende da formatação do erro (o `Display` do `anyhow` mostra só o contexto de fora) e de nenhum outro erro conter "403" | `enrollment.rs`, `src/main.rs` |
| D7 | **Canal de comandos com a mesma regra.** PermissionDenied antes de o stream entregar o primeiro comando é recusa: `CommandError::Refused`, próxima tentativa pela curva da recusa (30 s até 15 min) e ERROR uma vez. Unauthenticated nessa hora também é recusa durante a recusa, depois de um refresh recusado ou com a transmissão em modo recusado (D5, review Q5a). Durante a recusa, um fim de tentativa que não é recusa (502/503 do gateway, timeout de conexão, rede) é neutro: mantém a recusa e a mesma espera. Só um stream aceito encerra a recusa (INFO) e zera a curva da recusa e o backoff normal (1 s até 60 s). Aceito quer dizer: vieram cabeçalhos de um servidor gRPC (`content-type: application/grpc`), ou o stream ficou aberto 15 s ou mais (`ACCEPTED_AFTER`) (review I3) | Na abertura, a PermissionDenied é sobre a identidade (mesmo `Authenticate`). Depois de um comando, pode ser sobre um resultado (`result is not a pending command`), que não é recusa do agent. Antes do I3, qualquer erro que não era recusa zerava a curva: com o JWT expirado, os Unauthenticated seguintes iam para o backoff normal e o canal reconectava a cada 60 s para sempre; com o JWT válido, cada falha passageira gerava um ERROR novo. Os cabeçalhos sozinhos não bastam por dois motivos. O ingestor só manda cabeçalhos com o primeiro comando (`internal/command/handler.go` não chama `SendHeader`), então um stream aceito e ocioso só termina quando o gateway o encerra. E o tonic devolve Ok também para um HTTP 503 de gateway sem `grpc-status`. A recusa volta numa ida e volta logo depois do registro, bem antes de 15 s. A flag da transmissão cobre a API key revogada: ela dá 401 no refresh, que não marca nada, e o stream ocioso sobrevive ao JWT; ao reabrir, o Unauthenticated ia para o backoff normal, com um WARN a cada 60 s para sempre | `agent-command/src/channel.rs`, `lib.rs` |
| D8 | **Logs.** ERROR uma vez ao entrar em recusa (transporte, refresh, comandos), com o código, a mensagem do servidor tratada (caracteres de controle trocados, no máximo 256 caracteres), as causas possíveis e o que fazer. WARN a cada sonda ou tentativa recusada, com o total descartado e a próxima espera. DEBUG por lote descartado. INFO na volta, com a duração e o total descartado. No refresh, o corpo do 403 é lido com limite de 512 bytes e tratado do mesmo jeito | Pedido do card: um ERROR claro, sem repetir a cada lote. As causas e o que fazer evitam abrir o código para entender (HU282 T5). Mensagem do servidor tratada evita linha de log forjada | `src/main.rs`, `channel.rs`, `enrollment.rs` |
| D9 | **Sem recadastro com o agent rodando, e o agent não sai do processo ao ser recusado.** O recadastro continua só no boot, como hoje (HU282 D4). O `/healthz` continua 200 | Recadastrar ao ser recusado faria dois agents com o mesmo `host_id` se derrubarem em ciclo, sem restart: cada um se recadastra quando é recusado e é recusado 10 min depois do cadastro do outro. É o revezamento do T1 da HU282 automatizado: dois aceitos quase o tempo todo numa vaga, sem ninguém agir. Sair do processo daria no mesmo, porque o systemd ou o Kubernetes reinicia e o boot recadastra. Parado em modo recusado, a volta exige uma ação (restart), que é o caminho que a HU282 aceitou | `enrollment.rs`, `src/main.rs` |
| D10 | **Org suspensa: descartar, como as outras recusas** (aprovado no Gate 2, Q1) | (a) Sem ler o texto, não dá para separar a org suspensa das outras PermissionDenied (D1). (b) A suspensão é decisão de billing ou de admin: guardar e reenviar depois ingeriria o período suspenso. (c) Numa suspensão longa, o buffer de 512 MB encheria e giraria, que é o problema do card. (d) A volta é automática: a sonda (teto de 15 min) pega a reativação. (e) A recusa fica visível: ERROR no host, `agent.envelopes.refused_total` depois da volta e o status da org no portal. O contador vive só na memória: no caso `replaced` a volta é por restart, que zera o contador antes de ele chegar ao backend, e aí a evidência é o ERROR no log do host e o log do ingestor (review M5). O `agent.envelopes.failed_total` muda de sentido: passa a contar só o que foi para o disco, sem os lotes recusados. (f) O ingestor guarda os entitlements por réplica, com TTL de 60 s e stale-while-revalidate (`internal/entitlements/entitlements.go:143-149`). Com sondas espaçadas, a entrada da réplica já está velha e a primeira sonda depois da reativação pode voltar recusada, inclusive numa réplica que ainda não revalidou. Paliativo no agent: sonda recusada depois de uma espera de 60 s ou mais é refeita uma vez em 65 s antes de dobrar (D4, review I2). A correção de raiz é no ingestor, em card próprio. Guardar com limite exigiria ler o texto ou um motivo estruturado do ingestor (Q5) | — |
| D11 | **Um helper de backoff, sem crate novo.** `agent_transport::retry::Backoff` (início, fator 2, teto, `next()`, `reset()`), usado pelo transporte, pelo refresh e pelo canal de comandos. Jitter de ±20% calculado do `agent_id` e do degrau com `sha2` (já é dependência) | O jitter espalha a frota (cada agent tem um `agent_id`), e o teste fica determinístico. Com o jitter, o teto de 15 min chega a 18 min | `retry.rs` |
| D12 | **Sem campo novo na config.** 30 s, 15 min e 2 min fixos | Mesmo motivo da HU281 D4: um campo novo exige classificação no hot reload (HU280) e validação. Se o staging mostrar outro valor melhor, vira config numa HU própria | — |
| D13 | **Validação no staging com dois pods temporários**, como na HU282 D8: mesmo Secret do DaemonSet, `DODO_HOST_ID` sintético, só o coletor `self_metrics`, `emptyDir` em `/var/lib/aegis` (para o restart do AC13 manter o `agent_id` e a chave), imagem da `develop` depois do merge. Sobe o A, depois o B; o A passa a ser recusado 10 min depois. Os pods são removidos e o agent de teste ativo é revogado no fim. A HU283, da qual o restart dependia, já está no staging (review I5) | Reproduz a recusa real (`replaced`) sem tocar nos agents do cluster. Os outros casos (revogado, org suspensa, 403 no refresh) ficam com os testes. Sem volume, um restart do container gera um `agent_id` novo e não testa o recadastro | — |

---

## Threat Assessment (STRIDE)

| # | Ameaça | Cenário | Risco | Mitigação |
|---|--------|---------|-------|-----------|
| T1 | Denial of Service (perda de dado) | Uma PermissionDenied que não é definitiva faz os agents descartarem telemetria em vez de guardar: bug ou deploy ruim no ingestor, Kong ou proxy mal configurado (403, ver T2), org suspensa por pouco tempo, entrada velha no cache de entitlements de uma réplica do ingestor (D10 f), ou o relógio do host mais de 60 s fora (o refresh volta o mesmo 403 da recusa). Hoje esse dado iria para o disco | Médio | Sondas com teto de 15 min: a volta é automática quando o servidor volta a aceitar (D4). Sonda recusada depois de uma espera de 60 s ou mais é refeita em 65 s (D10 f). O 403 do refresh com o `Date` a mais de 50 s do relógio local é tratado como relógio, não como recusa (D5, review N1). O dado já no disco não é apagado (D3). Fora do modo recusado e sem refresh recusado, Unauthenticated e erros transitórios continuam indo para o disco (D5). ERROR no host e `agent.envelopes.refused_total`. Resíduo aceito: o que chega durante a recusa se perde; nos casos definitivos, se perderia de qualquer jeito quando o buffer girasse. AC1, AC3, AC6 |
| T2 | Spoofing / Tampering | Alguém no caminho forja uma PermissionDenied para calar o agent, inclusive os eventos de segurança | Baixo | Com `verify_server` ligado (o padrão), o status vem dentro da sessão TLS com o servidor verificado, sem cair para texto puro (HU281 SAC1). Mas o canal gRPC confia nas raízes do SO (`tls.rs`, `with_native_roots`), além da CA interna. Então, além do Kong e do ingestor, um proxy com inspeção TLS cuja CA está instalada no host (comum em rede corporativa) pode responder HTTP 403, que o tonic transforma em PermissionDenied: a telemetria é descartada enquanto o proxy bloquear (review M3). Quem instala uma CA no host já controla o host e o dado que sai dele. A sonda traz a volta quando o proxy deixa passar, e o ERROR mostra a mensagem do proxy. A recusa nunca afrouxa a conexão nem mexe na identidade. SAC1 |
| T3 | Elevation of Privilege (billing) | O agent recusado se recadastra sozinho e reabre o revezamento do T1 da HU282: dois agents com o mesmo `host_id` aceitos quase o tempo todo numa vaga | **Alto** se houver recadastro em execução | D9: nenhum recadastro com o agent rodando, e o processo não sai. Teste que conta os pedidos ao `/v1/enroll` (SAC2). O recadastro no boot continua como na HU282 D4, com o mesmo resíduo aceito lá |
| T4 | Denial of Service (servidor e vizinhos) | Agents recusados repetem pedidos sem fim: carga no Kong, no ingestor e no portal, e o limite por IP da rota de cadastro gasto por quem está atrás do mesmo NAT, o que atrasa o refresh dos agents legítimos | Médio (situação atual) | D4, D6 e D7: backoff com teto e jitter. O agent recusado passa de mais de 1.000 pedidos por hora (envios, replays, refresh e stream) para cerca de 16 no teto (8 sondas com as reconferências, 4 refresh e 4 aberturas do stream). Erro de gateway durante a recusa não reinicia a curva (D7). AC3, AC9, AC12 |
| T5 | Denial of Service (disco) | O agent recusado enche o buffer de 512 MB e fica girando com fsync, apagando dado mais antigo que podia ser útil | Médio (situação atual) | D3: lote recusado não vai para o disco; replay pausado. AC1, AC4 |
| T6 | Information Disclosure / Tampering de log | A mensagem do servidor ou o corpo do 403 levam caracteres de controle (linha de log forjada) ou um texto enorme para o log; ou o log de recusa leva a chave de API ou o JWT | Baixo | D8: caracteres de controle trocados, no máximo 256 caracteres, campo estruturado, corpo lido com limite de 512 bytes. A chave de API, o JWT e a chave privada nunca entram no log. SAC3 |
| T7 | Repudiation | O agent descarta dado em silêncio e ninguém sabe por quê | Médio | D8: ERROR na entrada com o motivo do servidor, WARN por sonda com o total, INFO na volta com o total. Contador `agent.envelopes.refused_total`, que vive só na memória: depois de um restart (a volta do `replaced`) ele zera sem chegar ao backend, e o registro fica no log do host e no do ingestor (D10 e, review M5). No servidor, as recusas continuam no log e nas métricas (`status_replaced` e as outras). AC2 |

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
**ENTÃO** as sondas acontecem perto de 30 s, 1, 2, 4, 8, 15 e 15 min (±20%) e, depois de cada sonda recusada que esperou 60 s ou mais, uma reconferência 65 s depois, antes de dobrar (D10 f)
**E QUANDO** um refresh é aceito durante a recusa
**ENTÃO** o próximo lote vai como sonda na hora; se ela falha por outro motivo, a liberação é gasta e a sonda que já estava marcada continua no mesmo horário (review N2)
**E QUANDO** um refresh é aceito enquanto uma sonda está fora, e ela volta recusada ou com falha
**ENTÃO** a resposta não gasta a nova liberação: o próximo lote vai como sonda na hora (review N3)
**E QUANDO** o servidor passa a aceitar
**ENTÃO** a primeira sonda seguinte sai do modo, os lotes seguintes são enviados normalmente e o intervalo volta a 30 s numa nova recusa

### AC4 — Replay pausado, disco preservado
**DADO** registros no disco gravados antes, numa falha transitória, e o servidor passando a recusar
**QUANDO** o replay roda
**ENTÃO** o replay recusado não apaga nem confirma os registros, o replay só roda na hora da sonda, como sonda, e depois da sonda aceita o replay entrega os registros
**E DADO** que não chega nenhum lote ao vivo
**QUANDO** o servidor volta a aceitar
**ENTÃO** a sonda do replay encerra a recusa e entrega os registros (review M1)

### AC5 — Unauthenticated depende do modo
**DADO** o transporte em modo recusado
**QUANDO** a sonda volta Unauthenticated (token expirado)
**ENTÃO** o lote é descartado e o intervalo dobra
**E DADO** o transporte fora do modo recusado, com o último refresh recusado (403)
**QUANDO** um envio volta Unauthenticated
**ENTÃO** é recusa: o lote é descartado e o modo começa (review I4)
**E DADO** o transporte fora do modo recusado, sem refresh recusado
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
**E DADO** um 403 no refresh com o `Date` da resposta a mais de 50 s do relógio local
**QUANDO** o refresh falha seguidamente
**ENTÃO** não é recusa: o estado compartilhado não muda, as tentativas seguem a mesma curva, sai um ERROR só (relógio do host, NTP) e um WARN por tentativa depois dele, e o token expirado continua indo para o disco. Com o `Date` a até 50 s, sem `Date` ou com `Date` ilegível, é recusa (AC9) (review N1)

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
**E QUANDO**, durante a recusa, uma tentativa termina com 502/503 do gateway, timeout ou erro de rede
**ENTÃO** a recusa continua, com a mesma espera, sem ERROR novo (review I3)
**E QUANDO** o servidor aceita o stream (cabeçalhos gRPC, ou o stream fica aberto 15 s ou mais)
**ENTÃO** a recusa acaba (INFO) e a próxima reconexão espera 1 s
**E QUANDO**, depois de um refresh recusado ou com a transmissão em modo recusado, a abertura volta Unauthenticated
**ENTÃO** é recusa, pela curva longa (review I4, Q5a)
**E QUANDO**, com a transmissão aceita e o refresh sem recusa, a abertura volta Unauthenticated
**ENTÃO** a espera segue o backoff normal, como hoje
**E DADO** um stream que entregou um comando e depois termina com PermissionDenied
**QUANDO** o canal reconecta
**ENTÃO** a espera segue o backoff normal (1 s até 60 s)

### AC13 — Staging
**DADO** a imagem da `develop` com esta HU em dois pods temporários com o mesmo `DODO_HOST_ID` (D13), observados por cerca de 75 minutos a partir do boot do A
**QUANDO** o B se cadastra com o A rodando e a janela de 10 min do A acaba
**ENTÃO**
- o A loga um ERROR de recusa, sem WARN ou ERROR por lote depois disso;
- o buffer do A fica em 0 bytes e não aparece "batch send failed, buffering to disk" nem "disk replay failed";
- no log do ingestor, os SubmitBatch recusados do A nos 30 minutos seguintes ficam em até 12, contando as reconferências de 65 s (hoje, cerca de 1 a cada 3 s);
- no refresh seguinte do A (45 min depois do boot), o 403 gera um ERROR e as tentativas seguintes vêm espaçadas pela curva;
- depois que o JWT do A expira (cerca de 55 min depois do boot) e as sondas passam a voltar Unauthenticated, o buffer continua em 0 bytes (D5);
- os 3 agents do cluster não têm regressão.

**E QUANDO** o container do A é reiniciado com o A recusado (restart do container, sem apagar o pod, para o `emptyDir` manter o `agent_id` e a chave; review I5)
**ENTÃO**
- o A recadastra no boot com o mesmo `agent_id` (o refresh do boot volta 403 e o `/v1/enroll` reativa o cadastro);
- o A volta a enviar sem ERROR de recusa, e o B passa a ser o recusado 10 min depois;
- a HU283 (`dodo_ingestor` `9523587`, no staging desde 2026-12-10) invalida no `/v1/enroll` o cache de autenticação também do agent que se cadastra, então o A não recebe o "replaced" do cache depois do recadastro.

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
- `tests/support/network.rs` (`grpc-message`, 403 sem `grpc-status` e, no review, `Reply::Late`)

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
- Exemplo do ERROR de entrada (texto final no review): `ingestor refused this agent (PermissionDenied: <mensagem tratada>); telemetry is discarded, not buffered, until it is accepted again; next probe in 30s. Possible causes: replaced by a newer registration on the same host, agent revoked/disabled/suspended, API key revoked, without ingest:write or not the one this agent registered with, organization suspended; as Unauthenticated, agent removed or its token expired after a refused refresh. If it was replaced and should keep monitoring this host, restart it: it registers again and replaces the other registration.` As causas mudam por caminho (review M4): o canal de comandos não tem a org suspensa; o 403 do refresh não tem a chave revogada (401) nem a org suspensa, e tem o agent removido e o relógio do host mais de 60 s fora.
- Um lote dividido em partes (`split_by_size`) pode ter partes aceitas antes da recusa. Contar o lote inteiro como recusado é aceitável: hoje, no disco, as partes aceitas eram reenviadas.

### NÃO fazer (anti-patterns)
- Decidir pelo texto da mensagem (`contains("replaced")`, `contains("403")`).
- Recadastrar, apagar o certificado ou trocar o `agent_id` ao ser recusado (D9, T3).
- Sair do processo ou falhar o `/healthz` ao ser recusado (D9).
- Apagar do disco o que foi gravado antes da recusa (D3).
- Tratar Unauthenticated como recusa fora do modo recusado e sem refresh recusado: token expirado por falha transitória do refresh tem que ir para o disco (D5).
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
| AC3 | `refusal_probes_follow_the_curve_and_start_over_after_acceptance` (curva real, reconferências de 65 s, liberação pelo refresh), `probes_back_off_and_unauthenticated_counts_as_a_refusal_only_during_one` (laço, curva curta), `an_accepted_refresh_releases_a_probe_at_once`, `the_refresh_tells_the_transport_and_the_channel_what_it_learned`, `a_released_probe_that_fails_keeps_the_probe_already_scheduled` (N2), `an_answer_to_the_old_token_does_not_spend_a_newer_release` (N3) |
| AC4 | `a_refusal_pauses_the_replay_which_probes_on_its_own_without_live_batches` |
| AC5, AC6 | `probes_back_off_and_unauthenticated_counts_as_a_refusal_only_during_one`, `after_a_refused_refresh_unauthenticated_is_a_refusal_too` e o teste da curva real (AC6) |
| AC7 | `permission_denied_is_a_refusal_and_the_code_decides_not_the_text` (`retry.rs`) e os testes de transporte que já existiam |
| AC8 | `the_shutdown_drain_drops_refused_batches_without_sending_the_rest` |
| AC9 | `a_refused_refresh_backs_off_to_fifteen_minutes_and_starts_over_after_acceptance` |
| AC10 | `a_failed_refresh_backs_off_to_two_minutes`, `a_refresh_rejected_for_the_host_clock_is_one_error_and_no_refusal` e `a_forbidden_refresh_far_from_the_ingestor_clock_is_not_a_refusal` (N1) |
| AC11 | `refused_refresh_enrolls_again_with_the_same_key` (já existia), `only_a_refused_boot_refresh_enrolls_again` (401, 500 e erro de rede) e `only_a_refusal_enrolls_again_whatever_the_text_says` (também o relógio fora, N1) |
| AC12 | `reconnects_follow_the_refusal_curve_only_while_refused`, `unauthenticated_while_the_transport_is_refused_is_a_refusal` e `the_transport_tells_the_channel_while_it_is_refused` (Q5a), `gateway_errors_between_refusals_keep_one_refusal` e `a_stream_the_server_accepted_ends_the_refusal_even_without_commands` (`run()` com tempo pausado), `a_refusal_before_the_first_command_is_typed_and_later_ones_are_not` (`channel.rs`) |
| SAC2 | `a_refused_agent_never_enrolls_again_while_running` (uma hora de refresh recusado). O transporte e o canal de comandos não têm caminho para o `/v1/enroll`: o `enroll_if_needed` só é chamado pelo `enroll_with_retry`, no boot |
| SAC3 | `upstream_text_becomes_one_bounded_line` e `upstream_text_loses_every_character_that_breaks_or_hides_a_log_line` (`lib.rs`), `server_text_in_the_other_errors_is_one_bounded_line` (`retry.rs`), `refresh_refusal_is_typed_by_the_status_and_its_body_is_bounded` e `a_refusal_reads_at_most_its_first_bytes_of_a_slow_endless_body` (`enrollment.rs`), `a_refusal_from_the_ingestor_or_a_gateway_is_not_retried` (`grpc_client.rs`), o caso de status 13 em `a_refusal_before_the_first_command_is_typed_and_later_ones_are_not` (`channel.rs`) |
| SAC4 | `permission_denied_is_a_refusal_and_the_code_decides_not_the_text`, `a_refusal_from_the_ingestor_or_a_gateway_is_not_retried`, `a_refusal_before_the_first_command_is_typed_and_later_ones_are_not` |

### Desvios em relação à story
1. **D2, onde a conversão fica:** o PermissionDenied vira `Refused` no `with_retry` (`classify_rejection`, `retry.rs`), e não no `do_submit`. É onde o `TransportError::Grpc` já vira o erro final, e o efeito é o mesmo: uma chamada só e a mensagem tratada.
2. **Variante `TransportError::Unauthenticated`**, além de `Refused`. O D5 precisa separar Unauthenticated das outras falhas no `run_transport` sem ler texto. Antes, Unauthenticated virava `NotRetryable`. Fora do modo recusado o comportamento é o de hoje: vai para o disco e, no dreno, não marca o upstream como fora.
3. **`CommandError::Unauthenticated`**, além de `Refused`, pelo mesmo motivo (D7).
4. **Helper de backoff:** `Backoff::next_wait()` (na story, `next()`), com `BackoffCurve` e as constantes `REFUSAL_CURVE` (30 s até 15 min) e `FAILURE_CURVE` (30 s até 2 min) em `retry.rs`.
5. **Testes de tempo:**
   - O `run_transport` virou invólucro de `run_transport_with(..., curva)`, e o `run_token_refresh` virou invólucro de `refresh_loop(tentativa, ...)`.
   - Os testes do laço de transporte usam curva curta (centenas de ms a poucos segundos) e tempo real. Com o relógio pausado, o tokio avançaria o tempo sozinho enquanto o servidor gRPC de teste, que roda no mesmo runtime, ainda responde.
   - Os dois testes de `run()` do canal de comandos usam tempo pausado: cada tentativa termina numa resposta imediata do servidor de teste, e o que importa é a espera entre tentativas. Rodaram 15 vezes seguidas sem falha.
   - A curva real (30 s até 15 min) é testada na máquina de estado `TransportRefusal`, com instantes explícitos.
   - O refresh é testado com tempo pausado e tentativas simuladas. O teste do SAC2 também usa tempo pausado, com o servidor HTTP real.
6. **Servidor de teste:** além do `grpc-message` e do HTTP 403 planejados, ele manda a mensagem quando há payload, mesmo com status de erro. Isso cobre o caso de um comando entregue seguido de PermissionDenied (AC12).
7. **Log no teste do canal de comandos:** usa um `Subscriber` mínimo escrito no próprio teste. Assim o `tracing-subscriber` não entra nas dev-dependencies do `agent-command`, cujo `Cargo.toml` não estava na lista de arquivos.
8. **Build local:**
   - O target e o registry do cargo ficaram em bind mount no disco do host, e não em volume Docker, porque o disco da VM do Docker encheu.
   - O clippy cross para Windows (`x86_64-pc-windows-gnu`) não rodou localmente: precisa do target e do mingw, e fica com o runner hospedado do CI. Nenhuma mudança tem código por plataforma.

### Riscos residuais
- Uma sonda que volta Unauthenticated (JWT expirado) gera dois WARN: o genérico "batch submission failed" do `grpc_client` e o "still refuses" do laço. É um par por sonda, não por lote.
- Os testes do laço de transporte usam tempo real, com folga de 1 s sobre cada espera (o piso prova que nenhuma sonda saiu antes). Um runner muito lento ainda pode passar da folga.
- `ACCEPTED_AFTER` (D7): um gateway que segura a conexão 15 s ou mais antes de devolver um erro, durante a recusa, encerra a recusa do canal. O custo é um ERROR a mais e a curva recomeçando em 30 s.
- Relógio do host (review N1): sem `Date` na resposta do 403 (um proxy que o remova), o relógio fora continua virando recusa. Com a diferença entre 50 s e 60 s, a prova ainda passa no ingestor, então um 403 nessa faixa é uma recusa de verdade que o agent trata como relógio: o estado não liga e o token expirado vai para o disco, como antes desta HU.
- O canal de comandos não tem a liberação do refresh (D4, I1): depois de uma reativação com o JWT já expirado, os comandos remotos podem levar até uma curva do refresh mais uma do canal (cerca de 36 min) para voltar. A telemetria volta antes. Decisão do coordenador: fica como risco residual, sem correção nesta HU.
- Restart depois de `replaced` (review I5): o processo novo dependia de o `/v1/enroll` do ingestor invalidar o cache de autenticação também do agent que se recadastra, e não só o dos substituídos. A HU283 (`dodo_ingestor` `9523587`) já faz isso e está no staging desde 2026-12-10: a dependência deixou de bloquear o staging. Em outro ambiente, o ingestor com a HU283 sobe antes do agent desta HU. O recadastro mantém o `agent_id` e a chave enquanto `/var/lib/aegis` persistir (`load_or_create_agent_id` e `generate_csr` com a chave existente); sem volume, um restart gera identidade nova.
- CommandStream ocioso: o serviço gRPC do ingestor não tem anotação de timeout no Kong (gitops do staging), e o ingestor só manda cabeçalhos com o primeiro comando. Mesmo assim, o Kong do staging não corta o stream ocioso. Medido em 2026-12-10, por volta de 16:40 UTC, nos 3 agents do DaemonSet (imagem `sha-0723c4d`, rodando desde 14:34 UTC): nenhum "CommandStream error, reconnecting" e nenhum "connecting CommandStream" na última hora. O stream ocioso fica aberto. O critério de 15 s do D7 continua necessário enquanto o ingestor não chamar `SendHeader` depois da autenticação: sem cabeçalhos, só o tempo aberto mostra que o stream foi aceito.
- Chave revogada fora da janela do cache (review R3-1). O ingestor só responde PermissionDenied ("API key revoked") enquanto existe a entrada positiva da chave no cache, por até 300 s. Depois disso, a chave revogada volta Unauthenticated ("invalid API key"), como chave desconhecida.
  - Um agent que não envia nada nesses 5 min (agent, rede ou ingestor fora) nunca entra em recusa: os lotes vão para o disco, o refresh segue a curva das falhas e o canal o backoff normal.
  - É o comportamento de antes desta HU. A correção do Q5a só atua quando a recusa chegou a ligar.
- Org suspensa com comandos (review R3-2). Com o SubmitBatch recusado, a flag de transmissão recusada fica ligada, mas o stream de comandos continua aceito, porque a autenticação dele não olha o plano.
  - Um comando entregue a esse stream depois de 55 min falha por JWT expirado com Unauthenticated, e o canal conta isso como recusa: ERROR com texto de ajuda que não se aplica e esperas da curva longa (de 30 s até 15 min). Nessas esperas, os comandos voltam "agent unavailable".
  - É raro (org suspensa recebendo comandos), e a causa é a reautenticação por comando com o JWT da abertura do stream (card mRtvaikN).
- O T1 continua aceito: o que chega durante uma recusa que não é definitiva se perde.

---

## Review adversarial (2 revisores)

PR #85. Rodada 1 com 2 revisores; rodada 3 da re-verificação do revisor 2 (a rodada 2 só mudou a story). Correções com TDD (RED antes do GREEN, em commits separados); os itens só de documentação estão nesta story. Os hashes saíram da tabela porque cada rebase os troca; a coluna Testes aponta o teste de cada correção.

| # | Achado | Decisão | Testes |
|---|--------|---------|--------|
| I1 | Refresh e sondas com curvas independentes: depois de reativar, até cerca de 36 min para voltar | Refresh aceito soma uma geração no `CredentialStatus` e libera uma sonda na hora. A sonda liberada que falha por outro motivo gasta a liberação (achado na correção). D4 corrigido | `an_accepted_refresh_releases_a_probe_at_once`, `the_refresh_tells_the_transport_and_the_channel_what_it_learned`, teste da curva real |
| I2 | Org reativada: a primeira sonda cai no cache de entitlements velho do ingestor (60 s por réplica) | Sonda recusada depois de uma espera de 60 s ou mais é refeita uma vez em 65 s antes de dobrar. Correção de raiz no ingestor (card do coordenador). D10 (f) e T1 | teste da curva real (`refusal_probes_follow_the_curve_and_start_over_after_acceptance`) |
| I3 | Canal: erro que não é recusa zerava a recusa e a curva (reconexão a cada 60 s para sempre, ou um ERROR por falha passageira) | Durante a recusa, erro que não é recusa é neutro. Só stream aceito encerra a recusa e zera o backoff normal. Aceito: cabeçalhos gRPC ou stream aberto 15 s ou mais, porque o ingestor só manda cabeçalhos com o primeiro comando e o tonic devolve Ok para um 503 de gateway. D7 | `reconnects_follow_the_refusal_curve_only_while_refused`, `gateway_errors_between_refusals_keep_one_refusal`, `a_stream_the_server_accepted_ends_the_refusal_even_without_commands` |
| I4 | Recusa que só chega como Unauthenticated nunca ligava o modo | `CredentialStatus.refused`, marcado no 403 do refresh e limpo no refresh aceito; com ele, Unauthenticated é recusa no transporte e no canal. D5 | `after_a_refused_refresh_unauthenticated_is_a_refusal_too`, `reconnects_follow_the_refusal_curve_only_while_refused` |
| I5 | Restart depois de `replaced`: o cache de autenticação do ingestor recusa o agent recadastrado por até 60 s | Correção no ingestor (HU283, já no staging desde 2026-12-10; deixou de bloquear o staging, e em outro ambiente o ingestor com a HU283 sobe antes do agent). Confirmado: o recadastro mantém o `agent_id` e a chave se `/var/lib/aegis` persistir. AC13 com restart do A; D13 com `emptyDir`; Riscos residuais | — (story) |
| M1 | Sem lote ao vivo, a recusa começada no replay nunca terminava | O tick do replay é a sonda quando `admits(now)`: recusado, os registros ficam no disco; aceito, `accepted()` | `a_refusal_pauses_the_replay_which_probes_on_its_own_without_live_batches` |
| M2 | `sanitize_server_text` só trocava Cc; teste tautológico; texto sem limite no `Transport` do canal e nos outros erros | Troca também Zl/Zp, Cf (bidi, U+200B, U+FEFF) e espaço que não é espaço comum; testes com caracteres explícitos; `NotRetryable`, `RetryExhausted` e o `Transport` do canal com o texto tratado | `upstream_text_loses_every_character_that_breaks_or_hides_a_log_line`, `server_text_in_the_other_errors_is_one_bounded_line`, caso de status 13 do canal |
| M3 | T1/T2 supunham que só Kong e ingestor produzem PermissionDenied | Premissa corrigida no T2: proxy com inspeção TLS (raízes do SO) pode devolver 403. Código não muda | — (story) |
| M4 | Textos de ajuda com causas que não existem naquele caminho | Causas separadas por caminho (transporte, canal, refresh), conferidas no `dodo_ingestor` | — (texto) |
| M5 | `refused_total` só em memória; restart zera | Limite documentado no D10 (e) e no T7, com a mudança de sentido do `failed_total`. Sem persistência | — (story) |
| M6a | Teste do AC11 passava no código antigo | `enrolls_again` extraída; `Failed` com "403" no texto e erro de rede no boot | `only_a_refusal_enrolls_again_whatever_the_text_says`, `only_a_refused_boot_refresh_enrolls_again` |
| M6b | Teste não provava a leitura limitada a 512 bytes | Servidor com corpo anunciado de 10 MB que trava depois de 600 bytes | `a_refusal_reads_at_most_its_first_bytes_of_a_slow_endless_body` |
| M6c | `run()` do canal sem teste de integração | Dois testes de `run()` com tempo pausado contando conexões e ERRORs | `gateway_errors_between_refusals_keep_one_refusal`, `a_stream_the_server_accepted_ends_the_refusal_even_without_commands` |
| M6d | Teto de 300 ms em 7 intervalos com fsync e replay | Curva de 1 s a 4 s, buffer sem fsync nem replay, folga de 1 s; o piso prova que não houve sonda adiantada | `probes_back_off_and_unauthenticated_counts_as_a_refusal_only_during_one` |
| N1 (rodada 3) | Relógio do host mais de 60 s fora: o refresh volta o mesmo 403 da recusa, o estado liga e, com o JWT expirado, a telemetria é descartada em vez de ir ao disco | No 403, o `Date` da resposta a mais de 50 s do relógio local vira `RefreshError::ClockSkew`: não liga o estado, curva das falhas, um ERROR que pede NTP. Sem `Date` ou com `Date` ilegível, recusa como antes. No boot, recadastra como a recusa (o cadastro não tem prova de horário). Uma variante própria, e não `Failed`, para o laço logar o ERROR uma vez e o boot seguir recadastrando. D5, D6, T1 | `a_forbidden_refresh_far_from_the_ingestor_clock_is_not_a_refusal`, `a_refresh_rejected_for_the_host_clock_is_one_error_and_no_refusal`, `only_a_refusal_enrolls_again_whatever_the_text_says` |
| N2 (rodada 3) | `failed` adiava a sonda marcada quando a que falhou era a liberada pelo refresh (no teto, de T+15 para T+29 min) | Só a sonda devida recalcula a próxima; a liberada gasta a liberação e mantém o horário marcado. D4 | `a_released_probe_that_fails_keeps_the_probe_already_scheduled` (tempo pausado) |
| N3 (rodada 3) | `refused`/`failed` liam a geração na hora da resposta: a resposta ao token velho gastava a liberação de um refresh aceito enquanto a sonda estava fora | A geração é capturada antes do envio (`Sent`) e só ela é gasta. D4 | `an_answer_to_the_old_token_does_not_spend_a_newer_release` |
| Q5a (rodada 3) | API key revogada dá 401 no refresh e não liga o estado; o stream ocioso sobrevive ao JWT e, ao reabrir, o Unauthenticated ia para o backoff normal (WARN a cada 60 s, para sempre) | Segunda flag no `CredentialStatus`, ligada e desligada pelo `TransportRefusal`; com ela, o canal trata Unauthenticated como recusa. A regra do refresh não muda. D5, D7 | `unauthenticated_while_the_transport_is_refused_is_a_refusal`, `the_transport_tells_the_channel_while_it_is_refused` |

---

## Story History

- **2026-11-21, `9d61a4b`:** no boot, um 403 no refresh leva a um cadastro novo com a mesma chave, que reativa um agent `replaced`.
- **2026-12-09, validação da HU281:** uma PermissionDenied para um agent de fora do cluster apareceu no ingestor e virou a HU282.
- **2026-12-10, HU282 (`dodo_ingestor`):** o `replaced` passou a ser aceito por 10 minutos e recusado depois com mensagem própria; o refresh continua exigindo `active` (D3); o recadastro do boot ficou como caminho de volta (D4); a parte do agent veio para este card (D5). Na validação no staging, o agent substituído mandou cada lote recusado para o disco e tentou o replay sem fim.
- **2026-12-10, SPEC e THREAT:** esta story. Ao mapear o contrato, apareceram: o 401 do refresh também para portal fora do ar e para chave revogada; o 403 de proxy virando PermissionDenied no tonic; a troca de PermissionDenied por Unauthenticated depois que o JWT expira (item 7, D5); e o crash loop no boot de agent revogado (item 5, Q4).
- **2026-12-10, Gate 2:** aprovado pelo dev com as recomendações: org suspensa descartada como as outras recusas (Q1), teto de 15 min (Q2), backoff também nas falhas do refresh que não são 403, com teto de 2 min (Q3). O crash loop do boot (Q4) e o 503 do refresh no `dodo_ingestor` (Q5a) viraram cards próprios; sem motivo estruturado (Q5b). A validação no staging (Q6) fica para a sessão principal depois do merge.
- **2026-12-10, implementação:** TDD por task (RED e GREEN em commits separados), do texto tratado do upstream até o canal de comandos. Os desvios e os riscos residuais estão em "Implementação (Gate 3)". A validação no staging (AC13) fica para depois do merge.
- **2026-12-10, review adversarial (PR #85):** 2 revisores, 5 importantes e 6 menores, corrigidos com TDD depois do rebase na `develop` (`0723c4d`, HU287). Decisões na seção "Review adversarial". Duas dependências do `dodo_ingestor` ficaram de fora do agent: o cache de entitlements por réplica (I2, card próprio) e a invalidação do cache de autenticação do agent que se recadastra (I5, HU283, antes do rollout desta HU).
- **2026-12-10, review adversarial, rodada 3 (re-verificação final do revisor 2 em `fb86879`: sem achado bloqueante ou importante; R3-1 e R3-2 ficam como riscos residuais, R3-3 e R3-4 corrigidos na story):** a re-verificação do revisor 2 fechou os achados da rodada 1 e trouxe N1 (relógio do host), N2 e N3 (sonda liberada) e Q5a (API key revogada no canal), corrigidos com TDD. A HU283 já está no staging, e a dependência do I5 deixou de existir. Fora de escopo, com card a abrir pelo coordenador: o comando para um stream aberto há mais de cerca de 55 min, que o ingestor recusa com o JWT da abertura.
