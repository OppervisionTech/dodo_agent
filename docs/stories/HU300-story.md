# HU300 — Um helper único de captura de log nos testes, e o teste de vazamento da config sem falso verde

## Contexto

| Campo | Valor |
|-------|-------|
| Card | Trello, board Dodo Monitoring: [US] dodo_agent: um helper único de captura de log nos testes e teste de vazamento da config sem falso verde (https://trello.com/c/vyxZaqZW) |
| Track | **Security-Critical** (obrigatório neste repo; aprovado pelo dev no Gate 1). Só muda código de teste, mas o teste de vazamento é a guarda do SAC2 da HU280: nenhum valor da config, que pode ter segredo, vai para o log |
| Repo | `dodo_agent` |
| Branch | `test/HU300-log-capture-helper`, a partir de `develop` (`04f0e13`). O repo trabalha na `develop`; desvio do main-first já registrado na HU264 |
| Referências | HU292 (`d1b9c68`, #89) e os achados dos 2 revisores dela; HU280 (SAC2); HU285 (D8, `capture_logs`); HU286 (review rodada 2, contorno em `logs.rs`) |
| Destrava | Os cards VNcJ5G94 (boot recusado em crash loop) e mRtvaikN (stream de comandos e JWT), que vão escrever testes de log em `src/main.rs` e em `channel.rs` |

---

## User Story

**Como** time do dodo_agent
**Quero** um único helper de captura de log nos testes, sem corrida com o cache de interesse do tracing, e o teste de vazamento da config sem pontos cegos
**Para** que nenhum outro teste fique instável pelo mesmo motivo da HU292 e o teste de segredo não passe sem ver o evento

### Deve
- Levar o helper da HU292 (subscriber global com writer por thread) para um lugar compartilhado e usar nos testes de `src/main.rs` (`capture_logs`, 5 testes), de `crates/agent-command/src/channel.rs` (`with_default`/`set_default`) e de `crates/agent-collectors/src/logs.rs` (segundo dispatcher vivo).
- Fechar a janela residual da instalação: instalar o subscriber com nível OFF e subir o nível por reload.
- Em `apply_sets_the_log_level_through_the_handle` (`src/main.rs`), instalar um subscriber antes do reload.
- Teste de vazamento da config (`watcher.rs`): sink do processo inteiro, além da captura da thread; asserção de que o WARN de restart apareceu; teste unitário do `loggable` com um erro que carrega o valor; captura até TRACE; exercitar os caminhos "config unchanged" e falha de envio.
- Corrigir o comentário do `capture()` sobre quando o tracing recalcula o interesse.

### Não faz parte desta HU
- Código de produção. Nenhuma linha fora de `#[cfg(test)]` muda, nem o `loggable` nem os `warn!` do watcher (D9, Q4).
- O teste intermitente por relógio `probes_back_off_and_unauthenticated_counts_as_a_refusal_only_during_one` (`src/main.rs:3667`). Ele falhou 1 vez em 200 no laço do review da HU292 por tempo real, sem relação com captura de log (Q5).
- `tests/runtime_lifecycle.rs`: sobe o binário em outro processo e lê a saída dele, sem subscriber de teste.
- Captura de log nos testes do `agent-transport` e do `agent-platform`, que hoje não verificam log. O WARN do fallback da HU287 continua sem teste; pode usar o helper depois, em outro card.
- Crate `tracing-test` ou qualquer dependência nova (D1).

---

## Situação atual (lida no código em 2026-12-14, `develop` em `04f0e13`, sem rodar cargo)

1. **Quatro capturas diferentes, cada uma num crate:**
   - `crates/agent-config/src/watcher.rs:378-445`: o helper da HU292. Subscriber global instalado uma vez, writer por thread (`ThreadCapture`, `:400-408`), nível DEBUG (`:432`) e `rebuild_interest_cache()` depois do `set_global_default` (`:435-438`).
   - `src/main.rs:3057-3094`: `capture_logs`, um `set_default` por teste com `EnvFilter` em `info`. Usado por 5 testes (`:2815`, `:2887`, `:2916`, `:3193`, `:3571`), que contam linhas por nível com `Captured::at`.
   - `crates/agent-command/src/channel.rs:196-221`: o subscriber `Levels`, que conta ERROR e WARN. Instalado com `with_default` (`:236`, `:300`) e com `set_default` (`:349`, `:408`) em 4 testes (`:224`, `:286`, `:323`, `:370`).
   - `crates/agent-collectors/src/logs.rs:785-826`: o subscriber `Cuts`, que guarda o campo `cap` do WARN de limite. O teste `the_warn_says_which_limit_cut_the_pass` (`:831`, só Linux) mantém um segundo `Dispatch` vivo (`_second`, `:839`) para contornar o cache.
2. **Como o tracing-core 0.1.36 decide se um ponto de log interessa** (lido em `callsite.rs` e `dispatcher.rs` da versão do `Cargo.lock`):
   - O interesse de cada callsite fica num cache do processo inteiro.
   - Ele é calculado no primeiro evento do callsite e recalculado para todos os callsites quando um `Dispatch` novo é criado ou quando roda o `rebuild_interest_cache`. Todo `reload` do tracing-subscriber chama esse rebuild (`reload.rs:319`).
   - Se o último registro de `Dispatch` encontrou no máximo um vivo, o cálculo pergunta só ao subscriber padrão **da thread que está calculando**. Uma thread sem subscriber responde "nunca".
   - Com mais de um registrado, ele pergunta a todos os vivos. Sem nenhum vivo, o resultado também é "nunca".
   - Por isso, uma captura por thread (`set_default`, `with_default`) perde os eventos de um callsite que outra thread alcançou primeiro.
3. **Sondas do revisor B da HU292**, com ordem forçada, 10 execuções cada:
   - **Sonda A:** uma thread sem captura passa primeiro pelos callsites do refresh do JWT enquanto um `capture_logs` está ativo. Falhou 10 de 10: 0 ERROR capturados, quando o esperado era 2.
   - **Sonda B:** `apply_sets_the_log_level_through_the_handle` roda em outra thread no meio de uma captura. Falhou 10 de 10: 5 WARN capturados, quando o esperado era 10.
   - Os testes reais, rodando sozinhos, não falharam (0 de 10). A falha depende de ordem entre testes paralelos.
4. **`apply_sets_the_log_level_through_the_handle`** (`src/main.rs:2167-2193`):
   - monta `_subscriber` (`:2172`) e nunca o instala;
   - o `apply` (`:2189`) chama o `set_log_level` (`:834`), que faz o reload e, com ele, o rebuild;
   - sem subscriber na thread e com um só `Dispatch` registrado, todos os callsites do processo viram "nunca". É a sonda B;
   - o teste só confere o filtro guardado no handle (`:2190-2191`).
5. **Janela da instalação** (`watcher.rs:430-438`):
   - Entre o registro do `Dispatch` e ele virar o global (dentro do `set_global_default`), um callsite alcançado em outra thread é calculado sem subscriber e vira "nunca".
   - O `rebuild_interest_cache()` logo depois corrige, salvo quando aquele cálculo ainda está em andamento e grava o "nunca" depois do rebuild.
   - O revisor A provou a janela com atraso injetado no tracing-core: 20 de 20 falham. Instalando com o nível OFF e subindo por reload, 0 de 20.
6. **O teste de vazamento** (`reload_logs_never_carry_config_values`, `watcher.rs:794-817`). Mutantes do revisor B, 20 execuções cada:
   - **Só vê a thread do teste.** O `ThreadCapture` descarta eventos de outras threads. Os mutantes que logam a config numa `std::thread` (m09) ou num `spawn_blocking` (m10) passaram 20 de 20.
   - **Nível DEBUG.** O mutante com `trace!` da config candidata (m07) passou.
   - **Caminhos não exercitados.** "config unchanged" (`:279`, DEBUG) e a falha de envio (`:318`, ERROR) não rodam no teste. Os mutantes que logam a config ali (m06, m05) passaram.
   - **Asserções de presença fracas:** só `contains("collectors")` e `contains("rejected")`. O WARN de restart (`:292-295`) não é conferido; o mutante que o remove (m12) só cai em outro teste, `restart_only_changes_are_never_applied`.
   - **`loggable` sem teste unitário** (`:176-187`). Uma sonda com 11 entradas YAML inválidas não achou nenhuma em que o erro do `serde-saphyr` cite o valor. Por isso, os mutantes que logam `%e` ou `?e` no lugar do `loggable(&e)` (m03, m04) passaram. Só um erro montado com `serde::de::Error::custom` prova a regra.
   - Pegos hoje (20 de 20): m01 e m02 (a config no INFO de aplicada e no WARN de restart), m08 (span com a config), m11 (`tokio::spawn` aguardado) e m13 (sem o INFO). O m14 (`tokio::spawn` solto, nunca aguardado) não é pego por nenhum teste.
7. **Comentário errado** (`watcher.rs:419-426`): diz que o tracing decide "once per process" perguntando à thread que loga primeiro. Faltam o recálculo a cada `Dispatch` novo e a cada reload, e a condição de um único `Dispatch` (item 2).
8. **Mensagens de validação** já têm teste unitário de que não citam valores (`loader.rs:289`, HU280 SAC2). O `load_effective` valida no reload (`loader.rs:111`), mas o watcher nunca é exercitado com uma config que falha na validação.
9. **Dependências.** `tracing-subscriber` é dependência normal do binário e dev-dependency só do `agent-config`; o `agent-command` e o `agent-collectors` não têm. No `Cargo.lock`: tracing 0.1.44, tracing-core 0.1.36, tracing-subscriber 0.3.23.
10. **Precedente para código de teste compartilhado:** `tests/support/network.rs`, incluído com `#[path]` em `src/main.rs:1672`, `crates/agent-command/src/lib.rs:42`, `crates/agent-transport/src/lib.rs:236` e `tests/runtime_lifecycle.rs:3`.
11. **CI** (`.github/workflows/agent-ci-local.yml`): o clippy roda sem `--all-targets`, então código de teste não passa por ele. O tarpaulin exclui `*/tests/*` da cobertura. O job Tests roda `cargo test --features linux --all`.

---

## Decisões Técnicas

| # | Decisão | Justificativa | Referência |
|---|---------|---------------|------------|
| D1 | **Helper único em `tests/support/logs.rs`**, incluído com `#[cfg(test)] #[path = "..."] mod test_logs;` na raiz de cada crate que o usa: `crates/agent-config/src/lib.rs`, `crates/agent-command/src/lib.rs`, `crates/agent-collectors/src/lib.rs` e `src/main.rs`. Itens com `#[allow(dead_code)]`, como no `network.rs`. Alternativas rejeitadas: crate de teste no workspace (pacote novo no `Cargo.lock` e no workspace, sem ganho); `tracing-test` (dependência nova, e captura por escopo, o mesmo problema); um helper copiado por crate (é o que gerou as quatro versões) | Mesmo padrão já usado pelos testes de rede. Cada crate compila o arquivo no próprio binário de teste, e cada binário instala o seu global | `tests/support/network.rs`; Situação atual, itens 1 e 10 |
| D2 | **Um subscriber global por binário de teste, instalado uma vez** (`std::sync::Once`): `registry()` + `reload::Layer` com `LevelFilter::OFF` + `fmt::layer()` sem ANSI e sem hora. A instalação faz o `set_global_default` ainda em OFF e só depois o reload para TRACE. Sai o `tracing::callsite::rebuild_interest_cache()` (API `doc(hidden)`) | Em OFF, o nível máximo do processo fica OFF e as macros nem registram callsite durante a janela. O reload recalcula todos os callsites já com o global no lugar, porque o reload chama o rebuild. Fecha a janela do item 5 (experimento do revisor A: 20 de 20 falhas antes, 0 de 20 depois). Rejeitada: manter o rebuild depois do `set_global_default` (a janela continua) | `watcher.rs:427-445`; `tracing-subscriber` `reload.rs:319` |
| D3 | **A decisão por thread fica no evento, não no cache.** O fmt layer recebe um filtro por camada dinâmico (`filter::dynamic_filter_fn`): ele responde "às vezes" para todo callsite e, a cada evento, deixa passar só se a thread tem captura ativa ou se há um sink do processo armado (D4). Rejeitados: `filter_fn` (estático: grava "sempre" ou "nunca" no cache no primeiro evento, de qualquer thread, `filter_fn.rs:293-300`); formatar todo evento e descartar no writer, como hoje (`OptionalWriter`), que formata cada evento de cada thread | Uma thread sem captura custa uma leitura de thread-local e nada é formatado, o que importa com TRACE (D6) nos testes de rede do binário, que rodam h2 e tonic. O filtro sem dica de nível mantém o OFF da instalação (`Layered::pick_level_hint` devolve o maior entre "sem dica" e OFF) | `tracing-subscriber` `filter/filter_fn.rs:577-596`, `layer/layered.rs:478-526` |
| D4 | **Sink do processo, armado por teste:** `capture_all_threads()` devolve um guard. Enquanto ele vive, todo evento de qualquer thread é gravado nele, além da captura da thread que logou. Só o teste de vazamento o usa. Rejeitados: sink sempre ligado (no binário principal, em TRACE, formataria tudo e cresceria sem limite); só a captura da thread (o ponto cego do item 6) | Fecha o ponto cego das threads (m09, m10), sem custo para os outros testes. Eventos de outros testes que rodam em paralelo entram no sink, o que não atrapalha uma asserção de ausência | Revisor B: `fix-sink-global.diff` pegou m09 e m10 em 10 de 10 |
| D5 | **Todo teste que monta subscriber próprio usa `test_logs::with_default(sub)`**, que chama `install()` antes do `set_default` (correção dos reviews: antes era convenção, `install()` à mão). Só dois testes precisam de subscriber próprio, porque testam o próprio handle de reload: `apply_sets_the_log_level_through_the_handle` e `log_level_reloads_through_the_handle`. O primeiro passa a instalar o subscriber que monta antes do `apply` | O OFF do D2 só fecha a janela se o global for o primeiro `Dispatch` do binário: o nível máximo começa em OFF no tracing-core, então nenhum cálculo está em andamento quando ele é registrado. Com o global vivo, um reload em qualquer thread pergunta a ele e não marca nada como "nunca" (sonda B) | `src/main.rs:2167`, `:2196` |
| D6 | **A captura grava tudo, de TRACE para cima.** O `Logs::at(level)` filtra por nível como o `Captured::at` de hoje (linha que começa pelo nível, sem hora), então as contagens dos testes do `main.rs` não mudam. Rejeitados: DEBUG (m07 passou); nível por captura (API sem uso) | Um `trace!` com a config é vazamento igual a um `warn!`. O custo fica só na thread que captura (D3) | `src/main.rs:3071-3079` |
| D7 | **API do helper** (nomes sugeridos): `install()`; `capture() -> (Logs, Capturing)` (thread atual, até o guard cair; capturas aninhadas formam uma pilha e cada guard tira só a sua, em qualquer ordem); `capture_all_threads() -> (Logs, AllThreads)` (D4); `with_default(sub)` (D5); `Logs::text()`; `Logs::at(level)` (o nível seguido do espaço, no começo da linha); `Logs::agent_at(level)` (só eventos com target de um crate do agent, `agent_*` ou `aegis_agent`, para as contagens); `Logs::lines_with(marker)`, para mensagens de falha curtas (SAC5) | O suficiente para os quatro usos de hoje: texto (watcher), linhas por nível (`main.rs` e `channel.rs`) e campo `cap` (o `logs.rs` passa a ler `cap="per_sec"` no texto) | — |
| D8 | **Teste de vazamento reforçado** (`watcher.rs`): sink do processo armado do começo ao fim, e asserção de ausência do marcador nele e na captura da thread. Asserções de presença, cada uma com o evento esperado: WARN de restart com `endpoint.address`; INFO de config aplicada com `collectors`; WARN de rejeição por YAML; WARN de rejeição por validação (`logging.level` com o valor marcado); DEBUG "config unchanged" (duas verificações com o arquivo igual); ERROR "failed to send config update" (receiver descartado). O teste roda com o tempo do tokio pausado (`start_paused`) e, antes das asserções, espera uma hora virtual: uma tarefa solta do runtime do teste loga antes das asserções, mesmo depois de um timer (m14, w2). Dois canários conferem o próprio teste: um evento numa `std::thread` chega ao sink (B8b) e um evento depois de um timer de 300 ms chega antes das asserções (a espera existe). O marcador é um valor falso, único no binário (`s3cr3t-value`): o `loader.rs` já usa `s3cr3t-name` e `s3cr3t-dsn`, então um marcador mais curto (`s3cr3t`) acharia valores de outros testes no sink de todas as threads | Cada caminho de log do `check_for_changes` passa a rodar e a ser conferido, e o teste falha se a captura não receber o evento, em vez de passar sem vê-lo | `watcher.rs:263-320` |
| D9 | **Teste unitário do `loggable`**: um `ConfigError::Yaml` montado com `serde::de::Error::custom` que cita o valor devolve só a posição (ou "invalid YAML"), sem o valor; um `Io` devolve só o kind. Validação e pull continuam com a mensagem inteira, que já tem teste de não citar valores (`loader.rs:289`) | O `loggable` é a única barreira entre um erro do parser e o log. **Risco residual:** um `warn!` que passe a usar `%e` no lugar do `loggable(&e)` (m03, m04) não é pego por teste, porque nenhum erro do schema atual cita o valor. Fica no checklist do review (Q4) | `watcher.rs:176-187` |
| D10 | **O comentário novo fica no helper** e descreve o item 2 em poucas linhas: cache por processo, recálculo a cada `Dispatch` novo e a cada reload, e a pergunta à thread que calcula enquanto há um só `Dispatch`. O comentário errado sai junto com o helper do watcher | — | `watcher.rs:419-426` |
| D11 | **Dependências:** `tracing-subscriber = { workspace = true }` em `[dev-dependencies]` do `agent-command` e do `agent-collectors`. O `Cargo.lock` só ganha as arestas, sem pacote novo. O binário de produção não muda (SAC4) | Os dois crates passam a compilar o helper nos testes | `Cargo.toml:47` |
| D12 | **Testes do próprio helper no arquivo compartilhado.** Eles rodam nos quatro binários de teste, em milissegundos (Q3): evento que outra thread registrou primeiro; reload de outro subscriber em outra thread; TRACE capturado; isolamento entre capturas de threads diferentes; sink do processo que vê `std::thread` e `spawn_blocking` e para quando o guard cai | Confere o invariante em cada binário, inclusive no do `main.rs`, que tem os testes de reload | — |

---

## Threat Assessment (STRIDE)

| # | Ameaça | Cenário | Risco | Mitigação |
|---|--------|---------|-------|-----------|
| T1 | Information Disclosure | O teste de vazamento passa sem ver o evento, porque ele saiu de outra thread, em TRACE ou num caminho que o teste não roda. Uma mudança que loga a config (DSN, token num parâmetro) chega à produção, ao journald e ao coletor de logs | **Médio** (situação atual: m05, m06, m07, m09, m10 e m14 passam) | D4, D6, D8. SAC1, SAC2 |
| T2 | Information Disclosure (residual) | Um `warn!` do watcher formata o erro sem o `loggable` | Baixo: nenhum erro do schema atual cita o valor | D9 testa a função. O call site fica no checklist do review (Q4) |
| T3 | Denial of Service (pipeline) | Um teste de log instável deixa PRs vermelhos sem motivo, e o time se acostuma a rodar o CI de novo e a ignorar uma falha real | Médio (antes da HU292: 5,2% no watcher; sondas A e B: 10 de 10 com a ordem forçada) | D2, D3, D5. AC2 a AC5, AC9 |
| T4 | Tampering | A mudança encosta, sem querer, em código de produção ou numa dependência normal do binário | Baixo | SAC4 |
| T5 | Information Disclosure (log do CI) | A falha de um teste imprime o sink do processo inteiro no log do CI | Baixo: os valores são falsos | Mensagem de falha só com as linhas que têm o marcador. SAC5 |
| — | Spoofing, Repudiation, Elevation of Privilege | Não se aplicam: só código de teste, sem identidade, credencial nem privilégio | — | — |

---

## Acceptance Criteria

### AC1 — Um helper só
**DADO** a branch pronta
**QUANDO** se procura `set_default`, `with_default`, `Dispatch::new`, `impl tracing::Subscriber` e `rebuild_interest_cache` em `src/` e `crates/`
**ENTÃO**:
- `set_default` só aparece no `test_logs::with_default` do helper, e os dois testes de reload do `main.rs` usam o `with_default` (D5);
- `Captured`, `capture_logs`, `Levels`, `Cuts`, `ThreadCapture` e o `_second` não existem mais.

### AC2 — Callsite alcançado primeiro em outra thread (sonda A)
**DADO** uma captura ativa na thread do teste
**QUANDO** outra thread, sem captura, passa primeiro pelos mesmos callsites e depois a thread do teste loga
**ENTÃO** a captura tem todos os eventos da thread do teste e nenhum da outra.
- RED: no `main.rs`, com o `capture_logs` atual, o teste falha 10 de 10 rodando sozinho (`-- --exact`). No `channel.rs`, com o `Levels`, o mesmo cenário também falha quando roda sozinho.
- GREEN: 0 de 10 nos dois, e o teste do helper (D12) passa nos quatro binários.

### AC3 — Reload em outra thread não apaga a captura (sonda B)
**DADO** uma captura ativa que já recebeu eventos
**QUANDO** outra thread faz o reload do nível de um subscriber próprio, como o `apply` faz
**ENTÃO** os eventos seguintes da thread do teste continuam chegando à captura.
- RED: falha 10 de 10 com o `capture_logs` atual.
- GREEN: 0 de 10.

### AC4 — Os testes de reload do `main.rs`
**DADO** `apply_sets_the_log_level_through_the_handle` e `log_level_reloads_through_the_handle`
**QUANDO** rodam
**ENTÃO**:
- o primeiro instala o subscriber que monta antes do `apply` e continua conferindo que o handle ficou em `debug`;
- o segundo continua provando que o DEBUG some antes do reload e aparece depois;
- os dois passam 50 de 50 no laço do AC9.

### AC5 — Janela da instalação fechada
**DADO** o tracing-core 0.1.36 com o atraso injetado do revisor A (patch local, fora do PR) e o teste do registro em andamento durante a instalação
**QUANDO** o teste roda 20 vezes
**ENTÃO** a instalação de hoje falha 20 de 20 e a do helper novo, 0 de 20.

### AC6 — O que a captura vê
**DADO** o helper instalado
**QUANDO** os testes do helper (D12) rodam
**ENTÃO**:
- um `trace!` da thread que captura aparece;
- duas capturas em threads diferentes não veem os eventos uma da outra;
- com o sink do processo armado, eventos de uma `std::thread` e de um `spawn_blocking` aparecem nele;
- depois que o guard cai, nada mais entra no sink.

### AC7 — Os testes migrados verificam o mesmo
**DADO** os 5 testes do `main.rs`, os 4 do `channel.rs` e o do `logs.rs`
**QUANDO** rodam com o helper
**ENTÃO**:
- as asserções são as mesmas de hoje: contagens por nível; texto do ERROR (`PermissionDenied`, motivo); o INFO com `dropped=`; a ordem `per_sec`, `per_pass` do campo `cap`;
- uma mutação por arquivo derruba o teste. Por exemplo: tirar o ERROR da recusa no `Reconnect` (`channel.rs`), o ERROR da recusa no transporte (`main.rs`) ou o WARN de limite (`logs.rs`).

### AC8 — Mutantes do watcher
**DADO** os mutantes m01, m02 e m05 a m14 do revisor B, aplicados um por vez em `watcher.rs`
**QUANDO** o `cargo test -p agent-config --lib` roda 20 vezes com cada um
**ENTÃO**:
- cada mutante derruba o teste de vazamento em 20 de 20;
- o m12 (sem o WARN de restart) também derruba o teste de vazamento, não só o de restart;
- m03 e m04 ficam registrados no PR como risco residual (D9, Q4).

### AC9 — Sem intermitência
**DADO** o container `rust:1` com `--cpus=2`
**QUANDO** rodam em laço: `cargo test -p agent-config --lib` (300 vezes), `-p agent-command --lib` (300), `--bin aegis-agent --features linux` (200) e `-p agent-collectors --lib` (100)
**ENTÃO** nenhuma falha vem de captura de log. Uma falha por relógio (Não faz parte, Q5) entra no PR com o log e não conta.

### AC10 — CI verde
**DADO** o PR
**QUANDO** o CI roda
**ENTÃO** todos os jobs passam, inclusive o clippy nas 3 features e o build cruzado para Windows

---

## Security Acceptance Criteria

### SAC1 — Vazamento derruba o teste, onde ele é garantido
**DADO** um mutante que loga a config num `trace!`, numa `std::thread` ou num `spawn_blocking` que terminam antes das asserções, ou num `tokio::spawn` do runtime do teste, inclusive depois de um timer
**QUANDO** o teste de vazamento roda
**ENTÃO** falha em 20 de 20, com o marcador encontrado no sink do processo ou na captura da thread.

Fora da garantia (risco residual): uma thread que ninguém espera e que loga depois das asserções. O teste a pega quando ela loga antes (20 de 20 nesta máquina, mutante w4), mas isso depende do escalonador.

### SAC2 — Sem falso verde
**DADO** um helper quebrado de propósito que não grava nada (mutação local, fora do PR)
**QUANDO** o teste de vazamento roda
**ENTÃO** falha nas asserções de presença em vez de passar sem ver os eventos

### SAC3 — `loggable` nunca devolve o valor
**DADO** um `ConfigError::Yaml` cuja mensagem cita um valor marcado, com e sem posição, e um `ConfigError::Io`
**QUANDO** passa pelo `loggable`
**ENTÃO** a saída não contém o valor, traz a linha e a coluna quando o erro tem posição e, no `Io`, só o kind

### SAC4 — Produção intacta
**DADO** o diff da branch
**QUANDO** é revisado
**ENTÃO**:
- só muda código dentro de `#[cfg(test)]`, o `tests/support/logs.rs`, `[dev-dependencies]`, as arestas novas no `Cargo.lock` e esta story;
- `cargo tree -e normal` do binário, nas features `linux`, `lite` e `windows`, é igual antes e depois.

### SAC5 — Falha sem despejo do processo
**DADO** uma falha no teste de vazamento
**QUANDO** a asserção imprime a mensagem
**ENTÃO** a mensagem traz só as linhas com o marcador (`Logs::lines_with`), não o sink do processo inteiro

---

## Tasks

1. **Testes RED**, num commit `test(HU300): ...`, usando os helpers atuais: sondas A e B no `main.rs`; o cenário da sonda A no `channel.rs` com o `Levels`; e, no watcher, um `trace!` capturado pelo `capture()` atual. Registrar as falhas, rodando cada teste sozinho 10 vezes. → AC2, AC3, AC6
2. **Helper** `tests/support/logs.rs` (D1 a D7, D10), com os testes próprios (D12); `mod test_logs` nos quatro crates; dev-dependencies (D11). → AC6
3. **`watcher.rs`**: migrar os testes; reforçar o teste de vazamento (D8); teste unitário do `loggable` (D9); remover o helper local e o comentário errado. → AC8, SAC1, SAC2, SAC3, SAC5
4. **`src/main.rs`**: os 5 testes no helper; as sondas viram testes permanentes; os dois testes de reload com `install()` (D5). → AC2, AC3, AC4, AC7
5. **`channel.rs`**: os 4 testes no helper. → AC7
6. **`logs.rs`**: o teste do `cap` no helper, sem o `_second`. → AC7
7. **Experimento da janela** com o tracing-core com atraso (patch local, não vai para o PR). → AC5
8. **Mutantes**: os do watcher e um por arquivo migrado, mais a mutação do SAC2. → AC7, AC8, SAC1, SAC2
9. **Laços** com 2 CPUs. → AC4, AC9
10. **Checagens locais** no container `rust:1`: `cargo fmt --all -- --check`; clippy com `-D warnings` nas 3 features e cruzado para Windows; `cargo test --features linux --all`; o grep do AC1; o `cargo tree` do SAC4. → AC1, AC10, SAC4
11. **Review adversarial** (2 revisores, checklist de segurança), CI e merge na `develop`, com aprovação. Atualizar o card no Trello a cada passo. → AC10

---

## Arquivos Envolvidos

**dodo_agent** (lista fechada)
- `docs/stories/HU300-story.md` (este arquivo)
- `tests/support/logs.rs` (novo)
- `crates/agent-config/src/lib.rs` (só o `mod test_logs`)
- `crates/agent-config/src/watcher.rs` (só o módulo `tests`)
- `crates/agent-command/src/lib.rs` (só o `mod test_logs`)
- `crates/agent-command/src/channel.rs` (só o módulo `tests`)
- `crates/agent-command/Cargo.toml` (`[dev-dependencies]`)
- `crates/agent-collectors/src/lib.rs` (só o `mod test_logs`)
- `crates/agent-collectors/src/logs.rs` (só o módulo `tests`)
- `crates/agent-collectors/Cargo.toml` (`[dev-dependencies]`)
- `src/main.rs` (só o `mod test_logs` e o módulo `tests`)
- `Cargo.lock` (arestas das dev-dependencies)

---

## Dev Notes

### Padrões a seguir
- **Código de produção sem `unwrap()`, `expect()` nem `unsafe`.** Esta HU não deve tocar em código de produção; se precisar, para e volta ao Gate 2. Nos testes e no helper, `expect` com mensagem, como hoje.
- **Não rodar `cargo` fora do container de build.** A fase de SPEC não rodou nada, porque o cargo baixa crates. Na implementação, testes e build no container `rust:1` com `CARGO_INCREMENTAL=0`, como nas HUs anteriores.
- `#[path]` relativo ao arquivo que declara o módulo: `"../../../tests/support/logs.rs"` nos `lib.rs` dos crates e `"../tests/support/logs.rs"` no `src/main.rs`, como o `network.rs`.
- O teste do `logs.rs` é `#[cfg(target_os = "linux")]`. No macOS o helper fica sem uso nesse crate; o `#[allow(dead_code)]` evita warning.
- Formato do texto capturado: sem ANSI e sem hora, para o `at(level)` achar o nível no começo da linha. Um campo `&str` sai entre aspas no fmt (`cap="per_sec"`).
- A espera do D8 é de tempo virtual (`start_paused`): o tokio avança o relógio até o próximo timer quando o runtime fica parado, então uma hora custa milissegundos. Sem `sleep` de tempo real para esperar condição. O watcher não usa timer no `check_for_changes`, então o tempo pausado não muda o que ele faz.
- A captura é por thread. Entram: o corpo de um `block_on`, um `block_in_place` e uma task de runtime `current_thread`. Não entram: uma task de runtime `multi_thread`, um `spawn_blocking` e uma `std::thread` (doc-comment do `capture()`). Os cards VNcJ5G94 e mRtvaikN usam isso.
- Contagens por nível com `agent_at`: a captura grava tudo em TRACE, inclusive hyper, h2 e tonic, e um bump de dependência que logue no mesmo nível não deve quebrar a contagem.
- RED do D4 por mutação: com o helper atual, o teste de vazamento não pega m09 e m10 (evidência do revisor B). Com o helper novo, pega. Registrar os números no PR.
- Commits com `Refs: HU300`.

### NÃO fazer (anti-patterns)
- `tracing::subscriber::set_default`, `with_default` ou `Dispatch::new` em teste novo; subscriber próprio só pelo `test_logs::with_default` (AC1, D5).
- `filter_fn` estático ou qualquer filtro que decida pela thread no `register_callsite` (D3).
- Chamar `tracing::callsite::rebuild_interest_cache()` (API `doc(hidden)`); o reload do D2 já recalcula.
- Sink do processo sempre ligado (D4).
- `--test-threads=1` ou serializar testes para esconder corrida.
- Usar valor que pareça credencial real nos testes, ou imprimir o sink inteiro numa falha (SAC5).
- Mudar o `loggable`, os `warn!` do watcher ou qualquer código fora de teste nesta HU.

---

## Plano de validação

- **Local** (implementação): Tasks 7 a 10, no container `rust:1`, com os números no PR.
- **Staging:** não se aplica. Nada muda no binário (SAC4). O dev ou o orquestrador só confere o CI do PR e, depois do merge, que o próximo PR do repo passa no job Tests sem nova tentativa.

---

## Perguntas para o Gate 2 (decididas em 2026-12-14, com as recomendações)

- **Q1. Toda captura em TRACE?** O filtro do D3 limita o custo à thread que captura, mas os testes de rede do `main.rs` passam a formatar os `trace!` do h2 e do tonic nessa thread. **Decisão: sim.** É o único jeito de o teste de vazamento ver um `trace!`, e as contagens por nível não mudam.
- **Q2. Sink do processo armado só pelo teste de vazamento (D4)?** A alternativa era um sink sempre ligado, mais simples e mais caro. **Decisão: armado por teste.**
- **Q3. Testes do helper no arquivo compartilhado, rodando nos quatro binários (D12)?** A alternativa era rodar só no `agent-config`. **Decisão: nos quatro.** O que se quer provar é o invariante de cada binário, e o custo é de milissegundos.
- **Q4. Risco residual m03/m04 (D9):** **Decisão: aceito nesta HU**, com um item no checklist do review ("todo erro de config logado passa pelo `loggable`"). A alternativa, deixar o loader injetável no `ConfigWatcher` para forçar um erro que cita valor, muda código de produção.
- **Q5. Intermitente por relógio** (`probes_back_off_and_unauthenticated_counts_as_a_refusal_only_during_one`): **Decisão: fica fora desta HU.** Se aparecer nos laços do AC9, entra no PR com o log e vira card na lista Bugs. Não tem relação com captura de log.

---

## Resultado da implementação (2026-12-14, até o Gate 3)

Tudo no container `rust:1` com `--cpus=2`, offline, com `CARGO_INCREMENTAL=0`. Nada foi enviado ao GitHub.

### Commits (branch `test/HU300-log-capture-helper`)
- `b5b413d` docs: Gate 2 aprovado com as recomendações.
- `1d3a131` test: sondas A e B, callsite de outra thread e TRACE na captura (RED).
- `a743267` fix: helper único `tests/support/logs.rs`, `mod test_logs` nos quatro crates, dev-dependencies e `Cargo.lock`.
- `f2a8a81` fix: teste de vazamento da config sem falso verde (D8) e teste do `loggable` (D9).
- `b1e286b` fix: testes de log do `main.rs` no helper; os dois de reload com `install()` antes.
- `1ad174d` fix: testes de log do `channel.rs` no helper.
- `7673b2a` fix: teste do WARN de limite do `logs.rs` no helper.
- `6aacf8e` fix: o teste do limite confere que o corte é WARN (desvio 6).

### Testes
- **RED**, cada teste sozinho (`--exact`), 10 vezes, com os helpers de antes. As quatro sondas falham 10 de 10 pelo motivo certo:
  - sonda A no `main.rs`: 0 ERROR, esperados 2;
  - sonda B no `main.rs`: 5 WARN, esperados 10;
  - sonda A no `channel.rs`, com o `Levels`: 0, esperado 1;
  - `trace!` no watcher: 0, esperado 1.
- **GREEN**, cada teste sozinho, 10 vezes: 0 falhas nas sondas, nos dois testes de reload, nos 5 testes do helper em cada um dos 4 binários, no teste de vazamento, no do `loggable` e no do limite.
- **Suíte** `cargo test --features linux --all --no-fail-fast`, no estado final (`6aacf8e`): 433 passaram, 0 falharam, 6 ignorados, sem warning. Os 5 testes do helper rodam nos 4 binários (20 execuções).
- **AC1 (grep):** na primeira rodada, `set_default` só aparecia nos dois testes de reload do `src/main.rs`, ambos com `install()` antes. Depois das correções dos reviews, só no `test_logs::with_default` do helper; os dois testes usam o `with_default`, e `Dispatch::new`, `impl tracing::Subscriber` e `rebuild_interest_cache` não aparecem. `Captured`, `capture_logs`, `Levels`, `Cuts`, `ThreadCapture` e `_second` não existem mais.
- **AC5**, tracing-core 0.1.36 com o atraso do revisor A (patch local, fora do PR), 20 execuções por linha:

  | Instalação | sem atraso | atraso no global | atraso e registro em andamento |
  |---|---|---|---|
  | a de antes (`1d3a131`) | 0 | 0 | **20** |
  | a do helper (OFF e reload para TRACE) | 0 | 0 | 0 |
  | a do helper instalada direto em TRACE (mutação) | 0 | 0 | **20** |

- **AC9**, laços com 2 CPUs sobre os binários de teste já compilados: `agent-config` 0 falhas em 300; `agent-command` 0 em 300; `agent-collectors` 0 em 100; binário `aegis-agent` (`--features linux`) 0 em 200. Os dois testes de reload do AC4 rodam em cada uma das 200 execuções. O intermitente por relógio da Q5 não apareceu.
- **SAC4:** `cargo tree -e normal` do binário igual antes e depois em `linux` (928 linhas), `lite` (577) e `windows` (920, no target do host). O diff só toca os arquivos da lista: código de teste, o helper, `[dev-dependencies]`, duas arestas no `Cargo.lock` e esta story.

### Mutações (locais, nenhuma vai para o PR)
Os números desta seção são da primeira rodada, sem prova de recompilação. Foram refeitos com prova em "Correções dos reviews", abaixo, e valem os de lá.
- **AC8**, mutantes do revisor B no `watcher.rs`, 20 execuções do teste de vazamento sozinho com cada um:
  - com o teste de antes: pegos m01, m02, m08, m11 e m13 (20 de 20); escapam m03 a m07, m09, m10, m12 e m14 (0 de 20);
  - com o teste novo: **todos os 14 pegos, 20 de 20**. m01, m02, m05 a m11 e m14 caem na ausência no sink de todas as threads; m12 na contagem do WARN de restart; m13 na do INFO; m03 e m04 no formato `invalid YAML at line` do caminho do `load_effective`.
- **SAC1:** os mutantes que logam a config numa `std::thread` (m09), num `spawn_blocking` (m10), num `tokio::spawn` solto (m14) e num `trace!` (m07) derrubam o teste em 20 de 20.
- **Yield do D8 (substituído pela espera em tempo virtual nas correções):** m14 sem os `yield_now` passava 20 de 20 (falso verde); com eles, caía 20 de 20.
- **SAC2:** helper que não grava nada: o teste de vazamento cai nas asserções de presença, 3 de 3.
- **AC6:** sem o sink do processo, o teste de todas as threads cai (3 de 3); com o guard que não desarma, idem; com o reload em DEBUG em vez de TRACE, o teste de níveis cai (3 de 3).
- **AC7**, uma por arquivo: o ERROR da recusa no `Reconnect` virando `debug!` derruba 5 testes do `channel.rs`, e o ERROR da recusa no transporte do `main.rs` virando `debug!` derruba 2 (1 execução cada); o WARN de limite do `logs.rs` virando `debug!` ou removido derruba o teste do limite (3 de 3 cada).

### Desvios da story e por quê
1. **`cargo fmt` e `cargo clippy` não rodaram localmente.** A imagem `rust:1` daqui não tem os componentes `rustfmt` e `clippy`, e instalá-los exige rede. O código segue o estilo do rustfmt à mão (larguras de linha, chamada e cadeia conferidas por script), e o build e os testes nas features `linux`, `lite` e `windows` (target do host) não dão warning. O CI do PR é a checagem que vale (AC10).
2. **Laço do `agent-collectors`:** `cargo test -p agent-collectors --lib` não compila na `develop` sem a feature `linux` (o crate usa `agent_platform::linux`; anterior a esta HU). O laço usou o binário do `cargo test --features linux --all`, o comando do CI, compilado antes do `6aacf8e` (que só acrescenta uma asserção determinística).
3. **Testes do watcher que saíram:** `capture_keeps_events_another_thread_logged_first` (HU292) e o RED do `trace!`. Os dois cenários ficaram nos testes do helper (D12), que rodam nos quatro binários.
4. **m03 e m04 agora são pegos**, pelo formato do erro no caminho do `load_effective`. O risco da Q4 continua nos outros três `warn!(loggable)`, que o teste não alcança, e num erro de verdade que cite o valor. O item do checklist do review fica.
5. **Mutação do D3 (`filter_fn` estático no lugar do `dynamic_filter_fn`) não é detectável nesta pilha.** Instrumentado: o filtro estático responde "não" na thread sem captura, mas o callsite não fica "nunca" no cache, porque a camada de nível (o `reload::Layer` do D2) quer o callsite e o `Layered` transforma o "nunca" do filtro por camada em "às vezes"; o filtro é consultado de novo no evento da thread com captura. É um mutante equivalente com o tracing-subscriber 0.3.23. O D3 fica como está: não depende desse detalhe da combinação de interesses.
6. **O teste do limite do `logs.rs` ficou mais estrito que o de antes:** o `Cuts` contava o evento em qualquer nível, e trocar o `warn!` por `debug!` passava. Agora as duas linhas do corte têm de ser WARN.
7. O D5 (o `install()` antes do subscriber próprio nos dois testes de reload) não tem mutação determinística; o experimento do AC5 cobre a janela.

### Riscos residuais e validação
- m03/m04 (Q4): item do checklist do review, "todo erro de config logado passa pelo `loggable`".
- AC10 depende do CI: fmt, clippy nas 3 features e o build cruzado para Windows não rodaram aqui (desvio 1).
- Staging: não se aplica (SAC4). Depois do merge, conferir que o próximo PR passa no job Tests sem nova tentativa.

### Correções dos reviews (2026-12-14, antes do Gate 3)

Dois reviews adversariais (A: corretude; B: testes e operação), nenhum bloqueante. Tudo no container `rust:1`, offline, `--cpus=2`, em série.

**Commits** (RED antes do fix):
- `bcd91e4` test: o teste de vazamento roda com `start_paused`, espera uma hora virtual antes das asserções e tem dois canários (item 1 e 2). RED por mutação: w2 e B8b passavam (0 de 10) antes deste commit.
- `4719286` test (RED): guards soltos fora de ordem, nível numa linha de continuação e `agent_at`, ainda esboço. Falham 3 testes D12; o das capturas aninhadas passa e cobre o drop do guard (item 3, 5, 6).
- `5da970c` fix: capturas da thread numa pilha; cada guard tira só a sua entrada (item 3, B7).
- `31d968b` fix: `Logs::at` casa `"{level} "` (item 5, B9).
- `1faddd5` fix: `Logs::agent_at` e as contagens do `main.rs` e do `channel.rs` com ele (item 6).
- `6da97a9` fix: `test_logs::with_default` e doc-comment do `capture()` sobre o que é por thread (item 4 e 7). RED do `with_default` é API nova: o teste não compila sem ela; a mutação sem `install()` prova o teste.

**Prova de recompilação.** Para cada mutação: `touch` no arquivo dentro do container, md5 do arquivo mutado dentro do container, log do build guardado com as linhas `Compiling`, md5 do binário de teste. Todas as linhas abaixo têm `Compiling agent-config` (ou o crate do arquivo mutado) no log e um binário com md5 diferente do anterior. Logs em `scratchpad/wave2/tmp-HU300/proof/`, fora do repo.

**Mutações dos reviews e de controle** (teste de vazamento sozinho; helper com a suíte do `agent-config`):

| Mutação | Antes das correções | Depois |
|---|---|---|
| m01 a m14 (revisor B, `watcher.rs`) | — | cada uma cai 20 de 20 |
| w2: `tokio::spawn` que loga a config depois de 300 ms | 0 de 10 | 20 de 20 |
| w4: `std::thread` solta que loga a config | 1 de 20 | 20 de 20 nesta máquina, sem garantia (SAC1) |
| B8b: `capture_all_threads` nunca arma o sink | 0 de 10 | 20 de 20 (canário) |
| sem a espera de uma hora virtual | — | 20 de 20 (canário do timer) |
| B7/h4: o drop do guard não encerra a captura | 0 de 5 | 3 de 3 |
| B7: o drop tira a última captura, não a sua | — | 3 de 3 |
| B9: `at` sem o separador | — | 3 de 3 |
| `agent_at` sem filtro, ou com qualquer target | — | 3 de 3 cada |
| h2 sem o sink, h3 guard que não desarma, h4 nada gravado (SAC2), h5 reload em DEBUG | — | 3 de 3 cada |
| D5: `with_default` sem `install()` | — | 3 de 3 com o teste sozinho; 0 de 3 na suíte (outro teste já instalou) |
| AC7: ERROR da recusa no `channel.rs` como `debug!` | — | derruba 5 testes |
| AC7: WARN de limite do `logs.rs` como `debug!` | — | 3 de 3 |
| AC7: ERROR da recusa no `main.rs` como `debug!` | — | derruba 2 testes |

Uma mutação do próprio teste sobrevive e fica registrada: trocar o canário da `std::thread` por um evento na thread do teste (0 de 20). O canário da thread só pega um sink que receba apenas a thread do teste, e o helper não tem esse modo.

**Testes:** `cargo test --features linux --all --no-fail-fast`: 453 passaram, 0 falharam, 6 ignorados, sem warning (os 10 testes do helper rodam nos 4 binários). `cargo test -p agent-platform --no-default-features --features lite`: 27 passaram, 1 ignorado. Builds `lite` e `windows` (target do host) do binário sem warning. SAC4: `cargo tree -e normal` igual à base nas 3 features (928, 577 e 920 linhas).

**Laços curtos** com `--cpus=2`, binários do estado final: `agent-config` 0 falhas em 100; `agent-command` 0 em 50; `agent-collectors` 0 em 30; binário `aegis-agent` (`--features linux`) 0 em 30.

**Desvios e registros desta rodada:**
1. **Marcador `s3cr3t-value`:** o `loader.rs` já usa `s3cr3t-name` e `s3cr3t-dsn` em testes que rodam em paralelo; com o sink de todas as threads, um marcador mais curto acharia o valor de outro teste. O estreitamento é necessário (D8).
2. **O AC9 não distingue o fix:** os laços passam também na base nesta máquina. A prova do fix é a sonda de ordem forçada do AC2 e do AC3 (10 de 10 falhas antes, 0 depois) e o experimento do AC5. Os laços só provam que o helper não trouxe intermitência.
3. **Fora de escopo, para um card de Bugs:** testes de tempo real do `src/main.rs` e do `channel.rs` que falham sob carga, sem relação com captura de log: `probes_back_off_and_unauthenticated_counts_as_a_refusal_only_during_one`, `the_shutdown_drain_fits_its_budget` (7,555 s contra 7,5 s), `a_mute_server_*` e `a_refusal_*`.
4. **Thread solta (w4):** risco residual, escrito no SAC1. Fechar exigiria esperar threads que o teste não conhece.
5. Os arquivos tocados continuam os da lista.

---

## Story History

- **HU280 (SAC2):** criou o teste `reload_logs_never_carry_config_values` e o `loggable`, para que logs de reload carreguem só nomes de campo e hashes.
- **HU285 (D8):** criou o `capture_logs` do `main.rs` com `set_default` por teste.
- **HU286 (review, rodada 2):** o teste do WARN de limite no `logs.rs` passou a manter um segundo `Dispatch` vivo (`_second`) para contornar o cache.
- **2026-12-11, HU292 (#89, `d1b9c68`, Quick Flow):** o `reload_logs_never_carry_config_values` falhava em 5,2% das execuções com 2 CPUs. A causa era o cache de interesse do tracing-core com um `set_default` por teste. O helper do watcher virou um subscriber global com writer por thread. Os 2 revisores não acharam bloqueante e levaram para este card: o mesmo padrão em `src/main.rs` e no `agent-command` (sondas A e B, 10 de 10); a janela residual da instalação (20 de 20 com atraso injetado; corrigida no experimento com OFF e reload); o comentário impreciso; e os pontos cegos do teste de vazamento (mutantes m03 a m14).
- **2026-12-13, Gate 1:** pela árvore de decisão o card seria Full Flow (só teste, 5 a 8 arquivos). O `CLAUDE.md` do repo exige Security-Critical em toda HU, e o dev aprovou seguir a regra. A análise recomendou fazer esta HU antes do VNcJ5G94 e do mRtvaikN.
- **2026-12-14, SPEC e THREAT:** situação lida no código da `develop` (`04f0e13`) e no código do tracing-core 0.1.36 e do tracing-subscriber 0.3.23. Os números vêm dos experimentos dos revisores da HU292; nada foi rodado nesta fase.
- **2026-12-14, Gate 2:** aprovado pelo dev com as recomendações (Q1 a Q5): captura em TRACE, sink do processo armado só pelo teste de vazamento, testes do helper nos quatro binários, m03/m04 aceitos com item no checklist do review e o intermitente por relógio fora desta HU.
