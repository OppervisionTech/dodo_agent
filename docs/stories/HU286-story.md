# HU286 — `interval_seconds` dos coletores: honrar a config

## Contexto

| Campo | Valor |
|-------|-------|
| Card | Trello, board Dodo Monitoring: [US] interval_seconds dos coletores do dodo_agent é ignorado: honrar a config (https://trello.com/c/PDYcGLqz) |
| Track | **Security-Critical** (obrigatório neste repo). Um valor da config passa a decidir a carga que o agent gera no host, no kube-apiserver, nos serviços monitorados e no backend |
| Repos | `dodo_agent`; `dodo_gitops` (tag da imagem e ConfigMap, para validar) |
| Branch | `fix/HU286-collector-intervals`, a partir de `develop` (`c143819`), rebaseada sobre `0723c4d` (HU287) na implementação e sobre `42f70c3` (HU285) na rodada 2 do review. O repo trabalha na `develop`; desvio do main-first já registrado na HU264 |
| Referências | HU280 (item 9 da situação atual, D1 e D10); review do #80 (o intervalo saiu da impressão digital do coletor) |

---

## User Story

**Como** time de SRE/plataforma que configura os agents
**Quero** que o `interval_seconds` de cada coletor na config seja o intervalo de coleta de verdade
**Para** controlar cadência e volume pela config (e pelo hot reload da HU280) em vez do valor fixo no código

### Deve
- O scheduler usar o `interval_seconds` da config, com o intervalo do código como padrão quando a config não define
- Validar o efeito no volume de dados e no rate limit do coletor de logs antes de ir para o staging
- Ter teste do intervalo aplicado
- Aplicar no hot reload da HU280: mudar o intervalo de um coletor vale sem restart
- Limitar o intervalo (mínimo e máximo por coletor), porque é input de config

### Não faz parte desta HU
- Persistir o offset do coletor de logs entre restarts (também ficou fora da HU280).
- Parar de descartar as linhas acima do limite do coletor de logs. Hoje o offset pula para o fim do arquivo (item 6). Mudar isso muda a semântica do limite; card próprio se o time quiser.
- Métricas delta por passada (`network.bytes.*`, I/O de disco, `postgresql.*`, `redis.*`, `mongodb.*`). Cada ponto é o acumulado do intervalo, e o `dodo_query_api` agrega por média no bucket, então outro intervalo muda a escala do gráfico. Nenhuma config conhecida muda o intervalo desses coletores, e no staging eles estão desligados ou sem alvo. Card próprio se quiserem taxa por segundo.
- Expor os intervalos nos values do Helm. O chart `aegis-agent` fixa no template os mesmos valores do código.
- O parâmetro `max_line_bytes` que `config/agent.yaml` e o `get.sh` escrevem no coletor de logs: nenhum código o lê (o limite de linha é fixo em 16 KB).
- Config remota (`AgentConfigService`).

---

## Situação atual (medida em 2026-12-10, `develop` em `c143819`, staging com a imagem `sha-0e9df68`)

1. **O `interval_seconds` não é lido em lugar nenhum.** O `run_collector` (`crates/agent-core/src/scheduler.rs`) usa `collector.interval()`, fixo em cada coletor. O `build_collector` (`src/main.rs`) não recebe o campo, e o `desired_collectors` o deixa fora da impressão digital (review do #80).

2. **Uma entrada ligada sem o campo impede a subida.** O campo é `u32` com `#[serde(default)]`: ausente vira 0, e o `validate()` recusa coletor ligado com 0 (`collectors[0] has interval_seconds=0, must be >= 1`). Conferido com teste descartável em container `rust:1`. Ou seja, hoje não existe "padrão do código quando a config não define": a config precisa repetir o valor. Entrada desligada sem o campo passa (o ConfigMap do staging tem 5).

3. **O hot reload diz que aplicou e não aplica.** Mudar só o intervalo de um coletor (fora o `security`) passa no `classify_collectors` (`crates/agent-config/src/watcher.rs`) como mudança aplicada. A config efetiva e o `config_hash` mudam, o `reconcile` mantém a task (impressão digital igual) e a cadência continua a do código. No `security`, qualquer mudança exige restart (HU280 D10).

4. **Mapa coletor a coletor** (segundos; "—" = coletor fora da config; "desl." = desligado):

   | Coletor | Código | Instaladores e Helm¹ | `get.sh` modo dev | Staging, DaemonSet (`aegis-agent-config`) | Staging, outros 2 agents² |
   |---|---|---|---|---|---|
   | cpu | 5 | 5 | **10** | **15** | desl. |
   | memory | 5 | 5 | **10** | **15** | desl. |
   | disk | 10 | 10 | **30** | desl. | desl. |
   | network | 5 | 5 | **10** | desl. | desl. |
   | process | 10 | 10 | **15** | desl. | desl. |
   | kubernetes | 15 | 15 | desl. | **30** | — |
   | logs | 1 | 1 | desl. | **5** | desl. |
   | otel | 1 | 1 | 1 | desl. | 1 |
   | heartbeat | 30 | 30 | 30 | 30 | 30 |
   | self_metrics | 30 | 30 | 30 | 30 | 30 |
   | inventory | 3600 | 3600 | 3600 | 3600 | — |
   | security | 15 | 15 | desl. | desl. | desl. |
   | certs | 3600 | 3600 | desl. | — | — |
   | docker | 10 | 10 | 10 | — | — |
   | redis | 10 | 10 | desl. | — | — |
   | postgres, mongodb, mysql, nginx | 15 | 15 | desl. | — | — |
   | kafka | 30 | 30 | desl. | — | — |

   ¹ `config/agent.yaml`, `config/agent-dev.yaml`, `get.sh` (servidor), `scripts/install.sh`, template do chart `aegis-agent` (`dodo_helm_charts`) e `default_collectors()` (arquivo ausente). Todos com os valores do código.
   ² O agent do gateway OTLP e o sidecar do `ai_core` (`dodo_gitops`).

   Honrar a config só muda alguma coisa onde ela difere do código: o DaemonSet do staging (cpu, memory, kubernetes, logs) e o modo dev do `get.sh` (cpu, memory, disk, network e process, mais lentos; só em máquina de dev).

5. **Volume no staging (DaemonSet, 3 pods).** Envelopes por minuto por pod, de 11:48Z a 12:48Z:

   | | Pod A (maior bloco do kubernetes; provável reporter do estado do cluster) | Pod B | Pod C |
   |---|---|---|---|
   | **Total medido** (soma do `batch_size`, 720 lotes) | **874** | **894** | **783** |
   | cpu (17 por passada) | 204 → 68 | 204 → 68 | 204 → 68 |
   | memory (15 por passada) | 180 → 60 | 180 → 60 | 180 → 60 |
   | kubernetes, gauge (1 por passada) | 4 → 2 | 4 → 2 | 4 → 2 |
   | kubernetes, recursos e estado (a cada 4 passadas, item 7) | ~398 | ~288 | ~173 |
   | logs (linhas por minuto no nó) | 77 | 144 | 143 |
   | heartbeat e self_metrics | 24 | 24 | 24 |
   | **Total honrando a config, com o D5** | **~616 (−30%)** | **~636 (−29%)** | **~525 (−33%)** |
   | Total honrando a config, sem o D5 | ~417 (−52%) | ~492 (−45%) | ~438 (−44%) |

   Em bytes, a queda com o D5 é de cerca de 258 envelopes de métrica por minuto por pod, uns 85 MB por dia por pod e 250 MB por dia nos 3. Os logs não mudam de volume, só de agrupamento.

   **Como foi medido** (só leitura: `kubectl get`, `logs` e `port-forward`):
   - Total: soma do `batch_size` das linhas "batch submitted successfully" do log de cada agent (`kubectl logs`), 60 min.
   - Por coletor: envelopes por passada contados no código (nós de 4 vCPUs e pod com limite de cgroup: cpu 17, memory 15) vezes a cadência. O bloco do kubernetes é o lote grande que aparece uma vez por minuto menos a média dos lotes pequenos. Somado às linhas de log medidas no nó, o modelo fica a até 7% do total medido (pod A: 887 contra 874; pod C: 728 contra 783). A previsão de queda não depende dessa diferença: ela tira do total medido só cpu, memory e o gauge do kubernetes, que têm tamanho fixo por passada.
   - Logs: timestamps das linhas dos pods dos 3 namespaces que o coletor lê (`kubectl logs --timestamps --since=60m`), agrupadas por nó. Inclui 2 pods temporários de outra validação.
   - Bytes: uma leitura do `/metrics` de uma réplica do ingestor (port-forward), `bytes_routed_total` dividido pelos envelopes: métrica ≈ 230 B, log ≈ 570 B, heartbeat ≈ 270 B. A segunda leitura, para tirar a taxa por `signal_type`, não saiu: a API do cluster parou de responder desta máquina no meio da coleta. A medição pelo ingestor ficou para a task 9.

6. **O limite do coletor de logs é por passada, e o excedente é descartado.**
   - O laço para quando a passada chega a `max_lines_per_sec`, e o offset do arquivo vai para o fim mesmo assim (`logs.rs`). Os arquivos seguintes da mesma passada também perdem as linhas novas, com um WARN por arquivo.
   - Teste descartável (2 arquivos, com 3.000 e 10 linhas, limite 500): a passada 1 manda 500, a 2 manda 0 e, depois de mais 200 linhas, a 3 manda só as 200. As outras 2.510 se perderam.
   - Com passada de 1 s, o limite funciona como linhas por segundo. Com os 5 s que o staging pede e o código atual, vira 500 linhas a cada 5 s, ou seja, 100 por segundo, 5 vezes menos.
   - Staging (limite 500): os WARN "log rate limit reached" aparecem só no boot (3, 7 e 11 nos 3 pods, todos no primeiro segundo, na releitura dos arquivos; item 7 da HU280). Em mais de 6h30 de regime, nenhum.
   - Pico em 60 min, por nó: 83 linhas em 1 s, 95 em 5 s e 515 em 60 s. Com limite por passada e passada de 5 s, o pico de 5 s fica 5% abaixo do teto, e uma rajada acima de 500 linhas em 5 s (stack trace em crashloop, rollout) perderia linhas que hoje passam.
   - A cada passada o coletor lê cada arquivo inteiro (`read_file_string`) e só depois corta no offset. Passar de 1 s para 5 s divide essas leituras por 5. A latência dos logs sobe até 4 s, mais os 5 s do flush do lote.

7. **O bloco de recursos e estado do kubernetes depende dos 15 s.** `RESOURCES_EVERY = 4` (`kubernetes.rs`): requests, limits e uso dos pods do nó, e o estado do cluster (Deployments, HPAs, PVCs, só no reporter), saem a cada 4 passadas, "once a minute" com 15 s. Com os 30 s do staging, passariam a sair a cada 2 min. É o maior bloco de envelopes do pod (item 5).

8. **Entrada inválida hoje** (teste descartável):
   - `-5`, `1.5`, `"5"`, `~`, vazio e `4294967296` falham no parse com linha e coluna e sem o valor ("invalid u32 at line 3, column 23").
   - `0` em coletor ligado falha no `validate()`; em coletor desligado passa.
   - `4294967295` (136 anos) passa no `validate()`. O `tokio::time::interval` aceita, e o timeout de 2× o intervalo usa `saturating_mul`. Na prática o coletor fica desligado, sem aparecer como desligado.
   - `tokio::time::interval(Duration::ZERO)` entra em pânico. Hoje só o `validate()` impede que o zero chegue lá. Se chegar, a task morre e só é recriada no próximo reload (HU280).

---

## Decisões Técnicas

| # | Decisão | Justificativa | Referência |
|---|---------|---------------|------------|
| D1 | **Campo opcional, com o padrão do código.** `interval_seconds: Option<u32>`, que não aparece no JSON quando ausente. Ausente ou `~` usa o `collector.interval()`. `0` continua erro. O `default_collectors()` (arquivo ausente) passa a deixar o campo ausente. Instaladores e Helm continuam escrevendo os valores, iguais aos do código | O card pede o padrão do código quando a config não define, e hoje ausente é erro (item 2). Fica uma fonte só para o padrão. Efeito colateral: o `config_hash` do staging muda uma vez no upgrade (5 entradas desligadas sem o campo deixam de serializar `0`). Nenhum serviço compara o hash (HU280). Regravar `staging-agent.json` e o hash fixado no teste. **Alternativa para o Gate 2:** serializar ausente como `0` para o hash não mudar | `crates/agent-config/src/lib.rs` |
| D2 | **Limites por coletor no `validate()`** (tabela abaixo). Fora da faixa é erro de validação, pela posição e com a faixa (`collectors[3] interval_seconds out of range [15, 300]`), sem o nome escrito na config e sem o valor. Entrada desligada não é checada. Regra: mínimo de 1 s onde a coleta é local e barata; mínimo igual ao padrão do código onde ela é pesada ou consulta outro sistema; máximo pelo contrato de quem consome | Boot e reload passam pelo mesmo `validate()`: no boot o agent não sobe, e no reload a config atual continua (HU280 AC5, SAC3). Todos os valores das configs conhecidas cabem na tabela (item 4). **Alternativa para o Gate 2:** ajustar ao limite com WARN | `crates/agent-config/src/intervals.rs` (novo), `loader.rs` |
| D3 | **Mudar o intervalo não recria o coletor.** O `DesiredCollector` ganha `interval: Option<Duration>`. O `Supervisor` guarda a instância e um `watch::Sender<Duration>` por task. O `run_collector` escuta o canal e refaz o `interval`. A próxima passada fica em min(prazo atual, agora + intervalo novo), nunca antes de agora: um intervalo menor traz a passada para perto, um maior não adia a que já estava agendada (review I1), e não há passada extra na troca. Uma passada mais longa que o intervalo deixa o prazo para trás; ao fim dela, o prazo vai para o primeiro múltiplo do intervalo ainda à frente, contado do horário agendado, para que um retime nessa hora não dispare uma passada na hora (rodada 2 do review). As somas usam `checked_add` (review M4). O intervalo continua fora da impressão digital. O `Reconciled` ganha `retimed`. A troca vale quando a passada em andamento termina, e essa passada segue com o timeout antigo (risco aceito R1) | Recriar releria os arquivos do coletor de logs (duplicação, item 7 da HU280) e zeraria o estado dos outros (amostra anterior do cpu, contador de passadas do kubernetes). O card fala em recriar; a intenção, valer sem restart, se cumpre sem a releitura. **Alternativa para o Gate 2:** recriar, como o card diz | `crates/agent-core/src/scheduler.rs`, `src/main.rs` (`desired_collectors`) |
| D4 | **Logs: limite por segundo de verdade.** O orçamento da passada é `max_lines_per_sec` × segundos desde a passada anterior (relógio monotônico do tokio), com teto de 120 s (2 × o máximo do logs, para cobrir uma passada pulada). A primeira passada de cada instância tem orçamento de 1 s, como hoje. Nenhuma passada passa de 100.000 linhas, qualquer que seja o limite (review I3): uns 25 MB de envelopes (~254 B cada) montados em ~0,2 s, dentro do timeout de 2 s de um intervalo de 1 s; são 10 s do padrão de 10.000 linhas/s. Sem esse teto, depois de uma trava, uma passada juntaria até 1,2 milhão de linhas (mais de 300 MB) e estouraria o timeout. O limite efetivo fica em min(`max_lines_per_sec`, 100.000 / intervalo): com o padrão de 10.000 linhas/s e intervalo acima de 10 s, o teto descarta linhas abaixo do `max_lines_per_sec` (a 60 s, acima de umas 1.667 linhas/s). O descarte acima do orçamento não muda, com o mesmo WARN, que diz quem cortou no campo `cap`: `per_sec` (o limite por segundo) ou `per_pass` (o teto da passada) (rodada 2 do review) | Mantém o significado do parâmetro com qualquer intervalo, inclusive depois de um reload, sem o coletor precisar saber o intervalo (D3). No staging, até 2.500 linhas por passada de 5 s. A primeira passada com 1 s evita que a releitura do boot cresça 5 vezes. **Alternativa para o Gate 2:** manter o limite por passada (teto de 100 linhas/s no staging, item 6) | `crates/agent-collectors/src/logs.rs` |
| D5 | **Kubernetes: recursos e estado pelo relógio.** Saem na primeira passada e depois quando já passaram 60 s desde a última (tolerância de 1 s), em vez de a cada 4 passadas. O relógio é lido no início da passada, antes da varredura de workloads, cuja latência varia (review I2). Com intervalo que divide 60 (15, 20, 30 s), saem a cada 60 s; com outro, na primeira passada depois de 60 s (a 45 s, a cada 90 s); com 60 s ou mais, em toda passada | O intervalo é a cadência da passada e não deve mudar, sem ninguém pedir, a cadência de outro bloco. Mantém o bloco por minuto (item 7). **Alternativa para o Gate 2:** deixar por passada (no staging, 2 min, e queda de 44 a 52% por pod em vez de 29 a 33%) | `crates/agent-collectors/src/kubernetes.rs` |
| D6 | **Piso no scheduler.** O `run_collector` nunca cria `tokio::time::interval` com menos de 1 s, mesmo que o valor chegue sem passar pelo `validate()`. Timeout continua 2 × o intervalo, com `saturating_mul` | Defesa em profundidade contra o pânico do item 8 | `scheduler.rs` |
| D7 | **Logs operacionais.** INFO quando cada task sobe e quando o intervalo muda, com `collector`, `interval_s` e `source` (`config` ou `default`). O "config reload applied" ganha `retimed`, só com chaves | Sem isso não dá para conferir a cadência efetiva no staging, onde o `RUST_LOG=info` vale. O intervalo é um número validado, não segredo: é uma exceção explícita ao SAC2 da HU280, só para esse campo. O `collector` é o nome do código (`collector.name()`), não o texto da config | `scheduler.rs`, `src/main.rs` |
| D8 | **`security` continua exigindo restart** para qualquer mudança, inclusive no intervalo (HU280 D10). No boot, o intervalo da config vale | Não reabre a decisão da HU280 | `watcher.rs` (só testes) |
| D9 | **Validação no staging.** PR no `dodo_gitops` com a tag nova. Depois de 60 min, repetir a medição do item 5, mais duas leituras do `/metrics` do ingestor. Depois, mudar `cpu` de 15 para 30 no ConfigMap, conferir o hot reload e reverter | Prova a cadência, o volume e o hot reload de ponta a ponta. A volta é reverter o ConfigMap e a tag | `clusters/staging/apps/aegis-agent/` |

### Limites do D2 (segundos)

| Coletor | Padrão (código) | Mínimo | Máximo | Por quê |
|---|---|---|---|---|
| cpu, memory, network | 5 | 1 | 3600 | leitura local e barata (`/proc`) |
| disk | 10 | 1 | 3600 | idem |
| self_metrics | 30 | 1 | 3600 | lê só o próprio processo |
| logs | 1 | 1 | 60 | máximo: latência, e cada passada relê os arquivos inteiros (item 6) |
| otel | 1 | 1 | 1 | o intervalo só define a drenagem do buffer de 10.000 envelopes e não muda volume. Com 5 s, a vazão máxima cairia de 10.000 para 2.000 envelopes/s, e os receptores OTLP passariam a recusar |
| heartbeat | 30 | 10 | 30 | o health monitor expira a chave em 90 s (3 batidas de 30 s); abaixo de 10 s não muda a detecção |
| process | 10 | 10 | 3600 | varre todos os processos, com redaction |
| security | 15 | 15 | 300 | portas e integridade de arquivos; mudança só com restart (D8) |
| kubernetes | 15 | 15 | 300 | listas no kube-apiserver, multiplicadas pelos nós do DaemonSet |
| certs | 3600 | 3600 | 86400 | varre e parseia diretórios de certificados |
| inventory | 3600 | 3600 | 86400 | lista os pacotes do sistema |
| docker, redis | 10 | 10 | 3600 | consulta o serviço monitorado |
| postgres, mongodb, mysql, nginx | 15 | 15 | 3600 | idem |
| kafka | 30 | 30 | 3600 | idem |
| nome desconhecido | — | 1 | 86400 | o coletor nem sobe (HU280); só barra valor absurdo |

---

## Threat Assessment (STRIDE)

Quem edita a config (acesso ao host ou ao ConfigMap) já pode desligar qualquer coletor. O risco novo de honrar o intervalo é de **amplificação**: com intervalos pequenos, o agent vira gerador de carga. Os máximos protegem contratos (TTL do heartbeat, buffer do OTLP) e pegam erro de digitação.

| # | Ameaça | Cenário | Risco | Mitigação |
|---|--------|---------|-------|-----------|
| T1 | Denial of Service (host) | Intervalo de 1 s em coletor pesado (`process` varre o `/proc` com redaction, `inventory` lista pacotes, `certs` parseia diretórios) consome CPU do host monitorado | Médio | Mínimo igual ao padrão do código para os pesados (D2). Vale no boot e no reload (SAC1) |
| T2 | Denial of Service (terceiros) | `kubernetes` a 1 s em cada nó do DaemonSet multiplica as listas no kube-apiserver. Os coletores de integração viram gerador de carga contra Postgres, MySQL, MongoDB, Redis, Kafka, Nginx e Docker | Alto sem limites | Mínimo igual ao padrão do código (D2, SAC1) |
| T3 | Denial of Service (backend) | `cpu`, `memory`, `disk` e `network` a 1 s em muitos hosts multiplicam por 5 o volume desses coletores | Baixo | Mínimo de 1 s. O ingestor tem token bucket por agent e por org. Quem edita a config já pode ligar todos os coletores. Aceito |
| T4 | Denial of Service (agent) | Um `0` que chegue ao scheduler sem validação causa pânico no `tokio::time::interval`; a task morre e o coletor some até o próximo reload | Médio | `validate()` recusa 0 (já hoje) e o scheduler tem piso de 1 s (D6, SAC1) |
| T5 | Tampering (integridade do monitoramento) | Heartbeat acima do TTL de 90 s faz o agent parecer offline e gera alerta falso. Um intervalo enorme desliga um coletor sem que ele apareça como desligado | Médio | Máximo por coletor (D2); heartbeat no máximo 30 s (SAC4); um retime nunca adia a passada já agendada, então trocas seguidas não deixam o heartbeat parado (D3, review I1) |
| T6 | Tampering (perda de dado) | Aumentar o intervalo do logs muda, em silêncio, quanto é descartado: com o código atual, a 5 s, tudo acima de 100 linhas/s se perde (item 6), inclusive evidência de incidente | Médio | Orçamento por segundo pelo tempo decorrido (D4, SAC5), com teto de 100.000 linhas por passada, para uma passada depois de uma trava não estourar memória nem timeout e perder tudo (review I3). Acima de 10 s com o padrão, o teto corta abaixo do `max_lines_per_sec`: está no CHANGELOG e no `config/agent.yaml`, e o WARN diz qual limite cortou (`cap`) |
| T7 | Tampering | O hot reload do intervalo recria o coletor: o logs relê os arquivos e duplica, e o `security` zera a baseline | Médio | O intervalo muda sem recriar (D3); `security` só com restart (D8) |
| T8 | Information Disclosure | A mensagem de erro do intervalo ou o log da troca vaza valores da config (parâmetros podem ter DSN ou token) | Baixo | Erro pela posição e com a faixa (SAC2); o log da troca traz só o nome do código, o número e a origem (D7) |
| T9 | Repudiation | A cadência muda sem rastro | Baixo | "config reload applied" com `retimed`, INFO por task (D7) e hash efetivo no heartbeat (HU280 D3) |

Spoofing e Elevation of Privilege: nada novo. O intervalo não abre conexão nem caminho de arquivo, e caminhos novos continuam exigindo restart (HU280 D10).

---

## Acceptance Criteria

### AC1 — O intervalo da config vale
**DADO** o coletor `cpu` com `interval_seconds: 15`
**QUANDO** o agent sobe
**ENTÃO** ele faz uma passada a cada 15 s (relógio pausado: 4 passadas em 60 s, contra 12 com o padrão), e o INFO da task mostra `interval_s=15` e `source=config`

### AC2 — Sem o campo, vale o padrão do código
**DADO** uma entrada ligada sem `interval_seconds` (ou com `~`)
**QUANDO** o agent sobe
**ENTÃO** ele sobe (hoje não sobe, item 2) e o coletor roda no padrão do código, com `source=default`. Com o arquivo ausente, todos os coletores usam o padrão do código. O padrão de cada coletor está dentro da faixa do D2 (teste com todos os nomes do `build_collector`)

### AC3 — Fora da faixa
**DADO** uma entrada ligada com `0`, com valor abaixo do mínimo ou acima do máximo do coletor
**QUANDO** a config é carregada
**ENTÃO** volta erro de validação com a posição e a faixa. No boot, o agent não sobe; no reload, a config atual continua, com WARN. Negativo, fração, texto e valor acima de `u32` continuam erro de parse com linha e coluna. Entrada desligada não é checada

### AC4 — Hot reload do intervalo
**DADO** o agent rodando com `cpu` e `logs`
**QUANDO** o arquivo muda só o intervalo de um deles
**ENTÃO**
- no poll seguinte a cadência nova vale, sem restart;
- o report traz a chave em `retimed`, e os outros coletores em `kept`;
- a instância é a mesma: o `logs` não relê os arquivos (nenhuma linha duplicada);
- remover o campo volta ao padrão do código;
- no `security`, a mudança espera restart, com WARN (D8).

### AC5 — Limite do logs por segundo
**DADO** `max_lines_per_sec: 500`
**QUANDO** as passadas são de 5 s
**ENTÃO** cada passada aceita até 2.500 linhas, a primeira da instância até 500, e acima disso descarta com WARN, como hoje. Com passadas de 1 s, o comportamento é o atual

### AC6 — Bloco do kubernetes por relógio
**DADO** o coletor `kubernetes` com 15 s e com 30 s
**QUANDO** roda por 5 min (relógio pausado)
**ENTÃO** o bloco de recursos e estado sai a cada 60 s nos dois casos

### AC7 — Staging
**DADO** a imagem nova no DaemonSet do staging
**QUANDO** passam 60 min
**ENTÃO**
- os envelopes por minuto de cada pod caem perto do previsto no item 5 (cerca de 30%), pela mesma medição;
- o heartbeat continua a cada 30 s e o `restartCount` não muda;
- nenhum WARN "log rate limit reached" fora do boot;
- o INFO de cada task mostra o intervalo do ConfigMap.

Depois, com `cpu` de 15 para 30 no ConfigMap, em até 2 polls os 3 pods registram "config reload applied" com `retimed: [cpu#0]`, sem restart, e o ConfigMap volta ao valor de antes

### AC8 — CI verde
**DADO** o PR
**QUANDO** o CI roda (`agent-ci-local.yml`)
**ENTÃO** todos os jobs passam

---

## Security Acceptance Criteria

### SAC1 — Nada roda abaixo do mínimo
**DADO** um intervalo abaixo do mínimo da tabela, no boot ou no reload
**QUANDO** a config é processada
**ENTÃO** nenhum coletor roda com ele. E o `run_collector`, se receber 0 direto, roda com 1 s, sem pânico

### SAC2 — Erro sem valores
**DADO** um intervalo fora da faixa numa entrada que tem parâmetro com segredo
**QUANDO** o erro é logado (boot ou reload)
**ENTÃO** a mensagem cita só a posição e a faixa: nem o nome escrito na config, nem o valor, nem os parâmetros

### SAC3 — Reload inválido não muda nada
**DADO** um reload com intervalo fora da faixa
**QUANDO** ele é processado
**ENTÃO** os coletores, as cadências e o hash reportado continuam os de antes

### SAC4 — Heartbeat dentro do TTL
**DADO** `heartbeat` com intervalo acima de 30 s
**QUANDO** a config é carregada, no boot ou no reload
**ENTÃO** é recusada

### SAC5 — O intervalo não muda o descarte
**DADO** 400 linhas/s constantes e `max_lines_per_sec: 500`
**QUANDO** o intervalo do logs é 1, 5 ou 60 s
**ENTÃO** nenhuma linha é descartada

---

## Tasks

1. **Config** (D1, D2): `Option<u32>`, tabela de limites, `validate()`, regravar `staging-agent.json` e o hash fixado. Testes RED primeiro. → AC2, AC3, SAC2, SAC4
2. **Scheduler** (D3, D6): intervalo no `DesiredCollector`, instância e `watch` por task, `retimed`, piso de 1 s. Testes com relógio pausado. → AC1, AC4, SAC1, SAC3
3. **main.rs** (D3, D7): `desired_collectors` passa o intervalo; INFO por task; `retimed` no log do reload; teste de que o padrão de cada coletor cabe na faixa. → AC1, AC2, AC4
4. **Logs** (D4): orçamento pelo tempo decorrido. → AC5, SAC5
5. **Kubernetes** (D5): bloco de recursos e estado pelo relógio. → AC6
6. **Ponta a ponta** em `tests/runtime_lifecycle.rs`: o arquivo muda o intervalo, o log traz `retimed`, sem restart. → AC4
7. **`config/agent.yaml`**: comentário dizendo que o campo é opcional (ausente = padrão do código) e que há faixa por coletor.
8. **Review adversarial** (2 revisores, checklist de segurança), CI e merge na `develop`, com aprovação. → AC8
9. **Staging** (D9): tag nova, medição de 60 min (logs dos agents e duas leituras do `/metrics` do ingestor), hot reload do `cpu`, reverter. → AC7
10. **Fechar**: card no Trello e resultado do staging na story.

---

## Arquivos Envolvidos

**dodo_agent**
- `docs/stories/HU286-story.md` (este arquivo)
- `crates/agent-config/src/lib.rs` (`Option<u32>`, `default_collectors()`)
- `crates/agent-config/src/intervals.rs` (novo: tabela de limites)
- `crates/agent-config/src/loader.rs` (`validate()`, testes, hash fixado)
- `crates/agent-config/src/watcher.rs` (só testes: intervalo aplicado fora do `security`, restart no `security`)
- `crates/agent-config/tests/fixtures/staging-agent.json` (regravado)
- `crates/agent-core/src/scheduler.rs`
- `crates/agent-collectors/src/logs.rs`
- `crates/agent-collectors/src/kubernetes.rs`
- `src/main.rs`
- `tests/runtime_lifecycle.rs`
- `config/agent.yaml` (só comentário)

**dodo_gitops** (validação)
- `clusters/staging/apps/aegis-agent/daemonset.yaml` (tag da imagem)
- `clusters/staging/apps/aegis-agent/configmap.yaml` (`cpu` de 15 para 30 e de volta, AC7)

---

## Dev Notes

### Padrões a seguir
- TDD: teste RED antes de cada mudança, como nas HU279 e HU280.
- Cadência com relógio pausado do tokio (`#[tokio::test(start_paused = true)]`, `tokio::time::advance`). O logs e o kubernetes usam `tokio::time::Instant` para o teste controlar o tempo. O `test-util` já está nas dev-dependencies do `agent-core` e do `agent-collectors`.
- Clippy nas 3 features (`--features linux`, `--no-default-features --features lite`, `--no-default-features --features windows`) com `RUSTFLAGS="-D warnings"`, e o cross Windows, como no CI.
- Testes e build em container `rust:1` quando a máquina não tem toolchain.
- **Sem `unwrap()` nem `expect()` em código de produção** (regra reforçada no Gate 2): `?`, `match` ou valor padrão. Vale para o piso do intervalo e para o `watch`: erro de envio quer dizer que a task já parou, e é tratado sem pânico.
- Mensagens de validação pela posição, nunca pelo valor (SAC2 da HU280).
- Commits `fix(HU286): ...` com `Refs: HU286`.

### NÃO fazer (anti-patterns)
- Pôr o intervalo na impressão digital do coletor (recria e relê os logs).
- Passar `Duration::ZERO` para `tokio::time::interval`, ou confiar só no `validate()` para isso.
- Multiplicar o limite do logs pelo intervalo configurado: depois de um reload, o coletor não sabe o intervalo (D3). Usar o tempo decorrido.
- Mexer nos instaladores ou no Helm: eles já escrevem os valores do código.
- Logar parâmetros de coletor ou o nome escrito na config.

---

## Perguntas para o Gate 2

**Respondidas em 2026-12-10: Gate 2 aprovado com as recomendações** (ver Story History).

1. **Hot reload do intervalo** (D3): trocar a cadência sem recriar o coletor (recomendado) ou recriar, como o card diz? Recriar faz o `logs` reler os arquivos e duplicar linhas.
2. **Limite do logs** (D4): por segundo, pelo tempo decorrido (recomendado), ou continuar por passada? Por passada, o teto no staging cai de 500 para 100 linhas/s, com o pico medido de 5 s a 5% dele.
3. **Fora da faixa** (D2): erro de validação (recomendado: no boot não sobe, no reload mantém a config, como o 0 hoje) ou ajustar ao limite com WARN?
4. **Mínimos** (D2): igual ao padrão do código para kubernetes, process, certs, inventory e integrações (recomendado), ou 1 s para todos? E o `otel` fixo em 1 s (recomendado)?
5. **Kubernetes** (D5): bloco de recursos e estado a cada 60 s pelo relógio (recomendado) ou por passada? Por passada, no staging ele passa a sair a cada 2 min.
6. **Hash** (D1): aceitar que o `config_hash` do staging mude uma vez no upgrade (recomendado) ou serializar o campo ausente como 0?

| # | Resposta do dev |
|---|---|
| Q1 | Trocar a cadência sem recriar o coletor (D3) |
| Q2 | Limite do logs por segundo, pelo tempo decorrido, com teto de 120 s (D4) |
| Q3 | Valor fora da faixa é erro de validação (D2) |
| Q4 | Mínimo igual ao padrão do código nos coletores pesados e nas integrações; `otel` fixo em 1 s (D2) |
| Q5 | Bloco de recursos e estado do kubernetes pelo relógio, a cada 60 s (D5) |
| Q6 | Aceitar que o `config_hash` mude uma vez no upgrade (D1) |

---

## Notas da implementação (Gate 3)

TDD por task: um commit `test(HU286)` com o teste RED e um `fix(HU286)` com o mínimo para passar. A evidência do RED de cada teste está no relatório do Gate 3.

| Task | Commits (título) | O que entrou |
|---|---|---|
| 1. Config | "test(HU286): intervalo ausente usa o padrão e faixa por coletor (RED)", "fix(HU286): interval_seconds opcional e faixa por coletor no validate()" | `Option<u32>`, `intervals.rs` com a tabela do D2, `validate()`, fixture e hash regravados |
| 2. Scheduler | "test(HU286): cadência do scheduler pelo intervalo da config (RED)", "fix(HU286): scheduler troca a cadência sem recriar o coletor" | instância e `watch` por task, `retimed`, retime só depois de todos os builds, piso do zero, INFO "collector interval set" |
| 3. main.rs | "test(HU286): runtime leva o intervalo da config ao scheduler (RED)", "fix(HU286): runtime passa o interval_seconds ao scheduler" | `desired_collectors` passa o intervalo; `retimed` no "config reload applied" |
| 4. Logs | "test(HU286): limite do logs pelo tempo desde a passada anterior (RED)", "fix(HU286): limite do logs por segundo, pelo tempo decorrido" | orçamento = `max_lines_per_sec` × tempo desde a passada anterior, entre 1 s e 120 s |
| 5. Kubernetes | "refactor(HU286): decisão do bloco de recursos do kubernetes num método", "test(HU286): bloco de recursos e estado do kubernetes pelo relógio (RED)", "fix(HU286): bloco de recursos e estado do kubernetes a cada 60 s pelo relógio" | bloco de recursos e estado a cada 60 s pelo relógio, 1 s de folga |
| 6. Ponta a ponta | "test(HU286): ponta a ponta do intervalo no binário, sem restart" | binário com `memory` a 3600 s, troca para 1 s no arquivo, `retimed` sem restart |
| 7. `config/agent.yaml` | "docs(HU286): comentário do interval_seconds no config/agent.yaml" | comentário do campo opcional e das faixas |
| SAC3 e suíte | "test(HU286): reload com intervalo fora da faixa mantém a config (SAC3)", "test(HU286): fixture do watcher com diretório único por teste" | caso de intervalo fora da faixa no teste de reload recusado; diretório único por teste na fixture do watcher |

### Desvios em relação à story

1. **Piso do D6 só para o zero.** O scheduler troca `Duration::ZERO` por 1 s, mas deixa passar intervalos abaixo de 1 s diferentes de zero. Os valores da config são segundos inteiros, então depois do `validate()` o 0 é o único valor abaixo de 1 s que pode chegar, e o padrão de todo coletor fica dentro da faixa (teste `every_collector_default_is_inside_its_range`). Os testes do scheduler usam coletores de milissegundos, que um piso de 1 s para tudo quebraria. O SAC1 vale como escrito.
2. **`interval_seconds:` vazio ou `~` agora é aceito** como "padrão do coletor". Antes o campo `u32` recusava a config. Registrado como divergência aceita (`interval_null`) em `tests/parse_compat.rs`.
3. **Arquivos fora da lista**, todos só de teste:
   - `crates/agent-config/src/merger.rs`: literais de teste, por causa da troca de tipo.
   - `crates/agent-config/tests/parse_compat.rs`: a divergência do item 2.
   - `crates/agent-config/tests/parse_reference.rs`: teste novo que valida as faixas em `config/agent.yaml`, `config/agent-dev.yaml`, nos heredocs do `get.sh` e do `scripts/install.sh` (lidos dos scripts desde o review M5) e nas fixtures do staging e do Helm.
4. **Ajustes forçados em testes existentes:**
   - o heartbeat dos YAMLs de `tests/runtime_lifecycle.rs` foi de 1 para 30 s, porque 1 s agora é recusado (SAC4);
   - o helper do `watcher.rs` deixou de fixar 5 s, que o `process` agora recusa.
5. **Logs, além do D4:**
   - o piso de 1 s vale para qualquer passada mais próxima que 1 s da anterior, e não só para a primeira; assim, com passadas de 1 s e jitter, o limite fica igual ao de antes;
   - o WARN "log rate limit reached" ganhou o campo `budget`, com a mesma mensagem.
6. **Ordem do TDD:**
   - o teste ponta a ponta (task 6) foi escrito depois das tasks 2 e 3, e o RED foi mostrado contra o `src/main.rs` anterior ao "fix(HU286): runtime passa o interval_seconds ao scheduler";
   - o commit RED da task 1 ("test(HU286): intervalo ausente usa o padrão e faixa por coletor (RED)") saiu sem `cargo fmt`, corrigido no commit seguinte; o squash merge resolve.
7. **Testes de guarda verdes desde o início:** `every_collector_default_is_inside_its_range`, `an_interval_change_applies_except_on_security` (D8), `a_huge_rate_does_not_overflow_the_budget` e o caso do SAC3 no watcher.
8. **Bug de teste da HU280 corrigido de passagem** ("test(HU286): fixture do watcher com diretório único por teste"). Os testes do watcher dividiam o diretório temporário quando subiam no mesmo tick do relógio, que em arm64 anda a 24 MHz. Na develop, deram 5 falhas em 100 execuções num container arm64, inclusive "write: NotFound". Agora o nome leva um contador atômico.

---

## Review adversarial (2 revisores)

Duas rodadas, no PR #87. As provas dos revisores ficaram fora do repo. Cada correção de comportamento tem um commit RED antes do fix. Os testes de guarda foram conferidos contra a mutação que antes sobrevivia.

| # | Achado | Decisão | Commits (título) |
|---|---|---|---|
| I1 | O retime jogava a próxima passada para "agora + novo"; trocas seguidas adiavam a coleta sem fim (heartbeat a 29/30 s a cada 20 s: 1 passada em 301 s, acima do TTL de 90 s) | Próxima passada = min(prazo atual, agora + novo), nunca antes de agora (D3). No flapping, 11 passadas em 301 s | "test(HU286): retime nunca adia a passada que já estava agendada (RED)", "fix(HU286): retime nunca adia a passada que já estava agendada" |
| I2 | O kubernetes lia o relógio depois da varredura de workloads; uma passada lenta fazia o bloco do minuto pular (15 s: 0, 75, 135 s) | Relógio lido no início do `collect()` e passado ao `resources_due(now)`. Teste pelo `collect()` contra uma API falsa em HTTP local, com latência controlada (D5) | "test(HU286): bloco do kubernetes pelo início da passada, via collect() (RED)", "fix(HU286): bloco do kubernetes decidido pelo início da passada" |
| I3 | O teto de 120 s valia para qualquer limite: depois de uma trava, até 1,2 milhão de linhas numa passada, mais de 300 MB, e o timeout estourava com os offsets já no fim | Teto absoluto de 100.000 linhas por passada, com o WARN de rate limit (D4, T6) | "test(HU286): teto absoluto de linhas por passada no logs (RED)", "fix(HU286): logs com teto absoluto de 100.000 linhas por passada" |
| I4 | Uma task que morria entre os passos 1 e 2 do reconcile era parada sem ser reconstruída, e o retime sumia | `stale` sai das decisões do passo 1; o passo 4 não reporta `retimed` de task terminada, e o próximo reconcile a reconstrói | "test(HU286): task que morre no meio do reconcile não é parada nem retimed (RED)", "fix(HU286): reconcile para só o que o passo 1 não manteve" |
| M1 | Nenhum teste prendia o timeout ao intervalo atual | `the_timeout_follows_the_retime`; a mutação "timeout do período inicial" agora falha | "test(HU286): timeout da passada acompanha o retime" |
| M2 | `source=default` e o INFO do boot com `source=config` não eram verificados | O ponta a ponta confere heartbeat#0 30 s `default`, memory#0 3600 s `config` no boot e 1 s `config` no retime; a mutação `log_interval(.., true)` agora falha | "test(HU286): ponta a ponta confere a origem do intervalo e espera o lote" |
| M3 | `every_collector_default_is_inside_its_range` entrava em pânico na variante lite | O teste pula só as integrações que a variante não tem, por `cfg!(feature)` | "test(HU286): padrões dentro da faixa também na variante lite" |
| M4 | `Instant::now() + período` podia entrar em pânico | Helper `after()` com `checked_add` e um instante uns 30 anos à frente como fallback | "test(HU286): intervalo enorme não derruba a task no retime (RED)", "fix(HU286): prazo do retime com checked_add, sem pânico" |
| M5 | O teste das faixas lia cópias do get.sh e do install.sh | O teste extrai os heredocs YAML dos scripts reais e confere a contagem; Helm e staging seguem nas fixtures (outros repos) | "test(HU286): faixas conferidas nos instaladores reais, não em cópias" |
| M6 | A mutação "orçamento por arquivo" passava nos testes do logs | Caso com 2 arquivos (3.000 e 10 linhas, limite 500): a passada emite 500 | "test(HU286): orçamento do logs vale para a passada, somando os arquivos" |
| M7 | O ponta a ponta lia a passada do boot 500 ms depois do primeiro lote | Espera duas leituras iguais a 300 ms | "test(HU286): ponta a ponta confere a origem do intervalo e espera o lote" |
| M8 | Faltava nota de release | Entradas em `[Unreleased]` no `CHANGELOG.md`, com as faixas | "docs(HU286): CHANGELOG com o interval_seconds honrado e as faixas" |
| M9 | Story sem o risco do retime atrasado e com o D5 impreciso para intervalos que não dividem 60 | R1 abaixo; D5 ajustado | "docs(HU286): review adversarial na story (achados, decisões e commits)" |

### Rodada 2

Os 2 revisores conferiram de novo o head da rodada 1 e fecharam todos os achados dela, sem bloqueante nem importante. Ficaram 7 menores, tratados antes do merge. A branch foi rebaseada sobre a `develop` em `42f70c3` (HU285) antes da rodada.

| # | Achado | Decisão | Commits (título) |
|---|---|---|---|
| 1 | Passada extra depois de passada atrasada: o prazo vinha do horário agendado do tick e, depois de uma passada mais longa que o intervalo, ficava no passado; um retime nessa hora caía no "nunca antes de agora" e disparava uma passada na hora (kubernetes a 15 s, passada de 20 s, troca para 300 s: passada aos 20 s) | Ao fim da passada, se o prazo ficou para trás, ele vai para o primeiro múltiplo ainda à frente, contado do horário agendado, com `checked_mul` (D3). No exemplo, a próxima sai aos 30 s e depois a cada 300 s. Sem retime nada muda: o `Skip` do tokio ainda dispara o tick atrasado assim que a passada lenta termina | "test(HU286): retime depois de passada atrasada espera o próximo múltiplo (RED)", "fix(HU286): passada atrasada leva o prazo ao próximo múltiplo" |
| 2 | Ponta a ponta frágil: a passada do boot era dada por inteira quando duas leituras a 300 ms davam o mesmo número, e num CI lento o segundo lote pode passar disso | A contagem precisa ficar 2,5 s parada, com teto de 15 s; o `memory` está a 3600 s, então não vem passada nova nesse tempo | "test(HU286): ponta a ponta espera 2,5 s sem lote novo na passada do boot" |
| 3 | Possível fragilidade de `resources_follow_the_pass_start_whatever_the_scan_latency`, que mistura relógio pausado com TCP real | Rodado 200 vezes em sequência e 200 vezes com 10 em paralelo e 10 processos ocupando a CPU do container: nenhuma falha nas 400. O teste fica como está | nenhum |
| 4 | O teto de 100.000 linhas faz o limite efetivo ser min(`max_lines_per_sec`, 100.000 / intervalo), sem aviso | Escrito no D4, no T6, no CHANGELOG e no comentário do logs em `config/agent.yaml`. O WARN "log rate limit reached" ganhou o campo `cap`: `per_sec` ou `per_pass` | "test(HU286): WARN do logs diz qual limite cortou a passada (RED)", "fix(HU286): campo cap no WARN de rate limit do logs", "docs(HU286): teto do logs, linha do kubernetes e nota de upgrade no CHANGELOG" |
| 5 | CHANGELOG com a linha do kubernetes fora do D5 e sem nota de upgrade | Linha do kubernetes pelo D5 e nota de upgrade, sem BREAKING: intervalo fora da faixa impede o boot, e com auto-update o serviço reinicia em laço | "docs(HU286): teto do logs, linha do kubernetes e nota de upgrade no CHANGELOG" |
| 6 | Os comentários do `RESOURCES_SLACK` e de `a_pass_a_hair_before_the_minute_still_counts` ainda falavam da latência da varredura | A folga de 1 s só cobre a imprecisão do tick | "docs(HU286): folga do kubernetes cobre só a imprecisão do tick" |
| 7 | Hashes nas tabelas morrem no rebase e no squash; faltavam o rebase e o risco do tokio | Hashes trocados pelos títulos dos commits; rebase no Contexto e no Story History; R2 nos riscos aceitos | "docs(HU286): story da rodada 2 do review" |

O teste do item 4 mantém dois dispatchers do `tracing` registrados. Com um só, o `tracing` guarda o interesse de cada callsite pelo default da thread que o registra primeiro, e um teste do logs rodando em paralelo calava o WARN; o RED foi refeito com essa versão do teste.

### Desvio da decisão do I1

A orientação era que o I1 não mudasse o `changing_only_the_interval_retimes_the_same_instance`, mas não há como. O teste troca o cpu de 5 para 15 s aos 17 s, com a passada seguinte já agendada para 20 s.
- **Antes:** a próxima passada ia para 32 s.
- **Com a regra do I1:** a passada de 20 s fica, porque não pode ser adiada, e as seguintes saem a 35 e 50 s. O teste passou a esperar 7 passadas aos 61 s, em vez de 6.
- **Na volta ao padrão de 5 s:** a passada sai a 65 s, já agendada na cadência de 15 s, em vez de 66 s. São 9 passadas aos 72 s, em vez de 8.

Continua sem passada extra na troca.

### Riscos aceitos

- **R1 (review M9):** um retime só vale quando a passada em andamento termina, e essa passada segue com o timeout do intervalo antigo (2 × o intervalo). O report `retimed` e o INFO "collector interval set" saem na hora do reload, antes disso.
  - Num coletor de passada longa, a troca pode demorar a valer. No `inventory` a 86.400 s, por exemplo, a espera pode chegar a 48 h se a passada travar.
  - Na prática, as passadas duram segundos.
- **R2 (rodada 2, sem correção):** o `tokio::time::Interval` soma o período ao horário do tick com `+`, no caminho normal e no `Skip`, e entra em pânico se a soma estoura. Com um período perto de `u64::MAX` segundos, a task morreria no primeiro tick depois de um retime.
  - É inalcançável: o `validate()` limita todo intervalo a 86.400 s no boot e no reload, e o padrão de todo coletor está dentro da faixa.
  - O `after()` do M4 só protege os prazos que o scheduler calcula.

---

## Story History

- **2026-12-09, HU280:** ao implementar o hot reload, apareceu que o `interval_seconds` nunca foi usado (item 9 da HU280). O dev deixou o intervalo fora da HU280 e abriu este card. No review do #80, o intervalo saiu da impressão digital do coletor, porque mudar só ele recriava o coletor e relia os logs.
- **2026-12-10, SPEC e THREAT:**
  - Medição no staging, só leitura (itens 5 e 6), e testes descartáveis em container (itens 2, 6 e 8). Nada disso entrou no repo.
  - Achados além do card: entrada ligada sem o campo impede a subida (item 2); o hot reload diz que aplicou o intervalo e não aplica (item 3); o limite do logs é por passada e o excedente se perde (item 6); o bloco de recursos e estado do kubernetes conta passadas (item 7); `Duration::ZERO` causa pânico no scheduler (item 8).
- **2026-12-10, Gate 2 aprovado** pelo dev, com as 6 recomendações (Q1 a Q6). A medição por `signal_type` no ingestor (task 9) e a validação no staging (AC7) ficam com a sessão principal depois do merge: o acesso ao cluster está bloqueado agora. Regra reforçada para a implementação: sem `unwrap()` nem `expect()` em código de produção.
- **2026-12-10, implementação (tasks 1 a 7), parada no Gate 3:**
  - TDD com RED por task. Desvios na seção "Notas da implementação".
  - Rodados localmente, em container `rust:1` arm64 (rustc 1.100.1), os passos do `agent-ci-local.yml`: fmt, contratos do instalador e do release, clippy nas 3 variantes e no cross Windows com `-D warnings`, `cargo test --features linux --all`, build das 3 variantes, `cargo audit` e tarpaulin. A cobertura deu 81,50%; o CI fixa o rustc 1.99.1, e a contagem muda entre versões.
  - Branch rebaseada sobre a `develop` em `0723c4d` (HU287), sem conflito; testes rodados de novo depois do rebase.
  - Pendentes: review, PR, CI, merge, staging (task 9) e card (task 10).
- **2026-12-10, review adversarial do PR #87 (2 revisores):** 4 achados importantes e 9 menores, todos corrigidos. Achados, decisões e commits na seção "Review adversarial".
- **2026-12-10, rodada 2 do review do PR #87:**
  - Branch rebaseada sobre a `develop` em `42f70c3` (HU285).
  - Os revisores fecharam os achados da rodada 1 e apontaram 7 menores, todos tratados; detalhes na seção "Review adversarial", em "Rodada 2".
  - Rodados de novo, em container `rust:1` arm64: fmt, contratos do instalador e do release, clippy nas 3 variantes e no cross Windows com `-D warnings` e `cargo test --features linux --all` (409 passaram, 0 falhas, 6 ignorados).
- **2026-12-10, validação no staging (AC7 ok):**
  - Imagem `sha-0e08c6d` no DaemonSet (dodo_gitops#68), nos 3 nós. Medição de 60 min depois do rollout, comparada com os 40 min anteriores, com a mesma consulta nos dois lados: a taxa do contador `agent.envelopes.sent_total` de cada agent.
  - Envelopes por minuto, somando os 3 pods: de 2.583 para 1.800 (−30,3%), dentro do previsto no item 5 (cerca de 30%). Por pod, a queda foi de −34%, −53% e −4%:
    - a diferença entre os pods é o bloco de estado do cluster do kubernetes (item 7), que só o reporter envia;
    - o reporter é o pod pronto com o menor nome (`kubernetes_state::is_reporter`), e com os nomes novos do rollout ele mudou de nó;
    - descontado o bloco, cada pod caiu cerca de 250 envelopes por minuto, o que bate com o cpu e o memory saindo de 15 para 30 s.
  - Heartbeat a cada 30 s (118 leituras em 59 min por agent) e 0 restarts.
  - O WARN "log rate limit reached" só aparece no boot, já com o campo `cap`. Fora do boot, nenhum WARN nem ERROR nos 3 pods.
  - O INFO "collector interval set" de cada task mostra o intervalo do ConfigMap com `source: config`.
  - **Hot reload:** feito num pod temporário com ConfigMap próprio, sem TLS e com endpoint local, para não cadastrar agent nem mexer nos agents do DaemonSet. Só o `cpu` estava ligado.
    - De 15 para 30 s: 63 s depois do apply, "config reload applied" com `retimed: ["cpu#0"]` e `started`, `stopped` e `kept` vazios. O intervalo entre lotes passou de 15,0 s para 30,0 s, com 17 envelopes por passada.
    - De 30 para 15 s: 58 s depois do apply, o mesmo `retimed: ["cpu#0"]`. O intervalo voltou para 14,8 s em média.
    - 0 restarts. O pod e o ConfigMap foram removidos no fim.
  - A leitura do `/metrics` do ingestor por `signal_type` (task 9) não foi repetida: o contador por agent já mostra o volume, e nenhum dos 3 agents registrou falha de envio no período (nenhum WARN fora do boot).
