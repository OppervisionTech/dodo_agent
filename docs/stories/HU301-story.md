# HU301 — A identidade do host é resolvida uma vez por processo

## Contexto

| Campo | Valor |
|-------|-------|
| Card | Trello, board Dodo Monitoring: [US] Identidade do host resolvida uma vez por processo no dodo_agent (https://trello.com/c/F4gCr5P4) |
| Track | **Security-Critical** (obrigatório neste repo; aprovado no Gate 1). Mexe na identidade do host que o servidor usa para deduplicar hosts, contar vagas do plano (HU284) e decidir um recadastro, num arquivo de estado gravado como root ou como o usuário do serviço |
| Repo | `dodo_agent`. Validação com a tag da imagem no DaemonSet do staging (repo de GitOps), feita pelo dev |
| Branch | `fix/HU301-host-identity-once`, a partir de `develop` (`04f0e13`). O repo trabalha na `develop`; desvio do main-first já registrado na HU264 |
| Referências | HU287 (`0723c4d`: identidade persistida em `/var/lib/aegis/host-id`, `O_NOFOLLOW`, falha fechada); HU290 no `dodo_helm_charts` (`52b914c`: o chart persiste o `host-id` por nó); HU284 (vagas por host) |
| Card vizinho | UemTrhgz (gravação atômica do `agent_id`, dos certificados e do `seen_ports`) mexe no `publish_new_file` do mesmo `common.rs` (D7) |

---

## User Story

**Como** time de plataforma que conta hosts pela identidade informada pelo agent
**Quero** que o agent resolva a identidade do host uma vez no boot e use o mesmo valor até o fim do processo
**Para** que um arquivo `host-id` apagado com o agent rodando não gere uma identidade nova, que vira host novo no próximo boot

### Deve
- Resolver a identidade no boot e manter em memória.
- Se o arquivo sumir ou mudar com o agent rodando, logar WARN e não gravar outro valor.
- Ter teste.

### Não faz parte desta HU
- O `publish_new_file` e o resto da gravação em `common.rs`. O card UemTrhgz vai mexer neles (D7).
- O `agent_id`, os certificados e o `seen_ports` (UemTrhgz).
- Fechar o diretório da identidade em 0700 (card mFDVq41C) e o uid dedicado do chart (HU293).
- Guardar em memória os outros campos do `info()`. Hostname, versão do SO, contagem de CPUs, memória e boot time mudam com o host rodando (troca de hostname, upgrade, hotplug de CPU e memória) e continuam lidos a cada chamada.
- A identidade no Windows, que segue como stub até a V2 (`windows/mod.rs:30`).
- O servidor comparar o `host_id` do envelope com o do cadastro (card QQIi2kVb, no `dodo_ingestor`).
- Config ou variável de ambiente nova, ou mudança no caminho do `host-id` (HU287, "NÃO fazer").

---

## Situação atual (lida no código em 2026-12-14, `develop` em `04f0e13`, sem rodar cargo)

1. **Uma instância da plataforma por processo.** O `main` cria a plataforma uma vez (`src/main.rs:95`), resolve a identidade no boot com `platform.info()?` (`:96`) e guarda o `machine_id` no `AgentState` como `host_id` (`:108-116`). Depois compartilha a mesma instância com os coletores por `Arc` (`:149`).
2. **Cada `info()` refaz a resolução inteira:**
   - Linux: `crates/agent-platform/src/linux/mod.rs:200`, com a resolução em `:237-246`;
   - Lite: `crates/agent-platform/src/lite/mod.rs:803-805` chama `build_platform_info` (`:695`), que chama `resolve_machine_id` (`:722`);
   - a resolução (`crates/agent-platform/src/common.rs:98-119`) relê o `DODO_HOST_ID` (`:103`), `/etc/machine-id`, `/var/lib/dbus/machine-id`, o `host-id` persistido e o legado;
   - sem nenhum deles, chega ao `read_or_generate_persisted` (`:256-293`), que **gera um UUID novo e o publica** (`publish_new_file`, `:340`). O único aviso é o WARN de identidade gerada (`:270-277`).
3. **Quem chama `info()` com o agent rodando:**
   - o coletor de CPU, a cada 5 s (`crates/agent-collectors/src/cpu.rs:49`, `:176`), só para obter a contagem de CPUs;
   - o inventário, a cada hora por padrão (`inventory.rs:39`; faixa de 1 h a 24 h pela HU286, `crates/agent-config/src/intervals.rs:49`). Ele chama `info()?` (`:53`) e manda o `machine_id` no envelope `host` (`:62`).
4. **O que acontece se o `host-id` some com o agent rodando**, num host sem machine-id (containers, edge, o DaemonSet do staging pela HU290):
   - em até 5 s, o coletor de CPU gera uma identidade nova e a grava no `host-id`;
   - o processo atual continua mandando o `host_id` antigo nos envelopes (`AgentState`), mas o inventário passa a mandar o novo como `machine_id`. São duas identidades no mesmo processo;
   - no próximo boot, a nova vale. O enrollment vê que o `host_id` mudou desde o último cadastro e cadastra de novo (`crates/agent-transport/src/enrollment.rs:206-212`): host novo no servidor, vaga a mais e histórico partido.
5. **Arquivo corrompido, ilegível ou trocado por symlink com o agent rodando.** A leitura endurecida da HU287 devolve erro:
   - o coletor de CPU loga um WARN a cada 5 s (`cpu.rs:192`) e perde as métricas `cpu.count.*`;
   - o inventário falha a passada inteira (`?` em `inventory.rs:53`).
6. **Arquivo trocado por outro id válido com o agent rodando.** O `info()` seguinte devolve o id novo, e o inventário passa a reportá-lo. Os envelopes continuam com o do boot.
7. **Custo do `info()` a cada 5 s:** relê hostname, `osrelease`, `/etc/os-release`, `/proc/cpuinfo`, `/proc/meminfo` e `/proc/stat`. Em kernels sem `/proc/sys/kernel/arch`, também executa `uname -m` (`linux/mod.rs:228-235`).
8. **Testes atuais** chamam `info()` várias vezes na mesma instância e mudam os arquivos de identidade entre as chamadas, esperando a resolução nova a cada vez (`linux/tests.rs:125-141`, `:559-583`, `:586-612`). O fixture monta o `LinuxPlatform` pelos campos (`:22-25`). Os testes dos coletores usam o `MockPlatform` (`common.rs:526`).
9. **A HU287 deixou este ponto fora de propósito** e o registrou como card próprio ("Não faz parte" e Story History da `HU287-story.md`).

---

## Decisões Técnicas

| # | Decisão | Justificativa | Referência |
|---|---------|---------------|------------|
| D1 | **Resolver uma vez por instância da plataforma.** `LinuxPlatform` e `LitePlatform` ganham uma célula comum, `IdentityCell` em `common.rs` (um `std::sync::OnceLock` com a identidade resolvida, valor e origem, D2, mais as origens a ler), testada com diretório temporário (correção dos reviews: antes cada plataforma tinha a sua cópia, e a da Lite não tinha teste). O primeiro `info()` resolve, e os seguintes devolvem o valor guardado. Uma falha não fica guardada: o boot sai com erro, como hoje. Como o `OnceLock::get_or_try_init` é instável, o código faz `get()`; se estiver vazio, resolve e chama `set()`. Se duas threads resolverem juntas, as duas chegam ao mesmo id (a HU287 publica sem sobrescrever), e o `set` que perde é descartado | Em produção há uma instância por processo (item 1), então "uma vez por instância" é "uma vez por processo". O `OnceLock` existe desde o Rust 1.70 (o MSRV é 1.75). Alternativas rejeitadas: `Mutex<Option<_>>` (lock e envenenamento, sem ganho); um `static` do processo (vazaria entre instâncias nos testes, que usam raízes diferentes); resolver no `new()` (é infalível e usado sem raiz pelos coletores e testes) | `linux/mod.rs:21-32`, `lite/mod.rs:38-44` |
| D2 | **A origem fica guardada junto com o valor:** `DODO_HOST_ID`, arquivo do sistema (`/etc/machine-id` ou `/var/lib/dbus/machine-id`, com o caminho) ou arquivo persistido (`host-id`, também quando foi gerado ou migrado do legado agora). A resolução passa a devolver valor e origem numa função `resolve_*` nova. Ela recebe o valor do `DODO_HOST_ID` como parâmetro, para os testes não mexerem no ambiente do processo. O `DODO_HOST_ID` é lido uma vez, no `new()` da plataforma, para um campo das origens (`IdentitySources`), que o `Fixture` dos testes define (correção dos reviews: antes o Linux lia o ambiente a cada resolução, e um `DODO_HOST_ID` exportado derrubava 9 testes). `resolve_machine_id` continua público, com a mesma assinatura | A verificação (D3) só relê a origem que valeu no boot | `common.rs:53-62`, `:98-119` |
| D3 | **Verificação sem geração.** Método novo no trait, `verify_host_identity()`, com implementação padrão "não verificado" (o Windows e o `MockPlatform` não mudam). No Linux e na Lite, uma função ao lado das `resolve_*` relê só a origem, sem gerar nada:<br>• `DODO_HOST_ID`: nada a verificar;<br>• arquivo do sistema igual: ok; ausente ou diferente: WARN, sem gravar;<br>• `host-id` igual: ok;<br>• `host-id` com outro id válido, inválido, ilegível, symlink ou diretório: WARN, sem gravar, e o processo segue com o id do boot;<br>• `host-id` ausente: republicar o id do boot com o `publish_new_file` de hoje, sem sobrescrever, e logar WARN de arquivo restaurado (Q1); se outro processo criou o arquivo antes com outro valor, WARN.<br>O resultado é um enum (Inalterado, Restaurado, Ausente, Diferente, Ilegível, Inválido, Substituído, Não verificado), que os testes conferem. Correções dos reviews: Ilegível ficou só para falta de permissão; conteúdo que não é identidade (corrupto, grande demais, diretório, FIFO, dispositivo, symlink no `host-id`) é Inválido; outro erro de leitura (EMFILE, EIO) é erro da passada. Quando a origem do boot não é a primeira, os machine-id que vêm antes dela também são relidos: se um passou a ter outra identidade, o resultado é Substituído, porque o próximo início usaria aquela | O "Deve" pede WARN e nenhum valor novo gravado. A leitura do `host-id` é a da HU287 (`read_persisted_identity`: `O_NOFOLLOW`, limite de bytes, regra de formato), chamada sem mudança. A de um machine-id usa o mesmo limite de bytes, `O_NONBLOCK` e `fstat` (só arquivo regular), e segue symlink como o boot: o `/var/lib/dbus/machine-id` costuma ser um symlink para o `/etc/machine-id`. Os testes conferem o enum e, com a HU300 por baixo, o WARN pelo `test_logs` | `common.rs:121-126`, `:135` |
| D4 | **Mensagem do WARN:** tipo da divergência e efeito no próximo início; o caminho vai no campo estruturado `path`, como no resto do arquivo (correção dos reviews). Por exemplo: "this process keeps the identity it started with; the next start reads the file again". **Nunca** leva o id do boot nem o conteúdo do arquivo. É montada por uma função pura, testável (SAC4) | O systemd trata o machine-id como confidencial, e a HU287 proíbe ecoar o conteúdo de um arquivo de identidade rejeitado | HU287 D5 e D8 |
| D5 | **Quem verifica: o inventário**, a cada passada, antes do envelope `host` (1 h por padrão, faixa de 1 h a 24 h). Uma falha na verificação vira WARN e não derruba a passada. Com o inventário desligado na config, não há verificação (registrado no PR). Rejeitados: verificar dentro do `info()` (um getter que grava, e a cada 5 s se a CPU continuar chamando); tarefa própria no `main.rs` (mais fiação para o mesmo efeito) | O inventário é o coletor que reporta a identidade, e a cadência dele basta para um arquivo que só muda por intervenção externa (Q3) | `inventory.rs:53` |
| D6 | **O inventário reporta a identidade guardada.** O `machine_id` do envelope `host` passa a ser sempre o do boot, igual ao `host_id` do `AgentState` e ao do enrollment | Hoje, depois do item 4, o mesmo processo manda duas identidades | `src/main.rs:114`; `inventory.rs:62` |
| D7 | **Fronteira com o UemTrhgz em `common.rs`.** Esta HU só mexe na resolução: as funções `resolve_*`, o código novo de verificação ao lado delas e os testes dessas funções. **Não mexe** em `publish_new_file`, `write_new_private_file`, `FileOps`, `read_or_generate_persisted*` nem `read_persisted_identity`: só os chama como estão. O UemTrhgz, por sua vez, não mexe nas funções `resolve_*`. A ordem recomendada é mergear esta HU primeiro (é menor) e o UemTrhgz rebasear; se ele mover ou renomear o `publish_new_file`, ajusta a chamada da republicação | Evita conflito de merge e decisões cruzadas no mesmo trecho | Gate 1, "Ordem recomendada" |
| D8 | **CPU sem `info()`** (Q2). Método novo no trait, `cpu_counts()`, com implementação padrão que usa o `info()` (Windows e `MockPlatform` não mudam). Linux e Lite leem só `/proc/cpuinfo`, com as mesmas funções de contagem do `info()`. O `cpu.rs` passa a chamar `cpu_counts()` | Tira o coletor de 5 s do caminho da identidade, mesmo com o cache. Para de reler `os-release`, hostname, `meminfo` e `stat` e de executar `uname -m` a cada 5 s. Uma falha ao ler o hostname deixa de derrubar as métricas `cpu.count.*` | `cpu.rs:176`; `linux/mod.rs:162`, `:248-253`; `lite/mod.rs:738-758` |
| D9 | **Testes que simulam um novo início usam uma instância nova** sobre a mesma raiz (por exemplo, `Fixture::restart()`). Os testes do item 8 continuam verificando o mesmo comportamento de boot: ordem de resolução, migração do legado, 0600 e falha fechada. Só passam a pedir uma instância nova a cada "início". O literal do fixture ganha o campo novo | Com o D1, uma mesma instância não resolve de novo; isso é o que a HU quer | `linux/tests.rs:22-25` |
| D10 | **Testes dos coletores com uma plataforma de teste** que delega ao `MockPlatform` e conta as chamadas de `info()`, `cpu_counts()` e `verify_host_identity()`. Fica num módulo só de teste do `agent-collectors` (`test_platform.rs`), sem mexer no `MockPlatform` | O `MockPlatform` fica em `common.rs`, fora da fronteira do D7 | `common.rs:526` |
| D11 | **Windows:** compila sem mudança de comportamento, porque os dois métodos novos têm implementação padrão. O clippy cruzado continua no CI | — | `windows/mod.rs:30` |
| D12 | **Validação no staging** (dev, só leitura): tag nova no DaemonSet. Conferir que cada agent manda o mesmo `host_id` de antes, sem WARN de identidade, sem recadastro e com o mesmo `machine_id` no inventário. **Não apagar** o `host-id` no staging: isso criaria um host novo se algo der errado. O caminho de remoção e troca é provado pelos testes | O staging usa o `host-id` persistido no nó (HU290), que é o caminho desta HU | HU287 D13 |

---

## Threat Assessment (STRIDE)

| # | Ameaça | Cenário | Risco | Mitigação |
|---|--------|---------|-------|-----------|
| T1 | Spoofing / Tampering | O `host-id` some com o agent rodando, e o coletor de CPU gera e grava uma identidade nova. No próximo boot o host vira outro: recadastro, vaga a mais e histórico partido | **Médio** (situação atual, item 4) | D1, D3, Q1. AC1, AC2, SAC1 |
| T2 | Repudiation | No mesmo processo, o inventário reporta um `machine_id` diferente do `host_id` dos envelopes e do cadastro, e não dá para dizer de qual host veio um dado | Médio | D6. AC6 |
| T3 | Tampering | Com o agent rodando, o `host-id` é trocado por outro id válido, por symlink ou por FIFO, e o agent passa a reportar o conteúdo novo ou segue o link | Baixo (o diretório é do root ou do usuário do agent) | D3: nada é adotado com o processo rodando; a leitura da HU287 (`O_NOFOLLOW`, `O_NONBLOCK`, fstat, limite). AC3, AC4, SAC2 |
| T4 | Tampering / Elevation of Privilege | A republicação (Q1) grava como root no diretório de estado, e um symlink plantado no `host-id` ou no temporário faz o agent gravar num arquivo do sistema | Baixo | `publish_new_file` da HU287 sem mudança: temporário com `create_new` e nome aleatório, `link` que não segue o destino, 0600 desde a criação. SAC3 |
| T5 | Information Disclosure | O WARN de divergência loga o id do boot ou o conteúdo do arquivo | Baixo | D4. SAC4 |
| T6 | Denial of Service | A verificação ou a republicação falham (disco cheio, sistema de arquivos só leitura, EIO) e derrubam o inventário ou o processo | Baixo | Falha vira WARN; o inventário segue com o id da memória. SAC5 |
| T7 | Spoofing (operacional) | A republicação desfaz um `host-id` apagado de propósito com o agent rodando, por exemplo ao preparar uma imagem para clonar. Os clones nascem com a mesma identidade | Baixo a médio (Q1: republicar) | O WARN diz que o arquivo foi restaurado. A documentação diz para parar o agent antes de apagar o `host-id`, como a mensagem da HU287 já orienta ("delete it only if this host never reported"). Q1 |

---

## Acceptance Criteria

### AC1 — Arquivo apagado com o agent rodando
**DADO** um `LinuxPlatform` com raiz de teste, sem machine-id, que já resolveu a identidade pelo `host-id`
**QUANDO** o `host-id` é apagado e `info()` e `cpu_counts()` são chamados 100 vezes
**ENTÃO** todas as chamadas devolvem o id do boot e nenhuma delas cria o `host-id`.
- RED: hoje o segundo `info()` gera um UUID novo e o grava.

### AC2 — Verificação com o arquivo ausente
**DADO** o cenário do AC1
**QUANDO** `verify_host_identity()` roda
**ENTÃO** (Q1: republicar):
- o `host-id` volta com o id do boot, em modo 0600, e o resultado é "Restaurado";
- uma instância nova sobre a mesma raiz (novo início) lê esse mesmo id.

### AC3 — Arquivo trocado por outro id válido
**DADO** uma plataforma que resolveu a identidade pelo `host-id`
**QUANDO** o arquivo passa a ter outro id válido e `verify_host_identity()` e `info()` rodam
**ENTÃO**:
- o resultado é "Diferente";
- o arquivo fica intacto;
- o `info()` segue com o id do boot;
- uma instância nova lê o id do arquivo. A regra do boot não muda.

### AC4 — Arquivo inválido, vazio, ilegível ou trocado
**DADO** o `host-id` vazio, fora da regra da HU287, sem permissão de leitura, como diretório, como FIFO ou como symlink para um arquivo com um id válido
**QUANDO** `verify_host_identity()` e `info()` rodam
**ENTÃO**:
- o resultado é "Inválido" ("Ilegível" no caso sem permissão de leitura), sem panic e sem travar;
- nada é gravado e o alvo do symlink fica intacto;
- o `info()` segue com o id do boot.

### AC5 — Outras origens
**DADO** a identidade resolvida pelo `/etc/machine-id` (e, em outro caso, pelo `DODO_HOST_ID` passado à função)
**QUANDO** o machine-id muda ou some e a verificação roda
**ENTÃO**:
- com o machine-id, o resultado é "Diferente" ou "Ausente" e nenhum arquivo é criado ou alterado;
- com o `DODO_HOST_ID` (fixado nas origens da plataforma, D2), o `info()` devolve esse valor, nenhum `host-id` é criado e o resultado é "Não verificado";
- com a identidade vinda do `host-id` ou do segundo machine-id, um machine-id que vem antes e passa a ter outra identidade dá "Substituído", com um WARN, e nada é gravado (correção dos reviews).

### AC6 — Inventário
**DADO** a plataforma de teste do D10
**QUANDO** o inventário coleta 3 vezes
**ENTÃO**:
- a verificação é chamada uma vez por passada;
- o envelope `host` traz o `machine_id` do `info()`;
- uma verificação que devolve erro não impede o envelope `host` nem os outros.

### AC7 — CPU sem `info()`
**DADO** a plataforma de teste do D10, com um `info()` que falha
**QUANDO** o coletor de CPU coleta 10 vezes
**ENTÃO**:
- `info()` é chamado 0 vezes e `cpu_counts()`, 10;
- as métricas `cpu.count.logical` e `cpu.count.physical` saem com os mesmos valores de hoje.

No Linux, com o fixture: `cpu_counts()` funciona sem hostname nem `os-release` e devolve a mesma contagem que o `info()` (`linux/tests.rs:74`).
- RED: hoje, com `info()` falhando, as métricas `cpu.count.*` não saem.

### AC8 — Boot inalterado
**DADO** os testes de identidade atuais de `common.rs` e `linux/tests.rs`: ordem de resolução, legado e migração, 0600, diretório sem gravação, corrompido, symlink, FIFO, concorrência em threads e em processos
**QUANDO** rodam com uma instância nova a cada início (D9)
**ENTÃO** passam verificando o mesmo de hoje

### AC9 — Staging sem mudança de identidade
**DADO** a imagem nova no DaemonSet do staging
**QUANDO** o rollout termina
**ENTÃO**, em 10 minutos:
- cada agent manda o mesmo `host_id` de antes, sem WARN de identidade e sem recadastro;
- 0 restarts.

Na primeira passada do inventário, o `machine_id` é o mesmo `host_id`.

### AC10 — CI verde
**DADO** o PR
**QUANDO** o CI roda
**ENTÃO** todos os jobs passam, inclusive o clippy nas 3 features e o build cruzado para Windows

---

## Security Acceptance Criteria

### SAC1 — Nenhuma identidade nova depois do boot
**DADO** qualquer sequência de remoção, troca ou corrupção do `host-id` com o processo rodando
**QUANDO** `info()`, `cpu_counts()` e `verify_host_identity()` rodam
**ENTÃO**:
- nenhum UUID novo é gerado;
- o único valor que pode ser gravado é o id do boot (Q1), sempre sem sobrescrever um arquivo que existe.

### SAC2 — Conteúdo novo não é adotado com o processo rodando
**DADO** o `host-id` trocado por outro id, por symlink ou por FIFO
**QUANDO** o agent continua rodando
**ENTÃO** o `info()`, o inventário e os envelopes continuam com o id do boot

### SAC3 — A republicação não segue symlink
**DADO** um symlink plantado no `host-id`, pendente ou para um arquivo que existe
**QUANDO** a verificação tenta republicar
**ENTÃO** o alvo não é criado nem alterado, e o resultado não é "Restaurado"

### SAC4 — WARN sem identidade
**DADO** cada tipo de divergência
**QUANDO** a mensagem do WARN é montada
**ENTÃO** ela contém o caminho e o tipo, e não contém o id do boot nem o conteúdo do arquivo

### SAC5 — Falha na verificação não derruba nada
**DADO** um diretório de estado só leitura (ou um erro de IO injetado)
**QUANDO** a verificação roda pelo inventário
**ENTÃO** o resultado é um erro, logado como WARN, o processo não entra em panic e a passada do inventário termina

---

## Tasks

1. **Testes RED**, num commit `test(HU301): ...`, que compilam com o código de hoje: AC1 e a parte do `info()` do AC3 e do AC4 em `linux/tests.rs`; AC7 no `cpu.rs`, com a plataforma de teste do D10 usando só os métodos que o trait já tem. → AC1, AC3, AC4, AC7
2. **D1 e D2**: identidade guardada com a origem no Linux e na Lite; função `resolve_*` com origem e o `DODO_HOST_ID` como parâmetro. → AC1, SAC1, SAC2
3. **D9**: os testes do item 8 com uma instância nova por início. → AC8
4. **D3 e D4**: verificação ao lado das `resolve_*`, método no trait com implementação padrão, ligação no Linux e na Lite, mensagem testável. → AC2 a AC5, SAC1 a SAC5
5. **D8**: `cpu_counts()` no trait, no Linux e na Lite; o `cpu.rs` passa a usá-lo. → AC7
6. **D5 e D6**: o inventário chama a verificação a cada passada. → AC6
7. **Checagens locais** no container `rust:1` (root, sem `/etc/machine-id`): `cargo fmt --all -- --check`; clippy com `-D warnings` nas 3 features e cruzado para Windows; `cargo test --features linux --all`. Mutações de controle: tirar o cache derruba o AC1; gravar no caso "Diferente" derruba o AC3; montar o WARN com o id derruba o SAC4. → AC8, AC10
8. **Review adversarial** (2 revisores, checklist de segurança), CI e merge na `develop`, com aprovação. → AC10
9. **Staging** (D12), pelo dev: tag nova no DaemonSet; conferir `host_id`, recadastro, inventário e restarts por 10 minutos. → AC9
10. **Fechar**: card no Trello, resultado na story e aviso ao card UemTrhgz para rebasear (D7).

---

## Arquivos Envolvidos

**dodo_agent** (lista fechada)
- `docs/stories/HU301-story.md` (este arquivo)
- `crates/agent-platform/src/lib.rs` (os dois métodos novos do trait, com implementação padrão; o enum da verificação; o tipo da contagem de CPUs; o `#[cfg(test)] mod test_logs` da HU300, correção dos reviews)
- `crates/agent-platform/Cargo.toml` (`tracing-subscriber` em `[dev-dependencies]`, correção dos reviews)
- `Cargo.lock` (a aresta dessa dev-dependency, sem pacote novo)
- `crates/agent-platform/src/common.rs` (só as `resolve_*`, a verificação ao lado delas e os testes dessas funções; D7)
- `crates/agent-platform/src/linux/mod.rs` (cache, `cpu_counts`, verificação)
- `crates/agent-platform/src/linux/tests.rs` (AC1 a AC5, AC7 e os ajustes do D9)
- `crates/agent-platform/src/lite/mod.rs` (cache, `cpu_counts`, verificação)
- `crates/agent-collectors/src/cpu.rs` (`cpu_counts()` e teste)
- `crates/agent-collectors/src/inventory.rs` (verificação por passada e teste)
- `crates/agent-collectors/src/lib.rs` (só o `#[cfg(test)] mod test_platform`)
- `crates/agent-collectors/src/test_platform.rs` (novo, só teste; D10)

**Validação** (pelo dev): a tag da imagem no DaemonSet do staging, no repo de GitOps.

---

## Dev Notes

### Padrões a seguir
- **Sem `unwrap()`, `expect()` nem `unsafe` em código de produção.** Só `?` e tratamento explícito. O `OnceLock` e o `publish_new_file` não precisam de `unsafe`. Se algum lock aparecer, o envenenamento segue o padrão do código: `unwrap_or_else(|e| e.into_inner())`.
- **MSRV 1.75:** `OnceLock::get`/`set` sim; `get_or_try_init` não (instável).
- **`cargo` não roda fora do container de build.** A fase de SPEC não rodou nada, porque o cargo baixa crates. Na implementação, tudo no container `rust:1` com `CARGO_INCREMENTAL=0`. Nesse container não há `/etc/machine-id`, então os testes de `tests/runtime_lifecycle.rs` usam o `/var/lib/aegis` do próprio container (HU287).
- **Fronteira com o UemTrhgz (D7):** em `common.rs`, só as funções `resolve_*`, o código de verificação ao lado delas e os testes dessas funções. O `publish_new_file` só é chamado, nunca alterado.
- Os testes não usam `std::env::set_var` (o ambiente é do processo inteiro e os testes rodam em paralelo). O `DODO_HOST_ID` entra pelas `IdentitySources` (D2), que os testes montam sob uma raiz temporária com `IdentitySources::under(root, env)`.
- A Lite lê caminhos absolutos em produção. Nos testes, ela é montada com as origens sob uma raiz temporária, como o Linux.
- `linux/tests.rs` usa o `SERIAL` e o `Fixture` atuais. Um "novo início" é uma instância nova sobre a mesma raiz.
- O enum da verificação é o que os testes conferem. O WARN é uma linha por verificação divergente (no máximo uma por passada do inventário), com a mensagem do D4 e o caminho no campo `path`; os testes contam os WARN com `test_logs::capture()` e `agent_at` (HU300).
- O `Debug` de `HostIdentity` é manual e mostra `<redacted>` no lugar do id. `HostIdentity`, `HostIdentitySource`, `IdentityCell` e a verificação são `pub(crate)`; no build sem `linux` nem `lite` (Windows), `cfg_attr(..., allow(dead_code))`.
- Commits com `Refs: HU301`.

### NÃO fazer (anti-patterns)
- Gerar identidade depois do boot, em qualquer caminho (`info()`, `cpu_counts()`, verificação).
- Sobrescrever ou truncar o `host-id`, ou gravar nele outro valor que não o id do boot.
- Adotar o conteúdo novo do arquivo com o processo rodando.
- Logar o id ou o conteúdo de um arquivo de identidade.
- Guardar em memória os outros campos do `info()`.
- Mexer no `publish_new_file`, no `write_new_private_file`, no `FileOps` ou no `read_or_generate_persisted*` (D7).
- `static` global com a identidade (D1), variável de ambiente ou config nova.
- Apagar o `host-id` no staging para testar (D12).

---

## Plano de validação

- **Local** (implementação): Task 7, no container `rust:1`, com os resultados por AC e as mutações no PR. Um teste ponta a ponta com o binário exigiria esperar a passada do inventário (no mínimo 1 h); fica opcional e, se for feito, só num container descartável.
- **Staging** (dev ou orquestrador, só leitura, depois do merge): AC9. Conferir antes e depois, na tabela de agents, `agent_id`, `host_id`, status e `updated_at`, e os logs dos pods novos (nenhum "generated a host identity", nenhum WARN de identidade, nenhum recadastro). Na primeira passada do inventário, o `machine_id` é o `host_id` de antes.

---

## Perguntas para o Gate 2 (decididas em 2026-12-14, com as recomendações)

- **Q1. Quando o `host-id` some com o agent rodando: republicar o id do boot ou só logar WARN?**
  - Só WARN cumpre a letra do card ("não gravar outro valor"), mas o próximo boot não acha o arquivo, gera outro id e vira host novo. É o que o "Para" do card quer evitar.
  - Republicar grava o **mesmo** valor, pelo `publish_new_file` da HU287 (sem sobrescrever, 0600, sem seguir symlink). O custo é o T7: um `host-id` apagado de propósito com o agent rodando volta na próxima passada do inventário.
  - **Decisão: republicar, com um WARN que diz que o arquivo foi restaurado**, e documentar que se para o agent antes de apagar o `host-id`.
- **Q2. Tirar o coletor de CPU do `info()` (D8, método `cpu_counts()`)?**
  - Com o D1, a correção não depende disso: o `info()` a cada 5 s já não geraria identidade.
  - O D8 tira o coletor de 5 s do caminho da identidade, para de executar `uname -m` e de reler seis arquivos a cada 5 s, e separa as métricas de CPU de falhas que não têm a ver com elas.
  - **Decisão: sim, nesta HU.** São dois métodos com implementação padrão e um teste.
- **Q3. A verificação fica no inventário (D5)?**
  - Com o inventário desligado na config, não há verificação. Com intervalo de 24 h, um arquivo apagado pode ficar até 24 h sem voltar, e um restart nesse meio gera host novo.
  - **Decisão: sim, no inventário.** A alternativa, uma tarefa própria com cadência fixa no `main.rs`, fica para depois se o caso aparecer.

---

## Resultado da implementação (2026-12-14, até o Gate 3)

Tudo no container `rust:1` com `--cpus=2`, offline, com `CARGO_INCREMENTAL=0`, como root e sem `/etc/machine-id`. Nada foi enviado ao GitHub.

### Commits (branch `fix/HU301-host-identity-once`)
- `25c6194` docs: Gate 2 aprovado com as recomendações.
- `c9d6c72` test: identidade do host depois do boot e contagem de CPU (RED). Task 1.
- `4c76708` test: um novo início nos testes de identidade é uma instância nova (D9). Task 3, antes da 2 para cada commit ficar verde.
- `d0413dd` fix: a identidade é resolvida uma vez por instância (D1, D2). Task 2.
- `fe79c6c` fix: verificação da identidade sem gerar nem adotar outra (D3, D4). Task 4.
- `0c5182f` fix: contagem de CPU sem passar pelo `info()` (D8). Task 5.
- `6aa9f67` fix: o inventário verifica a identidade a cada passada (D5, D6). Task 6.
- `0c3da55` test: testes do Linux no formato do rustfmt.

### Testes
- **RED**, cada teste sozinho, com o código de hoje, pelo motivo certo:
  - AC1: o segundo `info()` devolve um UUID novo em vez de `boot-host-id`;
  - AC3: o `info()` devolve `other-host-id`;
  - AC4: com o `host-id` vazio, o `info()` falha em vez de seguir com o id do boot;
  - AC7: com o `info()` falhando, nenhuma métrica `cpu.count.*` sai.
- **Suíte** `cargo test --features linux --all --no-fail-fast`: 422 passaram, 0 falharam, 6 ignorados, sem warning. `agent-platform` com `--features lite`: 32 passaram. `cargo build --no-default-features` com `lite` e com `windows` (target do host): sem warning.
- Testes por critério:
  - AC1, SAC1: `a_host_id_deleted_while_running_keeps_the_boot_identity_and_writes_nothing` (100 `info()` e 100 `cpu_counts()`, nenhum arquivo criado);
  - AC2, SAC1: `the_check_restores_a_deleted_host_id_with_the_boot_identity` (Restaurado, id do boot, 0600, só o `host-id` no diretório, Inalterado na verificação seguinte, o novo início lê o mesmo id);
  - AC3, SAC2: `a_host_id_replaced_while_running_is_not_adopted`;
  - AC4, SAC2: `a_host_id_broken_while_running_keeps_the_boot_identity` (vazio, inválido, sem leitura, diretório, FIFO, symlink; tipo, tamanho, modo, mtime e conteúdo iguais antes e depois da verificação);
  - AC5: `a_machine_id_changed_while_running_is_reported_and_nothing_is_written` e `a_pinned_identity_is_not_verified`;
  - AC6, SAC5: `each_pass_checks_the_host_identity_and_a_failed_check_stops_nothing` (3 passadas, com e sem erro na verificação);
  - AC7: `cpu_counts_do_not_call_info` (coletor), `cpu_counts_need_only_cpuinfo_and_match_info` (Linux) e `cpu_counts_come_from_cpuinfo_alone` (Lite);
  - AC8: os testes de identidade de `common.rs` e `linux/tests.rs` passam sem mudança de asserção, com `Fixture::restart()` onde o teste simula um novo início;
  - SAC3: `the_check_never_follows_a_symlink_at_the_host_id` (symlink pendente ou não, plantado antes da verificação ou entre a leitura e a publicação);
  - SAC4: `identity_warnings_carry_neither_the_identity_nor_the_file`;
  - SAC5: `a_check_that_cannot_restore_the_host_id_is_an_error` (EROFS injetado no `link`).

### Mutações de controle (locais, nenhuma vai para o PR)
Primeira rodada, sem prova de recompilação: refeitas com prova em "Correções dos reviews", abaixo, e valem as de lá.
Cada uma aplicada sozinha, workspace recompilado, testes do filtro rodando 3 vezes; restauradas com `git checkout`. As três da Task 7 primeiro:
- **sem o cache** (o `info()` do Linux resolve a cada chamada): derruba AC1, AC3 e AC4, 3 de 3;
- **gravar no caso "Diferente"** (sobrescreve o `host-id` com o id do boot): derruba o AC3, 3 de 3;
- **WARN com o id do boot** na mensagem: derruba o SAC4, 3 de 3.

E mais seis:
- **resolver sempre e guardar só o primeiro valor** (sem o `get()` antes de resolver): AC1 e AC4 caem, porque a resolução volta a gerar e gravar;
- **republicar outro id** (um UUID novo em vez do id do boot): derruba o AC2;
- **coletor de CPU pelo `info()`**: derruba o AC7;
- **inventário sem verificar**: derruba o AC6;
- **inventário propagando o erro da verificação** (`?`): derruba o AC6 no caso com erro (SAC5);
- **verificação que resolve quando ainda não há identidade**: derruba o AC5 (SAC1: a verificação nunca resolve nem gera).

Todas: 3 de 3.

### Desvios da story e por quê
1. **`cargo fmt` e `cargo clippy` não rodaram localmente.** A imagem `rust:1` daqui não tem `rustfmt` nem `clippy`, e instalá-los exige rede. O código segue o estilo do rustfmt à mão (larguras conferidas por script; o último commit só ajusta formato), e os builds `linux`, `lite` e `windows` não dão warning. O CI do PR é a checagem que vale (AC10).
2. **`get_or_init` com o valor já resolvido**, em vez de `get()` e `set()` (D1). Mesma semântica, sem `Option` para desembrulhar; estável desde o Rust 1.70.
3. **`resolve_machine_id_from_paths` virou `resolve_identity_from_paths`**, com o `DODO_HOST_ID` como parâmetro e a origem no retorno (D2). Não tinha outro chamador.
4. **Itens novos em `common`** (correção dos reviews: eram públicos, agora `pub(crate)`, com `cfg_attr(not(any(feature = "linux", feature = "lite")), allow(dead_code))` onde o build `windows` não os usa): `HostIdentity`, `HostIdentitySource`, `IdentitySources`, `IdentityCell` e `verify_host_identity_at`; `resolve_host_identity` virou privada. Os campos de `HostIdentity` são privados: só a resolução monta uma, então nenhum chamador faz a verificação gravar num caminho que o boot não escolheu.
5. **O terceiro teste do item 8** (`unreadable_or_corrupt_legacy_state_never_silently_rotates_the_host`) não precisou de `restart()`: todos os `info()` dele falham, e uma falha não fica guardada.
6. **AC4, caso "sem permissão de leitura":** como root, o arquivo com modo 000 continua legível, então o caso é pulado no container de build, agora com um aviso no stderr. Ele roda com o usuário do serviço. A classificação do erro de permissão (Ilegível) tem teste unitário que não depende de root (`a_failed_read_is_invalid_unreadable_or_an_error_of_this_pass`).
7. **O WARN do inventário** (correção dos reviews): com a HU300 por baixo, o teste conta um WARN por verificação que falha, com o erro, e nenhum quando ela passa.
8. Na Lite, `cpu_counts()` mantém a tolerância do `info()` dela: sem `/proc/cpuinfo`, conta 1 e 1.

### Riscos residuais e o que fica para o staging
- **Q3:** com o inventário desligado na config, não há verificação; com intervalo de 24 h, um `host-id` apagado pode ficar até 24 h sem voltar, e um restart nesse meio gera host novo.
- **T7:** um `host-id` apagado de propósito com o agent rodando volta na passada seguinte. O WARN diz para parar o agent antes de apagar.
- **Merge:** esta branch está sobre a HU300 e o PR dela entra depois do merge da HU300 (o teste do WARN usa o `test_logs`). O UemTrhgz rebaseia depois desta HU (D7).
- **AC9 (staging, dev, só leitura):** tag nova no DaemonSet; cada agent com o mesmo `host_id`, sem WARN de identidade, sem recadastro, 0 restarts em 10 minutos e, na primeira passada do inventário, `machine_id` igual ao `host_id`. Não apagar o `host-id` no staging (D12).
- **AC10:** depende do CI (fmt, clippy nas 3 features, build cruzado para Windows).

### Correções dos reviews (2026-12-14, antes do Gate 3)

Dois reviews adversariais (A: corretude; B: testes e operação), nenhum bloqueante. A branch foi rebaseada sobre a HU300 (`4154358`): o PR desta HU entra depois do merge da HU300, porque o teste do WARN usa o `test_logs` dela. Tudo no container `rust:1`, offline, `--cpus=2`, em série.

**Commits** (RED antes do fix):
- `690517e` refactor: `IdentityCell` e `IdentitySources` em `common.rs`, a mesma célula no Linux e na Lite; `DODO_HOST_ID` lido no `new()` para um campo que o `Fixture` define; itens novos `pub(crate)`. Sem mudança de comportamento (item 1, 2 e 9).
- `da36a48` test: a célula; a Lite (cache com o `host-id` apagado, restauração, `cpu_counts()` sem `info()`); `DODO_HOST_ID` fixado no Linux; a corrida da publicação (item 1, 2, 4 e 6). Passam: a prova é a mutação.
- `88011b2` test (RED): o `test_logs` da HU300 no `agent-platform`; variantes `Invalid` e `Superseded` sem quem as devolva; 6 testes falham pelo motivo certo (caminho no texto do WARN, id no `Debug`, precedência não notada, conteúdo inválido e erro transitório como Ilegível, `/dev/null` como ausente). O teste do inventário passa a contar o WARN (item 3, 5, 7, 8 e 9).
- `c810f74` fix: WARN com `path = %…` e mensagem sem caminho; `Debug` manual com o id redigido (item 3 e 9).
- `ee81995` fix: Substituído, quando um machine-id que vem antes da origem do boot passa a ter outra identidade (item 5).
- `291f5d9` fix: Ilegível só para permissão; Inválido para conteúdo que não é identidade; outro erro é erro da passada (item 7).
- `2509ef1` fix: leitura do machine-id limitada, com `O_NONBLOCK` e só arquivo regular; symlink seguido, como no boot (item 8).
- `851982c` fix: sem código morto nos builds sem teste e no `windows` (`check_host_identity` só nos testes; `HostIdentity::id` com `allow(dead_code)` fora de `linux` e `lite`).

**Prova de recompilação** das mutações: `touch` e md5 do arquivo mutado dentro do container, log do build guardado com as linhas `Compiling agent-platform` (ou `agent-collectors`), md5 do binário de teste. Logs em `scratchpad/wave2/tmp-HU300/proof/`, fora do repo.

**Mutações** (3 execuções cada; `agent-platform --features linux --lib`, `--features lite --lib` para a Lite, `agent-collectors` para `cpu.rs` e `inventory.rs`). Todas caem 3 de 3:

| Mutação | Origem | Teste que derruba |
|---|---|---|
| Lite sem cache (uma célula nova a cada `info()`); Lite com o bug original (`resolve_machine_id` a cada `info()`) | reviews | `the_identity_of_the_boot_outlives_a_deleted_host_id`, `cpu_counts_never_go_through_info` |
| Lite: `verify_host_identity` sempre Não verificado | reviews | `the_identity_of_the_boot_outlives_a_deleted_host_id` |
| Lite: `cpu_counts()` pelo `info()` | reviews | `cpu_counts_never_go_through_info` |
| A3: `DODO_HOST_ID` ignorado (`None` no lugar do campo) | reviews | `a_pinned_identity_is_kept_and_never_verified` |
| A5/a1: sem o WARN da verificação | reviews | `the_check_logs_one_warn_with_the_path_as_a_field`, `a_source_that_comes_first_and_appears_is_reported` |
| A6b: WARN com `id = %boot.id()` | reviews | os mesmos dois |
| a2: inventário sem o WARN da verificação que falha | reviews | `each_pass_checks_the_host_identity_and_a_failed_check_stops_nothing` |
| A9: corrida da publicação devolve Restaurado em vez de Diferente | reviews | `a_host_id_published_by_another_process_during_the_check_is_left_alone` |
| Célula que resolve sempre e guarda o primeiro valor | primeira rodada (m2) | célula e 3 testes do Linux |
| Linux sem cache | primeira rodada (m1) | 6 testes do Linux |
| Grava no caso Diferente | primeira rodada (m3) | `a_host_id_replaced_while_running_is_not_adopted` |
| Republica outro id | primeira rodada (m5) | célula e `the_check_restores_a_deleted_host_id_with_the_boot_identity` |
| Coletor de CPU pelo `info()` | primeira rodada (m6) | `cpu_counts_do_not_call_info` |
| Inventário sem verificar; inventário propagando o erro (`?`) | primeira rodada (m7, m8) | `each_pass_checks_the_host_identity_and_a_failed_check_stops_nothing` |
| Verificação que resolve sem identidade do boot | primeira rodada (m9) | célula e `a_machine_id_changed_while_running_is_reported_and_nothing_is_written` |
| Precedência desligada | nova | `a_source_that_comes_first_and_appears_is_reported` |
| Conteúdo inválido como Ilegível; erro transitório como Ilegível | nova | `a_failed_read_is_invalid_unreadable_or_an_error_of_this_pass` (e mais 3 no primeiro caso) |
| Leitura do machine-id sem `O_NONBLOCK`, sem checar o tipo, ou sem limite | nova | `the_check_of_a_machine_id_reads_only_a_small_regular_file` |
| `Debug` com o id | nova | `the_debug_of_an_identity_never_shows_it` |

A mutação "WARN com o id" da primeira rodada (m4) é a A6b acima. Os números da primeira rodada, sem prova de recompilação, ficam substituídos por estes.

**Testes:** `cargo test --features linux --all --no-fail-fast`: 482 passaram, 1 falhou, 6 ignorados, sem warning. A falha é `executable_retimes_a_collector_without_restarting` (`tests/runtime_lifecycle.rs`, e2e da HU286): depois da troca do intervalo, o watcher do processo filho não loga nenhum "config change detected" em 20 s. Não é desta HU: rodando só esse teste, com o binário do build `--all`, ele falha 4 de 4 também na HU300 (`4154358`), que não muda código de produção; na suíte da HU300 passou uma vez. Vai para o card de Bugs junto com os testes de tempo real da HU300. O `executable_applies_a_changed_config_without_restarting`, sozinho, falhou 0 de 6 na HU300 e 1 de 6 aqui (o inventário terminou 4 s depois do reload e os envelopes só saíram no SIGTERM); a amostra não separa as duas branches, e o sintoma é o mesmo do teste de retime (envelopes depois de um reload parados até o fim do processo). `cargo test -p agent-platform --no-default-features --features lite`: 51 passaram, 1 ignorado. Builds `linux`, `lite` e `windows` (target do host) do binário sem warning. Com `DODO_HOST_ID` exportado no ambiente, os testes do `agent-platform` passam (44 de 44 no commit dos testes; eram 9 falhas antes). SAC4: `cargo tree -e normal` igual à base nas 3 features (928, 577 e 920 linhas).

**Laços curtos** com `--cpus=2`, binários do estado final: `agent-platform` (`linux`) 2 falhas em 100, as duas da intermitência de fixture do item 5 abaixo (`interface_inventory_filters_loopback_down_and_link_local_addresses` e `package_manager_fallbacks_and_service_status_use_fixture_commands_only`, resultado vazio de um comando do fixture); `agent-platform` (`lite`) 0 em 50; `agent-collectors` 0 em 30.

**Desvios e registros desta rodada:**
1. **Arquivos fora da lista original:** `crates/agent-platform/Cargo.toml` (`tracing-subscriber` em `[dev-dependencies]`) e a aresta no `Cargo.lock`, para o `test_logs`. A lista de Arquivos Envolvidos foi atualizada.
2. **AC9 é só não-regressão:** no staging ninguém apaga o `host-id`, então ele mostra que nada mudou para quem não mexe no arquivo. A prova do fix é o e2e do revisor B (na base, um `host-id` novo é gerado com o processo rodando; nesta HU, nada é criado) mais os testes do AC1.
3. **Leitura do machine-id segue symlink:** o `host-id` continua com `O_NOFOLLOW` (HU287), mas o machine-id não, porque o boot o lê seguindo symlink e o `/var/lib/dbus/machine-id` costuma ser um symlink para o `/etc/machine-id`; recusar daria Inválido em hosts comuns. FIFO e dispositivo continuam recusados pelo `fstat`. O boot ainda lê o machine-id com `read_to_string`, sem limite (comportamento anterior a esta HU, fora do escopo).
4. **Substituído só com a origem do boot inalterada:** se a própria origem divergiu, vale o WARN dela; a passada seguinte avisa da outra. Uma falha ao reler um machine-id que vem antes não falha a verificação (o próximo início pularia esse arquivo).
5. **Fora de escopo, para um card de Bugs:** a intermitência de fixture com ETXTBSY no `agent-platform` (`package_manager_fallbacks…`, `cloud_provider_fallbacks…`, `interface_inventory_filters…`), provavelmente o fork dos testes de `common.rs` da HU287 (o `mkfifo` e o processo filho) sem o lock `SERIAL`; base 1 em 100, HU301 2 em 100 nos reviews. O teste novo de FIFO usa `libc::mkfifo` (só teste) para não somar mais um fork.

**Janelas de operação** (registradas aqui; o runbook do `dodo_wiki` fica para card separado):
- com o inventário desligado na config, não há verificação, então nada é restaurado;
- com o intervalo do inventário em 24 h, um `host-id` apagado pode levar até 24 h para voltar, e um restart sem machine-id nessa janela vira host novo;
- um diretório de estado apagado: pelo código, a republicação chama `create_dir_all` e o recria quando pode (como root, Restaurado). Com o usuário do serviço sem escrita no diretório pai (`/var/lib`), a criação falha, a verificação devolve erro, o inventário loga WARN e segue, e um restart sem machine-id vira host novo;
- o `DODO_HOST_ID` é lido no início do processo: mudá-lo exige restart, e a verificação não o relê.

---

## Story History

- **2026-12-10, HU287 (`0723c4d`):** a identidade persistida passou a ser publicada sem sobrescrever (`publish_new_file`) e lida com `O_NOFOLLOW`, limite de bytes e regra de formato; identidade ruim falha fechada no boot. A resolução repetida a cada `info()` ficou fora e virou este card.
- **2026-12-10, HU290 (`dodo_helm_charts`, `52b914c`):** o chart do agent passou a persistir o `host-id` por nó. Nos nós sem machine-id, como no staging, a identidade vem desse arquivo, que é o caminho desta HU.
- **HU284 (`dodo_ingestor`):** as vagas do plano são contadas por host, então uma identidade nova é uma vaga a mais.
- **HU286:** o intervalo do inventário passou a vir da config, de 1 h a 24 h.
- **2026-12-13, Gate 1:** situação confirmada no código. Track Security-Critical (identidade do host e regra do repo), aprovado pelo dev. Fronteira com o UemTrhgz em `common.rs` combinada: esta HU não mexe no `publish_new_file`, e o UemTrhgz não mexe nas funções `resolve_*`. Ordem recomendada: esta HU antes do UemTrhgz.
- **2026-12-14, SPEC e THREAT:** situação lida na `develop` (`04f0e13`), sem rodar cargo. Decisões D1 a D12; perguntas Q1 a Q3.
- **2026-12-14, Gate 2:** aprovado pelo dev com as recomendações (Q1 a Q3): republicar o id do boot com WARN quando o `host-id` some, `cpu_counts()` nesta HU e a verificação no inventário.
