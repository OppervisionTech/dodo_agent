# HU287 — Identidade do host sem corrida quando dois agents sobem juntos sem machine-id

## Contexto

| Campo | Valor |
|-------|-------|
| Card | Trello, board Dodo Monitoring: [US] Corrida na identidade do host do dodo_agent: dois agents subindo juntos sem machine-id (https://trello.com/c/lt4Bou49) |
| Track | **Security-Critical** (obrigatório neste repo). Mexe na identidade do host que o servidor usa para deduplicar e contar hosts, num arquivo de estado gravado como root ou como o usuário do serviço |
| Repos | `dodo_agent`; `dodo_gitops` (tag da imagem, para validar) |
| Branch | `fix/HU287-host-identity-race`, a partir de `develop` (`c143819`) |
| Referências | Achado do review de concorrência do #80 (HU280, Story History); HU284 em paralelo no `dodo_ingestor` (https://trello.com/c/AHhhBpKF) |

---

## User Story

**Como** time de SRE/plataforma que instala o agent em hosts e containers sem `/etc/machine-id`
**Quero** que dois agents que sobem ao mesmo tempo no mesmo host sempre cheguem à mesma identidade de host
**Para** que nenhum deles aborte no boot por ler o arquivo de identidade pela metade

### Deve
- Gravar a identidade gerada de forma atômica: o arquivo final só aparece já completo e nunca sobrescreve a identidade de quem chegou primeiro.
- Manter a regra atual: identidade vazia, corrompida ou ilegível nunca vira "host novo" em silêncio.
- Ter teste com inícios concorrentes (threads e processos) que hoje falha e passa depois.
- Tirar o `DODO_HOST_ID` do teste de hot reload (`tests/runtime_lifecycle.rs`).

### Não faz parte desta HU
- O `agent_id` (`/var/lib/aegis/agent_id`) e os arquivos do enrollment. Viram um card próprio (D9).
- Resolver a identidade do host uma vez por processo. Hoje o `platform.info()` refaz a resolução a cada chamada (coletor de CPU a cada ciclo, inventário a cada hora): se o arquivo some com o agent rodando, um coletor gera e grava uma identidade nova, e o próximo boot sobe como host novo. Não é corrida; vira card próprio.
- Contar as vagas do plano por uma identidade de host verificada. É a HU284 (D11).
- A identidade do host no Windows. A variante Windows é um stub (`info()` devolve `NotSupported`) até a V2 (D12).
- Checar dono e modo do diretório de estado no boot (D6).

---

## Situação atual (medida em 2026-12-10, `develop` em `c143819`)

1. **Ordem de resolução** (`crates/agent-platform/src/common.rs:92`): `DODO_HOST_ID`; `/etc/machine-id`; `/var/lib/dbus/machine-id`; o arquivo persistido `/var/lib/aegis/host-id`; o arquivo legado `/var/lib/aegis-agent/host-id`, copiado para o novo; e, por último, um UUID v4 gerado e persistido. As variantes linux e lite usam o mesmo código.
2. **O arquivo existe vazio por um instante.** O `read_or_generate_persisted` (`common.rs:137`) abre o caminho final com `create_new` (O_CREAT|O_EXCL, modo 0600) e só depois chama `write_all` e `sync_all` (`common.rs:164`).
3. **Quem lê nesse instante aborta.** O `read_persisted_identity` (`common.rs:124`) devolve `Parse("persisted host identity is empty")` para um arquivo vazio. Isso vale para a leitura do início (`common.rs:105`) e para a leitura depois do `AlreadyExists` (`common.rs:155`). O `main` propaga o erro (`platform.info()?`, `src/main.rs:96`), e o agent sai com `Error: parse error: persisted host identity is empty`.
4. **O teste atual aceita a falha.** O `concurrent_first_starts_never_overwrite_the_winning_identity` (`common.rs:452`) descarta os `Parse` ("fails closed and can retry", `common.rs:471`). O teste vem do #7 (2026-11-03), que trocou a escrita por `create_new` para não sobrescrever a identidade vencedora.
5. **Por que há `DODO_HOST_ID` no teste de hot reload** (`tests/runtime_lifecycle.rs:188`, commit `1787fc9`, HU280):
   - Os dois testes do arquivo rodam em paralelo, e cada um sobe o binário. O `LinuxPlatform::new()` usa a raiz real, então os dois agents resolvem a identidade da máquina onde o teste roda.
   - No container `rust:1`, onde os testes rodam localmente (Dev Notes da HU281), não há `/etc/machine-id` e o processo é root. Os dois agents disputam o `/var/lib/aegis/host-id` do container, e o perdedor aborta.
   - O `DODO_HOST_ID` tira o segundo teste da disputa: só o primeiro usa o arquivo.
   - No CI do GitHub (`ubuntu-latest`) existe `/etc/machine-id`, e nenhum dos dois testes chega ao arquivo. O problema só aparece localmente.
   - Medido sem a linha, no container `rust:1`: com `/var/lib/aegis` apagado antes de cada rodada, 18 de 30 rodadas (60%) falharam, sempre com um dos agents saindo com "persisted host identity is empty". Com o `host-id` já criado, 10 de 10 passaram.
6. **Frequência** (experimento descartável fora do repo; container `rust:1` sem `/etc/machine-id`, diretório na camada do container, 10 CPUs):

   | Cenário | Código atual | Protótipo do D1 (link) | Alternativa rejeitada: rename que sobrescreve |
   |---------|--------------|------------------------|-----------------------------------------------|
   | 16 threads com barreira, 500 rodadas | 62% das rodadas com erro | 0 erros | 0 erros; 7.500 resultados com id diferente do arquivo |
   | 2 threads com barreira, 2.000 rodadas | 69% | 0 | 0 erros; 2.000 divergentes |
   | 2 processos com início sincronizado, 1.000 rodadas | 81% | 0 | 0 erros; 1.000 divergentes (um por rodada) |
   | 8 processos com início sincronizado, 1.000 rodadas | 81% | 0 | — |
   | 2 binários `aegis-agent` iniciados juntos pelo shell, 300 rodadas | 39% (117) com um agent abortando no boot | — | — |

   - Todos os erros do código atual são "identity is empty". Em nenhum caso duas identidades diferentes foram devolvidas: o `create_new` já impede a sobrescrita, o problema é só a leitura do arquivo vazio.
   - O rename que sobrescreve tira o erro, mas sempre deixa um processo rodando com uma identidade que não está no arquivo (D2).
   - O caminho atual com uma espera de até 1 s na leitura do arquivo vazio também deu 0 erros (2.000 e 500 rodadas em threads, 1.000 em processos). Ficou como alternativa (Q2).
7. **Impacto hoje.** O perdedor aborta antes de enviar qualquer coisa, então o servidor não vê identidade dupla. Com systemd (`Restart=always`, 5 s), o agent volta e lê o arquivo já completo. Em Kubernetes, o pod reinicia. Com `docker run` sem `--restart`, o container fica parado.
8. **Onde o arquivo gerado é usado na prática:** hosts e containers sem systemd nem D-Bus (variante lite em edge, Alpine, containers sem o volume do `/etc/machine-id`) e DaemonSets que persistem `/var/lib/aegis` no nó sem montar o `/etc/machine-id`, como o do staging.
9. **Quem pode gravar em `/var/lib/aegis`:**
   - Instalação pelo `get.sh`: o diretório é do usuário `aegis-agent` (`chown -R`), o serviço roda com `UMask=0077` e `ReadWritePaths=/var/lib/aegis`.
   - Docker e Kubernetes: volume do container, em geral com o agent como root.
   - Quando o agent cria o diretório, o modo é o padrão com o umask (0755 com umask 022).
   - Nos três casos, só root e o usuário do agent gravam ali. Um diretório gravável por outro usuário seria erro de instalação.
10. **Outros arquivos persistidos:**
    - `agent_id` (`src/main.rs:485`): `std::fs::write` direto no caminho final (trunca e sobrescreve, segue symlink, sem fsync, modo do umask), e um arquivo vazio vira um `agent_id` novo em silêncio (o teste em `src/main.rs:1328` garante isso). Com dois agents no mesmo `agent_id_path` e o `DODO_HOST_ID` fixo, 134 de 200 rodadas (67%) terminaram com os dois rodando com `agent_id` diferentes, só um deles no arquivo.
    - Enrollment (`crates/agent-transport/src/enrollment.rs:116`, `write_private_file`): já grava em arquivo temporário com `create_new` e 0600, faz fsync, `rename` e fsync do diretório. Não tem janela de arquivo vazio. O que sobra: o `rename` sobrescreve e chave, CA e certificado são gravados em sequência, então dois enrollments simultâneos no mesmo diretório podem deixar chave e certificado de rodadas diferentes.
    - `seen_ports.json` (`crates/agent-collectors/src/security.rs:90`): temporário com nome fixo, `fs::write` e `rename`, sem fsync.

---

## Decisões Técnicas

| # | Decisão | Justificativa | Referência |
|---|---------|---------------|------------|
| D1 | **Publicar sem sobrescrever, com `link(2)`.** Gera o id, grava num temporário no mesmo diretório (`.host-id.tmp-<pid>-<uuid>`, `create_new`, 0600), faz `sync_all`, chama `std::fs::hard_link(temporário, host-id)` e remove o temporário. `AlreadyExists` no link quer dizer que outro processo publicou primeiro: lê e devolve a identidade dele. Qualquer outro processo que leia o `host-id` já o encontra completo | O `link` é atômico e falha com EEXIST se o destino existe (POSIX). Está na std, sem `unsafe`, e funciona em Linux, macOS e Windows (`CreateHardLinkW`). No experimento: 0 erros e 0 ids divergentes em todas as variações. Em NFS, um EEXIST falso (resposta do link perdida e repetida) cai no mesmo caminho e lê o próprio id | `common.rs` (`read_or_generate_persisted`) |
| D2 | **Alternativas rejeitadas** | `rename` sobrescreve: no experimento, toda rodada terminou com um processo rodando com um id que não ficou no arquivo, e no Windows o `rename` da std também substitui. `renameat2(RENAME_NOREPLACE)`: só Linux, exige `libc` com `unsafe`, e alguns sistemas de arquivos (NFS, por exemplo) não suportam. `O_TMPFILE` + `linkat`: só Linux, `unsafe`. Lock com `flock`: `File::lock` só existe a partir do Rust 1.89 (o MSRV é 1.75), o `libc::flock` exige `unsafe`, deixa um arquivo de lock e não é confiável em NFS. Espera como mecanismo principal: o `info()` também roda no coletor de CPU a cada ciclo, e uma espera ali bloquearia uma thread do tokio sempre que o arquivo estivesse vazio | — |
| D3 | **Fallback quando o link não é suportado** (revisado no review). Só os errnos de "sem hard link" (EPERM, EOPNOTSUPP/ENOTSUP, ENOSYS: vfat, exFAT, FUSE) levam ao caminho de hoje: `create_new` no caminho final, `write_all`, `sync_all`. O WARN traz o errno. Qualquer outro erro do link (EACCES de AppArmor/SELinux, ENOSPC, EDQUOT, EIO) volta como erro. No fallback, o arquivo final só é apagado se o `write_all` falhar; se só o fsync falhar, ele fica e o erro volta. Fora de Unix (stub do Windows), qualquer erro cai no fallback. Nesse caminho, a corrida de hoje continua possível | Não quebra instalações que funcionam hoje, sem esconder falhas reais atrás de uma corrida reaberta. Um arquivo final já escrito pode ter sido lido por outro agent, então apagá-lo trocaria a identidade. A espera do Q2 cobriria esse caminho |
| D4 | **Durabilidade** (revisado no review). fsync do temporário antes do link (o nome só aparece com o conteúdo em disco). fsync do diretório depois de qualquer publicação, em Unix: em `Created` (quem ganhou) e em `AlreadyExists` (quem perdeu, antes de usar o id do outro). Uma falha no fsync do diretório vira WARN e não derruba o boot. No Windows, sem fsync de diretório | Sem o fsync do diretório, uma queda de energia pode levar o nome embora, e o próximo boot geraria outra identidade sem avisar. Quem perdeu pode usar o id antes de quem ganhou sincronizar. Com o arquivo já publicado, derrubar o boot não ajuda: o próximo início lê o mesmo id. A std não abre diretório no Windows, e o NTFS registra metadados no journal | `common.rs` |
| D5 | **Leitura endurecida do arquivo persistido** (o novo e o legado; `/etc/machine-id` e D-Bus não mudam): `O_NOFOLLOW | O_NONBLOCK` no último componente (Unix), fstat do descritor aberto que recusa o que não é arquivo regular (FIFO, dispositivo; diretório com mensagem própria), leitura de no máximo 256 bytes e a mesma regra do `DODO_HOST_ID` depois do `trim` (1 a 128 caracteres de `[A-Za-z0-9._-]`). Fora disso é erro, com o caminho e sem o conteúdo. A regra sai do `host_id_override` para uma função comum | Hoje o agent, que pode rodar como root, segue um symlink e manda o conteúdo do alvo para o servidor como `host_id`. Com o `O_NOFOLLOW`, um symlink vira erro no boot. Um hard link não é detectável (o `nlink > 1` não serve: o temporário órfão também deixa 2); a validação recusa o conteúdo que não parece id, mas o de um hard link que caiba na regra passa (T5). O `O_NONBLOCK` e o fstat evitam que um FIFO trave o open para sempre. A leitura limitada cobre um arquivo enorme. Os ids gerados (UUID v4) e os legados passam na regra | `common.rs:73`, `common.rs:124` |
| D6 | **Permissões.** O temporário nasce 0600 (o link herda o inode), sem `chmod` depois e sem janela com permissão maior. O modo de `/var/lib/aegis` não é alterado, e o agent não checa dono nem modo do diretório | O diretório é compartilhado com buffer e `agent_id` e é criado pelo instalador ou pelo volume. Recusar diretório gravável pelo grupo quebraria volumes de Kubernetes com `fsGroup`. Quem grava nesse diretório já controla o estado do agent (T6) | — |
| D7 | **Temporário órfão fica.** Sem varredura de `.host-id.tmp-*` | Só um crash entre criar e remover o temporário deixa um, e só na primeira geração: 0600 e até 128 bytes. Uma varredura poderia apagar o temporário de outro processo no meio da publicação | — |
| D8 | **Mensagem do erro de identidade vazia ou inválida** com o caminho e o que fazer (revisado no review): restaurar o arquivo, fixar `DODO_HOST_ID` com o id anterior deste host, ou apagar o arquivo só se o host nunca reportou (apagar cria um host novo no servidor). Permissão negada cita o uid dono e o modo do arquivo; diretório no caminho cita o bind mount com origem inexistente; quem perde a corrida no fallback e acha o arquivo ainda vazio é avisado de que outro processo está criando, sem sugestão de apagar | Hoje a mensagem não diz qual arquivo nem como sair do erro. Um `DODO_HOST_ID` qualquer faria re-enrollment como host novo | `common.rs` |
| D9 | **`agent_id`, enrollment e `seen_ports` ficam fora; card próprio** ("Dois agents com o mesmo diretório de estado"): gravar o `agent_id` sem sobrescrever e sem truncar, com a função desta HU; decidir se `agent_id` vazio continua virando agent novo; e avaliar um lock exclusivo por diretório de estado, para que um segundo agent no mesmo diretório recuse subir | O `agent_id` identifica a instalação, não o host: dois agents com o mesmo `agent_id_path` já colidem no servidor mesmo sem corrida. Mudar o "vazio vira agent novo" muda a recuperação de hoje (re-enroll automático) e é decisão de produto. Os certificados não têm a janela de arquivo vazio. A função do D1 deve aceitar caminho e conteúdo, para o card reaproveitar | Situação atual, item 10 |
| D10 | **Teste de hot reload sem `DODO_HOST_ID`.** Sai a linha `tests/runtime_lifecycle.rs:188` e o comentário acima dela | Com o D1, os dois agents do arquivo chegam à mesma identidade no container `rust:1` (item 5). No CI do GitHub nada muda, porque há `/etc/machine-id`. Quem garante a correção são os testes do `agent-platform` (AC1, AC2); este teste só confirma que o contorno não é mais necessário (AC4) | `tests/runtime_lifecycle.rs` |
| D11 | **Identidade que o servidor vê (HU284).** Não mudam a ordem de resolução, o formato (UUID v4) nem o valor de quem já tem o arquivo. Com o D1, todos os agents de um host sem machine-id mandam o mesmo `host_id` desde o primeiro boot, e nenhum aborta. A validação do D5 não torna o `host_id` verificado: ele continua informado pelo agent e pode ser fixado com `DODO_HOST_ID`. Para a HU284, nada desta HU torna o `host_id` mais confiável | Um `rename` que sobrescreve (D2) faria um agent mandar um `host_id` que não ficou no disco: uma vaga a mais no servidor e, no restart, um "host mudou" que dispara um novo enrollment (`enrollment.rs:209`) | — |
| D12 | **Windows.** O código continua compilando para `x86_64-pc-windows-gnu`: `hard_link` é portável; modo 0600, `O_NOFOLLOW` e fsync de diretório ficam em `cfg(unix)`. Hoje o código não roda no Windows | O `WindowsPlatform::info()` é stub (V2), e o caminho `/var/lib/aegis/host-id` é Unix. Quando a V2 implementar a identidade, deve usar a identidade da máquina e um caminho em ProgramData com ACL. Fica registrado nas Dev Notes | `crates/agent-platform/src/windows/mod.rs:30` |
| D13 | **Validação no staging**: imagem nova no DaemonSet e conferência de que cada agent manda o mesmo `host_id` de antes, sem o WARN de identidade gerada e sem enrollment por troca de host. O caminho de corrida é provado pelos testes | O staging lê a identidade do arquivo persistido no nó, então a leitura nova (D5) passa por ele. Apagar o arquivo para forçar a geração criaria um host novo no servidor | — |

---

## Threat Assessment (STRIDE)

| # | Ameaça | Cenário | Risco | Mitigação |
|---|--------|---------|-------|-----------|
| T1 | Denial of Service | Dois agents sobem juntos num host sem machine-id; o perdedor lê o arquivo vazio e aborta. Com `docker run` sem restart, fica parado | **Médio** (situação atual: 39% com dois binários) | D1: o arquivo só aparece completo. AC1, AC2, AC4 |
| T2 | Spoofing | Uma correção com `rename` que sobrescreve deixa um agent rodando com um `host_id` que não está no disco: vaga a mais no servidor e troca de host no restart | Alto, se a correção for essa | D1, D2: publicação sem sobrescrever. SAC1 |
| T3 | Tampering / Repudiation | Arquivo vazio, truncado, ilegível ou inválido vira um "host novo" sem aviso | Médio | D5, D8: erro no boot, sem regenerar, arquivo intocado. D4: fsync do arquivo e do diretório. SAC2 |
| T4 | Tampering / Elevation of Privilege | Num `/var/lib/aegis` gravável por outro usuário, um symlink plantado no `host-id` ou no nome temporário faz o agent (root) gravar num arquivo do sistema | Baixo (o diretório é de root ou do usuário do agent) | Temporário com `create_new` (O_EXCL não segue symlink) e nome aleatório; `link` não segue o destino; nenhuma abertura com truncamento no caminho final. SAC3 |
| T5 | Information Disclosure | Symlink ou hard link no `host-id` aponta para um arquivo sensível; o agent lê como root e manda o conteúdo para o servidor como `host_id` | Baixo (mesma premissa do T4) | D5: `O_NOFOLLOW` recusa o symlink; leitura limitada, validação do formato e erro sem o conteúdo. **Risco residual:** um hard link não é detectável, e o conteúdo dele passa se couber na regra (1 a 128 de `[A-Za-z0-9._-]`). Mitigado por `fs.protected_hardlinks=1` (padrão nas distros atuais: só se cria hard link para arquivo próprio ou legível e gravável) e por o diretório ser do root ou do usuário do agent. SAC4 |
| T6 | Spoofing | Quem grava em `/var/lib/aegis` planta o `host-id` de outro host | Baixo, aceito | Quem grava ali já controla o estado do agent (`agent_id`, certificados). O `host_id` é informado pelo agent de qualquer forma (`DODO_HOST_ID`); a identidade verificada é a HU284 (D11) |
| T7 | Information Disclosure | O arquivo ou o temporário ficam legíveis por outros usuários por um instante | Baixo | D6: 0600 desde a criação do temporário. SAC5 |
| T8 | Denial of Service | Temporários órfãos se acumulam | Baixo | Só na primeira geração e só com crash; até 128 bytes cada (D7) |

---

## Acceptance Criteria

### AC1 — Inícios concorrentes em threads
**DADO** um diretório sem `host-id` e 16 threads liberadas juntas por uma barreira
**QUANDO** todas chamam o `read_or_generate_persisted` ao mesmo tempo, em 50 rodadas com diretório novo
**ENTÃO**:
- nenhuma thread recebe erro;
- todas devolvem o id que ficou no arquivo, e o id é um UUID v4;
- não sobra nenhum `.host-id.tmp-*` no diretório.

No experimento, com o código de hoje, 62% das rodadas de 16 threads falharam.

### AC2 — Dois processos
**DADO** dois processos (o próprio binário de teste, executado de novo) com início sincronizado e um diretório sem `host-id`
**QUANDO** os dois resolvem a identidade, em 100 rodadas
**ENTÃO** nenhum falha e os dois imprimem o mesmo id, igual ao do arquivo

### AC3 — Identidade corrompida continua sendo erro
**DADO** o `host-id` (e, em outro caso, o legado) vazio, só com espaços, com caracteres fora de `[A-Za-z0-9._-]`, com mais de 128 caracteres, com bytes que não são UTF-8, como diretório, ou como symlink para um arquivo com um id válido
**QUANDO** a identidade é resolvida
**ENTÃO** volta erro, nenhum id novo é gerado, o arquivo continua como estava e o alvo do symlink não é alterado

### AC4 — Teste de hot reload sem `DODO_HOST_ID`
**DADO** o `tests/runtime_lifecycle.rs` sem o `DODO_HOST_ID`, num container `rust:1` (root, sem `/etc/machine-id`)
**QUANDO** o teste roda 20 vezes, com `/var/lib/aegis` apagado antes de cada rodada
**ENTÃO** passa as 20 vezes

### AC5 — Fallback sem hard link
**DADO** uma função de link injetada que falha com um erro diferente de `AlreadyExists`
**QUANDO** a identidade é gerada
**ENTÃO** ela é gravada pelo caminho de hoje (`create_new`), o temporário é removido e sai um WARN

### AC6 — Comportamento preservado
**DADO** os testes atuais de identidade (`common.rs` e `linux/tests.rs`: persistência entre chamadas, migração do legado, modo 0600, diretório que não aceita gravação)
**QUANDO** rodam depois da mudança
**ENTÃO** passam sem mudar o que verificam (um assert de tipo de erro só muda se o D5 mudar o tipo, registrado no PR)

### AC7 — Staging sem mudança de identidade
**DADO** a imagem nova no DaemonSet do staging
**QUANDO** o rollout termina
**ENTÃO** cada agent manda o mesmo `host_id` de antes, sem o WARN de identidade gerada, sem enrollment por troca de host e sem restart, em 10 minutos

### AC8 — CI verde
**DADO** o PR
**QUANDO** o CI roda
**ENTÃO** todos os jobs passam, inclusive o clippy nas 3 features e o build cruzado para Windows

---

## Security Acceptance Criteria

### SAC1 — Uma só identidade por host
**DADO** qualquer número de inícios concorrentes
**QUANDO** todos terminam
**ENTÃO** nenhum devolve um id diferente do que ficou no `host-id`, e o arquivo nunca é sobrescrito

### SAC2 — Identidade ruim nunca vira host novo
**DADO** um `host-id` ou legado vazio, inválido, ilegível ou symlink
**QUANDO** o agent sobe
**ENTÃO** o boot falha com uma mensagem que diz o caminho e o que fazer, e nenhum arquivo de identidade é criado ou alterado

### SAC3 — Nada segue symlink na gravação
**DADO** um symlink plantado no `host-id` ou num nome temporário previsível
**QUANDO** a identidade é gerada
**ENTÃO** o alvo do symlink não é aberto para escrita nem alterado

### SAC4 — Conteúdo inválido não sai do host
**DADO** um `host-id` com conteúdo fora da regra (por exemplo, um link para um arquivo de configuração)
**QUANDO** a identidade é lida
**ENTÃO** o conteúdo não aparece em log nem em envelope, e a leitura não passa de 256 bytes

### SAC5 — Permissões desde a criação
**DADO** um umask permissivo (022)
**QUANDO** a identidade é gerada
**ENTÃO** o temporário e o `host-id` têm modo 0600 desde a criação

---

## Tasks

1. **Testes RED** em `common.rs`: AC1 (substitui o teste que aceita o erro), AC2 (reexecução do binário de teste com um teste `#[ignore]` como filho) e AC3, SAC3, SAC4, SAC5. → AC1, AC2, AC3, SAC2 a SAC5
2. **D1, D3, D4, D6, D7**: função que publica um arquivo novo sem sobrescrever (caminho e conteúdo; temporário, fsync, link, remoção, fsync do diretório; fallback com função de link injetável para o AC5). → AC1, AC2, AC5, SAC1, SAC3, SAC5
3. **D5, D8**: leitura com `O_NOFOLLOW`, limite de bytes e validação; regra comum com o `host_id_override`; mensagens. → AC3, SAC2, SAC4
4. **`read_or_generate_persisted`** usando as duas funções, com a migração do legado mantida. → AC6
5. **D10**: tirar o `DODO_HOST_ID` do teste de hot reload e rodar o AC4 no container `rust:1`. → AC4
6. **Checagens locais**: fmt, clippy nas 3 features com `-D warnings`, clippy cruzado para Windows, testes no container `rust:1`. → AC8
7. **Review adversarial** (2 revisores, checklist de segurança), CI e merge na `develop`, com aprovação. → AC8
8. **Staging** (D13): tag nova no DaemonSet; conferir `host_id`, enrollment e restarts por 10 minutos. → AC7
9. **Fechar**: card no Trello, resultado na story e os cards do D9 e da resolução única por processo.

---

## Arquivos Envolvidos

**dodo_agent**
- `docs/stories/HU287-story.md` (este arquivo)
- `crates/agent-platform/src/common.rs` (publicação, leitura, validação, testes)
- `crates/agent-platform/src/linux/tests.rs` (casos de identidade corrompida pela `LinuxPlatform` com raiz de teste, se o AC3 precisar)
- `tests/runtime_lifecycle.rs` (sai o `DODO_HOST_ID`)

**dodo_gitops** (validação)
- `clusters/staging/apps/aegis-agent/daemonset.yaml` (tag da imagem)

---

## Dev Notes

### Padrões a seguir
- TDD: os testes do AC1 e do AC2 têm que falhar com o código de hoje antes da mudança.
- Sem `unwrap()` nem `expect()` em código de produção (só `?`). Sem `unsafe`: tudo sai da std (`hard_link`, `OpenOptionsExt::mode` e `custom_flags(libc::O_NOFOLLOW)`, que é só uma constante). Se alguém propuser `renameat2`, `linkat` ou `flock` via `libc`, o `unsafe` precisa de justificativa aprovada nesta story (D2).
- MSRV 1.75: sem `File::lock` (1.89).
- O `AlreadyExists` que quer dizer "perdi a corrida" é só o do `hard_link` (e o do `create_new` no fallback). O `AlreadyExists` do `create_dir_all` (caminho ocupado por um arquivo, como no teste de `linux/tests.rs`) continua sendo erro de IO.
- O temporário fica no mesmo diretório do `host-id` (o link não atravessa sistemas de arquivos) e é removido também quando o link perde ou falha.
- `O_NOFOLLOW` só vale para o último componente: o `/var` que é symlink no macOS, onde ficam os diretórios temporários dos testes, não é afetado.
- Bytes que não são UTF-8 no arquivo hoje dão `PlatformError::Io` (o teste de `linux/tests.rs` verifica isso). Manter o tipo ou mudar o assert de forma explícita no PR.
- Testes concorrentes com `Barrier` ou prazo de início, sem `sleep` fixo para esperar condição. Testes e build em container `rust:1` com `CARGO_INCREMENTAL=0`; nesse container, sem `/etc/machine-id`, os testes de `runtime_lifecycle.rs` gravam no `/var/lib/aegis` do próprio container.
- Windows (D12): conferir o clippy cruzado; qualquer chamada nova que só existe em Unix fica em `cfg(unix)`.
- Commits com `Refs: HU287`.

### NÃO fazer (anti-patterns)
- `rename` ou `std::fs::write` no caminho final da identidade (sobrescreve ou trunca).
- Regenerar a identidade quando o arquivo está vazio, inválido ou ilegível.
- Espera ou retry sem limite na leitura.
- Varrer e apagar temporários de outros processos (D7).
- `chmod` em `/var/lib/aegis` ou recusar o boot pelo modo do diretório (D6).
- Variável de ambiente ou campo de config para trocar o caminho do `host-id`.
- Logar o conteúdo de um arquivo de identidade rejeitado.
- Mexer no `agent_id` ou no enrollment nesta HU (D9).

---

## Perguntas para o Gate 2

**Gate 2 aprovado pelo dev em 2026-12-10, com as recomendações:** Q1 sim, Q2 não, Q3 os dois. Os dois cards sugeridos (estado compartilhado de `agent_id`, enrollment e `seen_ports`; identidade resolvida uma vez por processo) foram criados à parte e ficam fora desta HU.

- **Q1. Identidade persistida fora da regra do D5 passa a impedir o boot?** Um `host-id` editado à mão com espaço ou outro caractere, ou trocado por um symlink, hoje funciona e, com o D5, faz o agent falhar no boot com uma mensagem clara. **Recomendação: sim.** Os ids gerados e os legados são UUID e passam, a regra é a mesma que já vale para o `DODO_HOST_ID`, e quem precisa fixar a identidade tem o `DODO_HOST_ID`.
- **Q2. Incluir a espera limitada (até 1 s) para quem encontra o arquivo vazio?** Ela só ajuda no fallback do D3 e num início simultâneo com uma versão antiga do agent. **Recomendação: não nesta HU.** Com o link, o arquivo nunca aparece vazio; a espera custaria um bloqueio no coletor de CPU sempre que o arquivo estivesse corrompido (D2). Se o fallback aparecer na prática, a espera mediu 0 erros no experimento e pode entrar depois.
- **Q3. Teste com dois processos (AC2) ou só threads (AC1)?** **Recomendação: os dois.** O AC1 é o que pega a regressão com folga (62% das rodadas hoje); o AC2 cobre o cenário do card, com dois processos de verdade, e custa cerca de 40 linhas.

---

## Story History

- **2026-11-03, #7:** a escrita da identidade passou a usar `create_new` para que dois inícios não sobrescrevam a identidade vencedora. O teste de concorrência criado ali já aceitava o erro de arquivo vazio.
- **2026-12-09, HU280 (review de concorrência do #80):** o teste novo de hot reload expôs a corrida no container `rust:1`. Ele passou a usar `DODO_HOST_ID` próprio, e a correção ficou para outra HU (este card).
- **2026-12-10, SPEC e THREAT:** corrida reproduzida com a função atual (threads e processos) e com dois binários `aegis-agent` no container `rust:1`; protótipos de link, rename e espera comparados num experimento fora do repo (Situação atual, item 6). Verificado que os certificados do enrollment já gravam de forma atômica e que o `agent_id` tem o mesmo problema, mais a sobrescrita (D9).
- **2026-12-10, Gate 2 aprovado:**
  - Q1: sim. Um `host-id` fora da regra do D5 (conteúdo fora do padrão ou symlink) impede o boot, com mensagem que diz o caminho e o que fazer.
  - Q2: sem a espera de até 1 s nesta HU.
  - Q3: testes com threads (AC1) e com processos (AC2).
  - Regra do repo reforçada para a implementação: sem `unwrap()` nem `expect()` em código de produção.
  - Cards criados à parte, fora desta HU: estado compartilhado do agent (`agent_id`, enrollment, `seen_ports`) e identidade resolvida uma vez por processo.
- **2026-12-10, implementação:**
  - RED confirmado antes de cada correção. AC1 e AC2 falharam no código antigo com "persisted host identity is empty" em 5 de 5 execuções, sempre até a 10ª rodada. Os testes do AC3 falharam porque a mensagem não trazia o caminho, o symlink era seguido (o conteúdo do alvo virava a identidade) e o legado inválido era migrado. O AC4 tem o RED medido na SPEC: 18 de 30 rodadas.
  - GREEN: AC1 (50 rodadas × 16 threads), AC2 (100 rodadas × 2 processos), AC3, AC5 e os testes de 0600 e de não sobrescrever passam. AC4: 20 de 20 rodadas no container `rust:1`, com `/var/lib/aegis` apagado antes de cada uma; no fim, só o `host-id`, com modo 0600.
  - A função `publish_new_file` recebe caminho e conteúdo, para o card do `agent_id` reaproveitar. Com isso, o WARN do fallback (D3) é genérico e não cita o `DODO_HOST_ID`; o WARN de identidade gerada, logo depois, já cita.
  - No fallback, um arquivo que a função criou e não conseguiu preencher é removido, para não ficar um `host-id` vazio.
  - Erros de IO na leitura (permissão, diretório no lugar do arquivo) também passam a trazer o caminho. Bytes fora de UTF-8 continuam como erro de IO, agora com o caminho e o que fazer.
  - O AC5 não verifica o WARN por teste: o crate não tem um subscriber de teste, e acrescentar um só para isso não compensa.
  - O teste do legado em `linux/tests.rs` ganhou os casos de conteúdo inválido e de symlink.
  - Checagens locais no container `rust:1`, como no CI: `cargo fmt --all -- --check`; clippy com `-D warnings` nas 3 features; clippy cruzado para `x86_64-pc-windows-gnu` (também com `--all-targets` no `agent-platform`); e `cargo test --features linux --all`, com 340 testes passando e 0 falhas. O job de cobertura (tarpaulin) não foi rodado localmente.
  - Mutações de controle: trocar o `hard_link` por `rename` derruba o AC1, o AC2 e o teste de não sobrescrever; tirar o `O_NOFOLLOW` derruba os testes de symlink; tirar a validação derruba os testes de conteúdo inválido. Tirar o fsync do temporário não derruba nenhum teste, porque a durabilidade não é observável em teste.
- **2026-12-10, review adversarial do #84 (2 revisores):** nenhum bug de correção no caminho principal. Achados corrigidos com TDD:
  1. SAC3 sem teste na gravação. Testes novos: `publish_new_file` com hard link e com o fallback diante de um symlink no destino (pendente ou para arquivo existente) devolve `AlreadyExists`, sem criar nem alterar o alvo e sem sobras; `write_new_private_file` sobre um symlink falha sem tocar no alvo. O comportamento já estava correto; a mutação `create_new` → `create` + `truncate` derruba os testes.
  2. FIFO ou dispositivo no `host-id` travava o open para sempre (boot e coletor de CPU). Agora o open usa `O_NOFOLLOW | O_NONBLOCK` e o fstat recusa o que não é arquivo regular. RED: o teste com `mkfifo` estourava o prazo de 5 s.
  3. Leitura limitada sem teste. A leitura saiu para `read_bounded(impl Read)`, testada com um leitor de 1 MiB: no máximo 257 bytes consumidos. Sem RED (já estava certo); tirar o `take` derruba o teste.
  4. Fallback amplo demais: qualquer erro do link reabria a corrida. Agora só EPERM, EOPNOTSUPP/ENOTSUP e ENOSYS (D3). RED: EACCES injetado caía no fallback e devolvia `Created`.
  5. O fallback apagava o arquivo final quando só o fsync falhava. Agora só apaga se o `write_all` falhar (D3). RED: o arquivo sumia.
  6. fsync do diretório: agora também no perdedor, e uma falha depois de publicar só gera WARN (D4). RED: 0 fsyncs no perdedor; depois, `Err` em vez de `Created`.
  7. Mensagens (D8): o id anterior no `DODO_HOST_ID`; uid dono e modo na permissão negada; diretório e bind mount; arquivo ainda vazio depois de perder a corrida, sem sugerir apagar. RED nos três testes.
  8. Testes mais fortes: controle de umask no SAC5 (no container o umask é 0022, então a prova vale), UUID versão 4 no AC1 e stdout/stderr do filho no estouro do prazo do teste de hot reload.
  9. A story dizia que um hard link para arquivo sensível vira erro, mas o `O_NOFOLLOW` não pega hard link. D5 e T5 corrigidos, com o risco residual.
  - Para entrar nos testes, a publicação ganhou o `FileOps` (link, fsync do arquivo e fsync do diretório, trocáveis só nos testes) e o `read_or_generate_persisted_with`, num refactor sem mudança de comportamento.
  - Fora do escopo, card à parte: o chart do `dodo_helm_charts` monta `/var/lib/aegis-agent`, e o `host-id` fica em `/var/lib/aegis`.
- **2026-12-10, validação no staging (AC7 ok):**
  - Imagem `sha-0723c4d` no DaemonSet (dodo_gitops#66). O rollout terminou nos 3 nós em cerca de 15 s.
  - O `/var/lib/aegis` do staging é hostPath e não há `machine-id` no container, então os 3 agents usam o `host-id` persistido, que é o caminho desta HU.
  - Identidade conferida antes e depois na tabela `agents`, só leitura: `agent_id`, `host_id`, status e `updated_at` idênticos nos 3 agents. O `updated_at` continua o do último cadastro, de 29/11, então não houve recadastro.
  - Logs dos 3 pods novos:
    - "agent identity loaded" com o mesmo `agent_id` de antes;
    - nenhum "generated a host identity" nem recadastro (as linhas de enrollment são só refresh do JWT);
    - nenhum ERROR nem falha de envio;
    - os únicos WARN são o rate limit do coletor de logs no boot, como antes.
  - Em 10 minutos, 0 restarts. O ingestor processou de 126 a 127 lotes por agent, sem rejeição e sem PermissionDenied ou Unauthenticated.
