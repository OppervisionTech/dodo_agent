# HU306: identidade do agent gravada sem atomicidade

Card: https://trello.com/c/UemTrhgz · Track: Security-Critical

## Problema

Inícios concorrentes sobrescreviam o `agent_id` e a chave privada um do outro
(o certificado podia ficar com a chave perdida). Arquivo vazio ou ilegível como
texto virava um `agent_id` novo. `seen_ports` usava um temporário compartilhado.

## Solução

- `agent_id` e chave privada são publicados sem substituir (`link(2)`); quem
  perde lê o do vencedor.
- Como a chave nunca é trocada por outra, qualquer certificado emitido casa com
  ela. Por isso não há lock de diretório nem mudança de `rust-version`.
- `agent_id` vazio, inválido ou não UTF-8: erro, e o arquivo fica como está.
- `seen_ports`: temporário por escrita, com fsync.

## Mudança de comportamento

Um agent com `agent-id` vazio (queda de energia numa versão antiga) deixa de
subir. A mensagem diz para restaurar ou apagar o arquivo.

## STRIDE

| Ameaça | Análise |
|---|---|
| Spoofing | A identidade não muda sozinha; chave e certificado casam. |
| Tampering | Temporários com nome imprevisível e `create_new`; chave 0600, diretório 0700. Symlink em `agent-id` continua sendo seguido, como antes. |
| Repudiation | Sem mudança. |
| Information disclosure | Erros mostram o caminho, nunca o conteúdo. |
| Denial of service | Leitura limitada a 256 bytes; FIFO não bloqueia. Arquivo inválido impede o início (intencional). |
| Elevation of privilege | Nenhuma. |

## Verificação

Testes de inícios concorrentes para `agent_id`, chave e `seen_ports`;
`cargo test --workspace` e clippy. Pendente: Windows no CI e staging.
