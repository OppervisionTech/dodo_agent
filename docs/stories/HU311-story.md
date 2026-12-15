# HU311: stream de comandos reaberto quando o JWT é renovado

Card: https://trello.com/c/mRtvaikN · Track: Security-Critical.

## Problema

O `CommandStream` guarda o token com que foi aberto. O ingestor o confere a
cada comando e resultado; vencido, os comandos param.

## Decisão

O agent reabre o stream quando o token muda. A alternativa só no ingestor (não
conferir o `exp` do token de abertura) afrouxaria a autenticação.

- Só reabre sem comando em execução; o resultado sai no stream antigo.
- Fecha o envio (half-close) e espera o servidor encerrar antes de reconectar,
  porque o ingestor aceita um stream por agent.
- Depende de a renovação acontecer com folga antes do vencimento.

## Limites

- Comando que chegue durante a reabertura não é executado, e quem pediu espera o
  timeout (janela de milissegundos a cada renovação).
- Comandos em sequência sem intervalo adiam a reabertura até o token vencer.
- Comando mais longo que a vida restante do token continua perdendo o resultado.
- Só vale para agents atualizados.

## STRIDE

| Ameaça | Análise |
|---|---|
| Spoofing | O ingestor continua exigindo token válido em tudo. |
| Tampering | Sem mudança. |
| Repudiation | Uma linha de log por reabertura; aviso se um comando não for executado. |
| Information disclosure | O token não vai para o log. |
| Denial of service | Uma reconexão por renovação (cerca de 45 min), com o jitter da renovação. |
| Elevation of privilege | Nenhuma. |

## Verificação

Testes em `channel.rs`. Pendente: staging com `AEGIS_AGENT_JWT_TTL_SECONDS`
curto e um comando entregue depois da renovação.
