# HU307: agent recusado no boot não reinicia em ciclo

Card: https://trello.com/c/VNcJ5G94 · Track: Security-Critical · Sem dependência de código do HU306.

## Problema

Cadastro recusado (409, 403, 402, 401): seis tentativas, o processo saía e o
systemd ou o Kubernetes repetiam para sempre.

## Solução

- Depois das tentativas iniciais, uma recusa deixa o processo de pé:
  `/healthz` 200, `/readyz` 503 `refused`, nada é enviado.
- Nova tentativa com `REFUSAL_CURVE` (30 s, dobrando até 15 min), qualquer que
  seja o erro seguinte. Aceito, o agent segue o boot normal.
- Falha que não é recusa (rede, 429, 5xx, 400) continua como antes.

Sair com um código específico só resolveria no systemd.

## Efeitos

- Num DaemonSet, o pod recusado fica `NotReady`: o rollout espera por ele.
- Sem `health` habilitado, o estado aparece só no log.

## STRIDE

| Ameaça | Análise |
|---|---|
| Spoofing | A recusa continua sendo do servidor; nada é aceito localmente. |
| Tampering | Sem mudança. |
| Repudiation | Uma linha de erro na recusa e um aviso por tentativa. |
| Information disclosure | `/readyz` diz só `refused`; o log traz o status HTTP. |
| Denial of service | Pedidos caem de cerca de 12 a cada 50 s para 1 a cada 15 min por agent, com jitter. Coletores param nos canais limitados (10.000 e 100). |
| Elevation of privilege | Nenhuma. |

## Verificação

Testes em `main.rs`, `enrollment.rs` e `health.rs`; binário real contra servidor
local respondendo 409. Pendente: staging com um agent revogado.
