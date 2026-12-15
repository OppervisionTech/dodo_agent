# HU305: testes do agent que falham sob carga

Card: https://trello.com/c/5IWO1FAN · Só código de teste.

## Causas

- ETXTBSY: dois testes de `agent-platform/src/common.rs` fazem fork sem o lock
  das fixtures; o filho herda um executável ainda aberto para escrita.
- Tempo: prazos de teste justos demais para CPU limitada (dreno: 7,555 s
  medidos contra limite de 7,5 s).

## Mudanças

- `FORK_LOCK` no nível do crate, usado pelas fixtures e pelos testes que fazem fork.
- Dreno no desligamento: limite de 9,5 s (orçamento do `main` é 10 s; o defeito
  original levava 12,6 s).
- Prazos que só provam que algo termina: 30 s. Teto entre sondas: +8 s; o piso
  (nenhuma sonda antes da hora) não mudou.

## Não coberto

`executable_retimes_a_collector_without_restarting` e
`executable_applies_a_changed_config_without_restarting` falham em container
local e passam no CI; causa não investigada.

## Verificação

`cargo test --workspace`; 200 rodadas com cota de 2 CPUs.
