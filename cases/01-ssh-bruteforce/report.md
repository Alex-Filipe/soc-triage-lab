# Relatório de incidente (rascunho)

> **Rascunho gerado por `tools/triage.py`.** Contém só fatos extraídos do log.
> As partes marcadas como "a escrever" dependem do analista.
> O log foi escrito à mão para o exercício: não houve ataque nem servidor real.

| Campo | Valor |
|---|---|
| Estado | Em análise |
| Analista | |
| Fonte | `auth.log` |
| Horários em | hora local do servidor (o log não informa o fuso) |

## 1. Resumo executivo

_A escrever pelo analista._

## 2. Linha do tempo

| Horário | Evento |
|---|---|
| 2026-12-27 03:11:45 | Primeira falha de `203.0.113.37` |
| 2026-12-27 03:12:07 | `203.0.113.37` atinge o limiar de força bruta |
| 2026-12-27 03:13:01 | Última falha de `203.0.113.37` |
| 2026-12-27 03:13:09 | Login aceito de `deploy`, vindo de `203.0.113.37` |

## 3. Evidências

| IP de origem | Origem | Falhas | Contas com falha | Logins aceitos | Severidade sugerida |
|---|---|---|---|---|---|
| `203.0.113.37` | externo | 14 | `admin`, `deploy`, `git`, `oracle`, `postgres`, `root`, `test`, `ubuntu` | `deploy` | CRÍTICO |
| `192.0.2.55` | externo | 3 | `root` | - | BAIXO |
| `10.0.5.12` | interno | 0 | - | `deploy` | INFORMATIVO |

Linhas do log citadas na linha do tempo:

```text
Dec 27 03:11:45 web01 sshd[2051]: Failed password for invalid user admin from 203.0.113.37 port 51270 ssh2
Dec 27 03:12:07 web01 sshd[2059]: Failed password for invalid user postgres from 203.0.113.37 port 51299 ssh2
Dec 27 03:13:01 web01 sshd[2077]: Failed password for deploy from 203.0.113.37 port 51415 ssh2
Dec 27 03:13:09 web01 sshd[2081]: Accepted password for deploy from 203.0.113.37 port 51999 ssh2
```

## 4. Veredito

_A escrever pelo analista._

## 5. Contenção e resposta

_A escrever pelo analista._

## 6. Melhoria da detecção

_A escrever pelo analista._
