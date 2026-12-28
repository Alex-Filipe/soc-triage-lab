# Relatório de incidente: força bruta em SSH com login aceito

> **Exercício.** O log foi escrito à mão: não houve ataque nem servidor real, e
> nenhuma ação de contenção foi executada.
> A linha do tempo e as evidências foram geradas por `tools/triage.py`.

| Campo | Valor |
|---|---|
| Estado | Análise concluída (exercício) |
| Analista | Alex Filipe |
| Fonte | `auth.log` |
| Horários em | hora local do servidor (o log não informa o fuso) |

## 1. Resumo executivo

Na madrugada de 27/12, alguém pela internet testou vários nomes de usuário e senhas no
servidor `web01`, em ritmo de programa, e muito provavelmente conseguiu entrar em uma das
contas às 03:13. Ainda não se sabe o que foi feito depois, porque o registro termina logo
em seguida.

O risco é o invasor roubar dados, instalar programas maliciosos ou deixar um acesso
escondido e esperar até surgir algo que lhe interesse.

É preciso isolar o servidor agora, trocar a senha da conta e verificar o que foi feito
nele. Para não se repetir, o acesso deve exigir chave em vez de senha e funcionar só pela
conexão privada da empresa (VPN).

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

### Investigação no Wazuh

O log também foi enviado ao SIEM do laboratório e investigado no painel, em três buscas:

| Busca | O que mostrou |
|---|---|
| `rule.level >= 10` | 2 alertas entre 21 eventos: força bruta (nível 10) e login aceito depois dela (nível 12) |
| `data.srcip: "203.0.113.37"` | 15 eventos do mesmo IP: 14 falhas em 8 contas e o login em `deploy` |
| `rule.id: (5715 or 100102)` | Os dois logins aceitos de `deploy`, comparados abaixo |

| Login de `deploy` | Dono da conta | Atacante |
|---|---|---|
| Origem | `10.0.5.12`, rede interna | `203.0.113.37`, internet |
| Hora no log | 02:14:06 | 03:13:09 |
| Falhas antes, do mesmo IP | Nenhuma | 14 |
| Nível do alerta | 3 | 12 |

Os dois alertas graves vêm de regras criadas para este laboratório. Com as regras de fábrica,
os dois logins aparecem iguais, no nível 3 (ver [`wazuh/`](../../wazuh/README.md)).

## 4. Veredito

**É muito provável que o atacante tenha entrado na conta `deploy`.**

A explicação inocente seria o dono da conta ter esquecido a senha e acertado depois
de alguns erros. Três fatos não combinam com ela:

| Fato no log | O que indica | Força |
|---|---|---|
| O mesmo IP tentou `admin`, `test`, `oracle`, `postgres`, `ubuntu` e `git`, contas que não existem no servidor | O dono da conta sabe o próprio usuário | Alta |
| 14 falhas em 76 s, sempre com 5 ou 6 s de intervalo | Ritmo de programa, não de pessoa | Boa |
| O login anterior de `deploy` veio de `10.0.5.12`, da rede interna; este veio da internet | Origem fora do comum, com base em um único login anterior | Média |

O login foi aceito 8 s após a última falha, a partir do mesmo IP. O log não prova quem
estava no teclado: a confirmação depende de perguntar ao dono da conta.

**O que o log não mostra.** Ele termina 73 s depois do acesso e não registra o que foi
feito na sessão. Não haver registro não significa que nada aconteceu. Falta verificar:

- chaves cadastradas em `~/.ssh/authorized_keys`;
- troca de senha da conta;
- programas novos, processos e tarefas agendadas (`cron`);
- histórico de comandos e conexões de saída desde as 03:13:09.

## 5. Contenção e resposta

Ações recomendadas, em ordem:

1. **Avisar o responsável e isolar o `web01` da rede, sem desligar.** O atacante perde o
   acesso, e as provas em memória e em disco ficam preservadas. Bloquear só o IP não
   basta, porque ele pode voltar por outro. Isolar interrompe o serviço, então a decisão
   é do responsável ou do procedimento.
2. **Preservar as provas:** copiar os logs e registrar processos e conexões ativas.
3. **Cortar a credencial:** trocar a senha de `deploy`, inclusive onde ela se repete, e
   remover chaves SSH desconhecidas. Trocar a senha não derruba uma sessão já aberta nem
   invalida uma chave cadastrada; por isso vem depois do isolamento.
4. **Investigar** o que foi feito desde as 03:13:09, seguindo a lista do veredito.
5. **Limpar ou reinstalar** o servidor e só então devolvê-lo à rede. Apagar um programa
   suspeito antes disso destruiria a prova.

## 6. Melhoria da detecção

1. **Aceitar só chave SSH**, com `PasswordAuthentication no` e
   `KbdInteractiveAuthentication no`. Sem senha para adivinhar, a força bruta deixa de
   funcionar. As chaves precisam de senha própria, porque podem ser roubadas.
2. **Restringir o SSH à VPN**, para o serviço não ficar exposto à internet.
3. **Bloquear o IP automaticamente** após 5 falhas em 15 minutos. Neste caso, o limiar
   foi atingido às 03:12:07, 62 s antes do acesso.
4. **Criar um alerta para login aceito depois de força bruta.** É o evento mais grave do
   caso, e as regras de fábrica do Wazuh não o acusaram, porque contam em separado as
   falhas de contas que existem e que não existem (7 de cada). As
   [regras locais](../../wazuh/config/local_rules.xml) somam as duas.
