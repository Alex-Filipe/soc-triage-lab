# SOC Triage Lab

Laboratório para praticar o trabalho de um analista de SOC: triagem de alertas,
investigação e documentação de incidentes, com um SIEM em contêiner e automação
em Python.

> Os dados são de exercício. Os logs do caso 01 foram escritos à mão, com endereços
> de documentação (RFC 5737) e privados (RFC 1918).

## Situação

| Parte | Situação |
|---|---|
| [`tools/triage.py`](tools/triage.py): triagem de logins SSH | Pronto, com testes |
| [Caso 01](cases/01-ssh-bruteforce/): força bruta em SSH com login aceito | Concluído, com [relatório](cases/01-ssh-bruteforce/report.md) |
| [`wazuh/`](wazuh/): SIEM e regra para força bruta lenta | Configurado, ainda não executado |
| Casos 02 a 04: phishing, Windows e AWS | Planejados no [roadmap](docs/roadmap.md) |

## Triagem de logins SSH

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python tools/triage.py cases/01-ssh-bruteforce/sample_logs/auth.log --year 2026
```

O script lê um `auth.log`, agrupa as tentativas por IP e sugere uma severidade:

| Severidade | Quando |
|---|---|
| CRÍTICO | Login aceito de um IP que já fez força bruta |
| ALTO | Força bruta (5 falhas em 15 min) sem login aceito |
| MÉDIO | 3 ou mais falhas seguidas de login aceito, abaixo do limiar |
| BAIXO | Poucas falhas |
| INFORMATIVO | Só logins aceitos |

- `--format json` serve para integrar com outras ferramentas.
- `--format markdown` gera o rascunho do relatório, só com fatos. A conclusão fica
  para o analista.
- `--enrich` consulta a reputação dos IPs no AbuseIPDB (requer `ABUSEIPDB_API_KEY`).

O log é tratado como entrada não confiável: quem ataca escolhe o nome de usuário, e
um nome como `x from 10.0.5.12 port 22` não pode fazer o script culpar outro IP.
Linhas de login que o script não reconhece geram aviso, em vez de sumir em silêncio.

## Testes

```bash
pytest -q
ruff check tools tests
```

## Estrutura

```
cases/      casos: cenário, dados e relatório
tools/      automação de triagem
wazuh/      SIEM em Docker e regra local
reports/    modelo de relatório de incidente
tests/      testes do script e checagens da configuração do Wazuh
docs/       roadmap
```

## Licença

[MIT](LICENSE), exceto os arquivos do Wazuh em `wazuh/`, que seguem a
[GPLv2](wazuh/LICENSE).
