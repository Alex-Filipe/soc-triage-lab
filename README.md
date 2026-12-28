# SOC Triage Lab

Laboratório para praticar o trabalho de um analista de SOC: triagem de alertas,
investigação e documentação de incidentes, com um SIEM em contêiner e automação
em Python.

> Os dados são de exercício. O log do caso 01 e os e-mails do caso 02 foram escritos
> à mão, com endereços e domínios reservados para documentação.

## Situação

| Parte | Situação |
|---|---|
| [`tools/triage.py`](tools/triage.py): triagem de logins SSH | Pronto, com testes |
| [`tools/phishing.py`](tools/phishing.py): triagem de e-mails suspeitos | Pronto, com testes |
| [Caso 01](cases/01-ssh-bruteforce/): força bruta em SSH com login aceito | Concluído, com [relatório](cases/01-ssh-bruteforce/report.md) |
| [Caso 02](cases/02-phishing/): phishing que passa em SPF, DKIM e DMARC | Concluído, com [relatório](cases/02-phishing/report.md) e teste com IA |
| [`wazuh/`](wazuh/): SIEM com regras próprias | Executado e testado; as regras acusam o caso 01, que as nativas não viram |
| Casos 03 e 04: Windows e AWS | Planejados no [roadmap](docs/roadmap.md) |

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

## Triagem de e-mails suspeitos

```bash
python tools/phishing.py cases/02-phishing/samples/suspeito.eml --org-domain nuvora.example
```

O script lê um `.eml`, sem acessar links nem abrir anexos, e aponta sinais como
remetente que imita a empresa, link cujo texto mostra outro endereço, DMARC reprovado
e anexo perigoso.

| Severidade | Quando |
|---|---|
| ALTO | 2 ou mais sinais fortes |
| MÉDIO | 1 sinal forte ou 2 médios |
| BAIXO | Só sinais que também aparecem em e-mails comuns |
| INFORMATIVO | Nenhum sinal conhecido, o que não garante que o e-mail seja seguro |

- Os links saem desarmados (`hxxps://site[.]example`), para ninguém clicar neles.
- SPF, DKIM e DMARC só valem se gravados por um servidor da própria empresa.
- `--explain` usa uma IA local para redigir a resposta a quem reportou. Ela não lê o
  e-mail nem decide a severidade, porque um texto escondido na mensagem conseguiu
  enganá-la ([teste no caso 02](cases/02-phishing/README.md#uma-ia-pode-decidir-se-o-e-mail-é-phishing)).

## Testes

```bash
pytest -q
ruff check tools tests
```

## Estrutura

```
cases/      casos: cenário, dados e relatório
tools/      automação de triagem
wazuh/      SIEM em Docker e regras locais
reports/    modelo de relatório de incidente
tests/      testes dos scripts e checagens da configuração do Wazuh
docs/       roadmap
```

## Licença

[MIT](LICENSE), exceto os arquivos do Wazuh em `wazuh/`, que seguem a
[GPLv2](wazuh/LICENSE).
