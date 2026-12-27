# Wazuh: SIEM do laboratório

Wazuh 4.14.12 em contêineres (manager, indexer e dashboard), a partir do
[single-node oficial](https://github.com/wazuh/wazuh-docker/tree/v4.14.12/single-node).

> **Situação:** configuração escrita e checada estaticamente. O stack ainda não
> foi executado, e a regra local ainda não foi validada.

## Requisitos

Segundo a [documentação](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html):
Linux, Windows ou macOS, em AMD64 ou ARM64, com 4 núcleos, 8 GB de RAM e 50 GB de
disco para o Docker.

O indexer precisa de `vm.max_map_count=262144` no Linux que roda os contêineres.
No macOS, esse Linux é a máquina virtual do Docker:

```bash
sudo sysctl -w vm.max_map_count=262144
```

## Subir

```bash
cd wazuh
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Painel em `https://localhost:8443` (certificado autoassinado), usuário `admin`,
senha `SecretPassword`.

> As senhas são as de demonstração do projeto oficial, públicas. Por isso as portas
> só aceitam conexões da própria máquina. Troque as senhas antes de abrir o acesso.

## Regras

| ID | Nível | Dispara com | Origem |
|---|---|---|---|
| 5712 e 5763 | 10 | 8 falhas em 120 s do mesmo IP | Nativas |
| 40112 | 12 | Falhas em série e login aceito em até 240 s | Nativa |
| **100101** | 9 | 5 falhas em 15 min do mesmo IP, em conta existente | [Local](config/local_rules.xml) |

A regra local cobre a força bruta lenta, que passa por baixo das nativas. Os
limiares são os mesmos do [`tools/triage.py`](../tools/triage.py).

## O que falta validar

Na raiz do repositório, com o stack no ar:

```bash
docker compose -f wazuh/docker-compose.yml exec -T wazuh.manager \
  /var/ossec/bin/wazuh-logtest < cases/01-ssh-bruteforce/sample_logs/auth.log
```

- Se a regra 100101 carrega e dispara.
- Se ela convive com a 5763 em um ataque rápido.
- Se a 40112 dispara depois dela, quando um login é aceito.

O `wazuh-logtest` recebe todas as linhas de uma vez, então não comprova a janela de
15 minutos. Para isso é preciso um agente lendo o log em tempo real.

## Licença

`docker-compose.yml`, `generate-indexer-certs.yml` e os arquivos em `config/`, exceto
`local_rules.xml`, vêm do `wazuh/wazuh-docker` e seguem a GPLv2 ([`LICENSE`](LICENSE)).
As mudanças feitas estão descritas no início do `docker-compose.yml`.
