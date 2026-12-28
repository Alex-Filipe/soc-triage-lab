# Wazuh: SIEM do laboratório

Wazuh 4.14.12 em contêineres (manager, indexer e dashboard), a partir do
[single-node oficial](https://github.com/wazuh/wazuh-docker/tree/v4.14.12/single-node).

> **Situação:** executado em 27/12/2026 num MacBook M4 com Colima. As regras locais
> foram testadas com o log do caso 01 e mais nove cenários.

## O que o laboratório descobriu

O caso 01 tem 14 falhas de senha e um login aceito em 84 segundos. Com as regras
nativas, **nenhum alerta passou do nível 5**, e o login do invasor apareceu igual ao
do dono da conta, no nível 3. Os motivos:

| Regra nativa | O que pede | Por que não disparou |
|---|---|---|
| 5712 | 8 falhas em 120 s em contas que não existem | Foram 7 |
| 5763 | 8 falhas em 120 s em contas que existem | Foram 7 |
| 40111 | 12 falhas em 160 s de qualquer tipo | Conta por grupo, e o Wazuh não põe na contagem por grupo um evento que já entra na contagem de outra regra ([código](https://github.com/wazuh/wazuh/blob/v4.14.12/src/analysisd/analysisd.c#L2239-L2251)) |
| 40112 | Login aceito depois de uma das regras de força bruta | Nenhuma delas disparou |

As regras locais, em [`local_rules.xml`](config/local_rules.xml), cobrem isso:

| ID | Nível | Dispara com |
|---|---|---|
| 100100 | 5 | Qualquer falha de senha, em conta existente ou não |
| **100101** | 10 | 5 falhas em 15 min do mesmo IP |
| **100102** | 12 | Login aceito de um IP que disparou a 100101 nos últimos 15 min |

Os limiares são os mesmos do [`tools/triage.py`](../tools/triage.py). A 100100 toma o
lugar da 5710 e da 5760 nos alertas, então a 5712 e a 5763 deixam de disparar: a
100101 cobre os casos delas, com limiar menor.

## Requisitos

| Recurso | Usado neste laboratório | Pedido pela [documentação](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html) |
|---|---|---|
| Memória | 2,5 GB em uso, com 8 GB reservados | 8 GB |
| Disco | 8 GB, com limite de 20 GB | 50 GB |

A diferença no disco vem da detecção de vulnerabilidades, que está **desligada** aqui:
ela baixa uma base de mais de 11 GB, e o laboratório só analisa logs.

## Ligar no macOS

Com o [Homebrew](https://brew.sh):

```bash
brew install colima docker docker-compose
```

Para o Docker achar o Compose, o `~/.docker/config.json` precisa de:

```json
{ "cliPluginsExtraDirs": ["/opt/homebrew/lib/docker/cli-plugins"] }
```

Na pasta `wazuh/`, só na primeira vez, crie a máquina e os certificados. O gerador
não consegue criar o `root-ca-manager.pem` no macOS, por isso a cópia:

```bash
colima start --cpus 4 --memory 8 --disk 20 --root-disk 10 --mount "$PWD:w" --ssh-config=false
docker compose -f generate-indexer-certs.yml run --rm generator
chmod 700 config/wazuh_indexer_ssl_certs
cp config/wazuh_indexer_ssl_certs/root-ca.pem config/wazuh_indexer_ssl_certs/root-ca-manager.pem
docker compose up -d
```

Painel em `https://localhost:8443` (certificado autoassinado), usuário `admin`,
senha `SecretPassword`.

> As senhas são as de demonstração do projeto oficial, públicas. Por isso as portas
> só aceitam conexões da própria máquina. Troque as senhas antes de abrir o acesso.

No Linux, sem o Colima, o indexer precisa de `sudo sysctl -w vm.max_map_count=262144`.

## Usar

Na raiz do repositório:

```bash
python tools/wazuh_lab.py replay   # envia o log do caso 01, para investigar no painel
python tools/wazuh_lab.py check    # confere as regras locais em dez cenários
```

Os alertas levam a hora do envio. A hora original fica no campo `full_log`.

| Para | Comando |
|---|---|
| Desligar e liberar a memória | `colima stop` |
| Ligar de novo | `colima start` |
| Apagar tudo, inclusive os alertas | `colima delete --data` |

## Limites

- A contagem é por IP: um ataque distribuído por muitos IPs não dispara a 100101.
- Os logs são enviados por script. Não há um agente do Wazuh em outra máquina.

## Licença

`docker-compose.yml`, `generate-indexer-certs.yml` e os arquivos em `config/`, exceto
`local_rules.xml`, vêm do `wazuh/wazuh-docker` e seguem a GPLv2 ([`LICENSE`](LICENSE)).
As mudanças estão descritas no início do `docker-compose.yml` e do
`wazuh_manager.conf`.
