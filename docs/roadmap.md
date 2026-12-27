# Roadmap

| Atividade de um SOC | Onde aparece no laboratório | Situação |
|---|---|---|
| Triagem de alertas e automação em Python | `tools/triage.py` | Pronto |
| Análise de logs Linux | Caso 01 | Concluído |
| Detecção em SIEM | `wazuh/` | Configurado, ainda não executado |
| Phishing | `tools/phishing.py` e caso 02 | Triagem pronta, análise a escrever |
| Uso seguro de IA na triagem | Caso 02 | Testado com um modelo local |
| Análise de logs Windows | Caso 03 | Planejado |
| Segurança em nuvem (AWS) | Caso 04 | Planejado |

## Próximos passos

1. Subir o Wazuh e validar a regra 100101 (ver [`wazuh/README.md`](../wazuh/README.md)).
2. **Caso 02, phishing:** escrever as conclusões do
   [relatório](../cases/02-phishing/report.md).
3. **Caso 03, Windows:** eventos de amostras públicas, como o
   [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).
4. **Caso 04, AWS:** investigação nos
   [logs públicos de CloudTrail do flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/)
   (T1078.004).

## Limites conhecidos da triagem

Logins SSH:

- A análise é por IP: um ataque distribuído por muitos IPs aparece como falhas isoladas.
- Tentativas mais espaçadas que a janela de 15 minutos não contam como força
  bruta. Se terminarem em login aceito, o caso sobe para "MÉDIO".

E-mails:

- Nomes parecidos com o da empresa, como `nuv0ra`, não são reconhecidos.
- Links de rastreamento de newsletters podem parecer disfarçados.
- As palavras de urgência só são procuradas em português.
- O IP de origem só é lido em cabeçalhos no formato do Postfix.
- O servidor da empresa precisa remover resultados de SPF/DKIM/DMARC forjados em nome
  dele, como pede a RFC 8601. O script confia nessa limpeza.
