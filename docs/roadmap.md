# Roadmap

| Atividade de um SOC | Onde aparece no laboratório | Situação |
|---|---|---|
| Triagem de alertas e automação em Python | `tools/triage.py` | Pronto |
| Análise de logs Linux | Caso 01 | Triagem pronta, análise a escrever |
| Detecção em SIEM | `wazuh/` | Configurado, ainda não executado |
| Phishing | Caso 02 | Planejado |
| Análise de logs Windows | Caso 03 | Planejado |
| Segurança em nuvem (AWS) | Caso 04 | Planejado |

## Próximos passos

1. Subir o Wazuh e validar a regra 100101 (ver [`wazuh/README.md`](../wazuh/README.md)).
2. Escrever a análise do caso 01.
3. **Caso 02, phishing:** e-mail `.eml` fictício, com análise de cabeçalhos,
   SPF/DKIM/DMARC e links (T1566).
4. **Caso 03, Windows:** eventos de amostras públicas, como o
   [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES).
5. **Caso 04, AWS:** investigação nos
   [logs públicos de CloudTrail do flaws.cloud](https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/)
   (T1078.004).

## Limites conhecidos da triagem

- A análise é por IP: um ataque distribuído por muitos IPs aparece como falhas isoladas.
- Tentativas mais espaçadas que a janela de 15 minutos não contam como força
  bruta. Se terminarem em login aceito, o caso sobe para "MÉDIO".
