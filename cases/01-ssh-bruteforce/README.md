# Caso 01: força bruta em SSH com login aceito

## Cenário

O servidor Linux `web01` recebe, de madrugada, uma sequência de tentativas de
login SSH vindas de um único IP externo. Depois de 14 falhas em 76 segundos, um
login da conta `deploy` é aceito a partir do mesmo IP. O analista precisa decidir
se houve comprometimento e o que fazer.

- **Técnicas MITRE ATT&CK:** T1110.001 (Password Guessing) e T1078 (Valid Accounts).
- **Dados:** [`sample_logs/auth.log`](sample_logs/auth.log), escrito à mão para o
  exercício. Os endereços são de faixas de documentação (RFC 5737) e privadas
  (RFC 1918).

## Triagem

Na raiz do repositório:

```bash
python tools/triage.py cases/01-ssh-bruteforce/sample_logs/auth.log --year 2026
```

O `--format markdown` gera o rascunho do relatório, só com os fatos do log.

## Estado

| Etapa | Situação |
|---|---|
| Triagem com o script | Feita |
| Análise e relatório | Feitos, em [`report.md`](report.md) |
| Detecção no Wazuh | Feita. As regras nativas não acusaram a invasão; as [locais](../../wazuh/README.md#o-que-o-laboratório-descobriu) acusam |
