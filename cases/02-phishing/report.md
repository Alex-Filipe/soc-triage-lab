# Relatório de incidente (rascunho)

> **Exercício.** O e-mail foi escrito à mão: não houve ataque nem empresa real.
>
> **Rascunho gerado por `tools/phishing.py`.** Contém só fatos extraídos do e-mail.
> As partes marcadas como "a escrever" dependem do analista.

| Campo | Valor |
|---|---|
| Estado | Em análise |
| Analista | |
| Fonte | `suspeito.eml` |
| Severidade sugerida | ALTO |

## 1. Resumo executivo

_A escrever pelo analista._

## 2. Dados do e-mail

| Campo | Valor |
|---|---|
| Assunto | `Sua senha expira hoje` |
| Data informada | `Mon, 28 Dec 2026 09:12:40 -0300` |
| Remetente | `Suporte de TI Nuvora <aviso@nuvora-acesso.example>` |
| Responder para | `suporte-nuvora@correio.example` |
| Return-Path | `aviso@nuvora-acesso.example` |
| IP de origem | `203.0.113.80` |
| Autenticação | `SPF pass, DKIM pass, DMARC pass` |

Links, desarmados para ninguém clicar:

| Texto mostrado | Destino real |
|---|---|
| `hxxps://portal[.]nuvora[.]example/senha` | `hxxps://portal[.]nuvora[.]example[.]verifica-conta[.]example/senha` |

## 3. Sinais encontrados

| Sinal | Força | Detalhe |
|---|---|---|
| O remetente usa o nome da empresa, mas o endereço é de outro domínio. | forte | `Suporte de TI Nuvora <aviso@nuvora-acesso.example>` |
| O texto de um link mostra um endereço, mas o clique leva a outro. | forte | `mostra hxxps://portal[.]nuvora[.]example/senha, leva a hxxps://portal[.]nuvora[.]example[.]verifica-conta[.]example/senha` |
| Um link usa o nome da empresa, mas leva a um site de fora dela. | forte | `portal[.]nuvora[.]example[.]verifica-conta[.]example` |
| As respostas iriam para um endereço de outro domínio. | médio | `suporte-nuvora@correio.example` |
| O texto pressiona com prazo ou ameaça de bloqueio. | fraco | `expira; em até 2 horas` |
| O texto pede para confirmar dados, conta ou senha. | fraco | `confirme seus dados` |

## 4. Veredito

_A escrever pelo analista._

## 5. Contenção e resposta

_A escrever pelo analista._

## 6. Melhoria da detecção

_A escrever pelo analista._
