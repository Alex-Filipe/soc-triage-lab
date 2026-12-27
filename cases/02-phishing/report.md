# Relatório de incidente: phishing em nome do suporte de TI

> **Exercício.** O e-mail foi escrito à mão: não houve ataque nem empresa real, e nenhuma
> ação de resposta foi executada.
> Os dados do e-mail e os sinais foram extraídos por `tools/phishing.py`.

| Campo | Valor |
|---|---|
| Estado | Análise concluída (exercício) |
| Analista | Alex Filipe |
| Fonte | `suspeito.eml` |
| Severidade sugerida | ALTO |

## 1. Resumo executivo

O setor financeiro recebeu um e-mail falso, em nome do suporte de TI, dizendo que a senha
expira hoje. É um golpe (*phishing*): o endereço de quem enviou só imita o da empresa, e o
link mostra o nosso portal, mas leva a um site de fora, provavelmente para roubar a senha.
Ainda não sabemos se outras pessoas receberam nem se alguém clicou.

Se alguém digitou a senha, o golpista pode entrar na conta, ler os e-mails, se passar pela
pessoa e deixar uma regra que lhe envia cópia de toda mensagem nova.

É preciso retirar esse e-mail das caixas e perguntar a quem recebeu se clicou ou informou a
senha. Nesses casos, devemos trocar a senha, encerrar os acessos abertos e apagar qualquer
regra de cópia. Para não se repetir, o acesso deve exigir uma segunda confirmação além da
senha.

## 2. Dados do e-mail

| Campo | Valor |
|---|---|
| Assunto | `Sua senha expira hoje` |
| Data informada | `Wed, 23 Dec 2026 09:12:40 -0300` |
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

**É phishing, com alta confiança.** O link mostra o portal da Nuvora e leva a um site que o
imita, e o remetente usa um domínio parecido com o da empresa.

A explicação inocente seria a TI ter contratado uma empresa de fora para avisar sobre
senhas. Isso justificaria um domínio diferente, mas não estes fatos:

| Fato no e-mail | Por que não combina | Força |
|---|---|---|
| O link mostra `portal.nuvora.example`, mas leva a `verifica-conta[.]example` | Quem é honesto não mostra um endereço e leva a outro que imita o da empresa | Forte |
| O remetente é de `nuvora-acesso[.]example` | Um fornecedor usaria o próprio nome, e não um parecido com o do cliente | Forte |
| As respostas vão para `correio[.]example` | É um terceiro domínio, sem relação com a TI nem com o remetente | Média |
| Pede para confirmar dados por um link | A troca de senha se faz no portal de sempre | Fraca sozinha |
| Dá prazo de 2 horas | A pressa leva a agir sem conferir, mas e-mails legítimos também têm prazo | Fraca sozinha |

**SPF, DKIM e DMARC aprovados não mudam a conclusão.** Eles provam que a mensagem saiu de
`nuvora-acesso[.]example`, não que esse domínio é da Nuvora nem que a intenção é boa. Quem
registra um domínio parecido consegue configurar os três corretamente.

**Como ler o endereço do link.** O dono de um domínio está no final, e não no começo. Em
`portal.nuvora.example.verifica-conta[.]example`, o dono é `verifica-conta[.]example`; o que
vem antes ele escreve como quiser.

**O que o e-mail não mostra:**

- quem mais recebeu a mensagem;
- se alguém clicou no link;
- se alguém informou a senha.

## 5. Contenção e resposta

Ações recomendadas, em ordem. Se alguém já avisou que digitou a senha, o passo 3 vem antes
de todos.

1. **Impedir novas vítimas:** guardar uma cópia do e-mail original, retirá-lo das outras
   caixas e bloquear `nuvora-acesso[.]example`, `verifica-conta[.]example` e o endereço usado
   no campo de resposta.
2. **Descobrir quem foi afetado:** ver nos registros quem recebeu e quem acessou o site, e
   perguntar às pessoas, sem culpá-las. Quem tem medo de bronca não avisa.
3. **Cortar o acesso de quem informou a senha:** trocar a senha direto no sistema da empresa
   e encerrar as sessões abertas. Isolar o computador não basta, porque o golpista usa a
   senha a partir do computador dele.
4. **Verificar se a conta foi usada:** comparar hora, IP e computador dos logins com o
   normal da pessoa e confirmar com ela os que fugirem do padrão.
5. **Remover o que ficou para trás:** regras de encaminhamento e outros acessos que a pessoa
   não criou. Uma regra continua enviando cópias mesmo depois da troca de senha.
6. **Medir o estrago:** ver o que foi lido ou enviado pela conta.

Se a pessoa também baixou ou abriu um arquivo, isolar o computador dela.

## 6. Melhoria da detecção

1. **Exigir uma segunda confirmação no login (MFA)**, para a senha sozinha não bastar. Um
   código também pode ser pedido pelo site falso e usado na hora; por isso, a melhor opção é
   a chave de acesso (*passkey* ou chave física), que não funciona em outro domínio.
2. **Bloquear o encaminhamento automático** para fora da empresa e gerar alerta quando
   alguém criar uma regra dessas.
3. **Marcar e-mails externos** e alertar quando o remetente usar o nome da empresa em outro
   domínio, como faz o `tools/phishing.py`.
4. **Facilitar o aviso:** um botão para reportar e treinamento curto sobre como ler o final
   do endereço.
