#!/usr/bin/env python3
"""Triagem de um e-mail suspeito de phishing (.eml).

Extrai remetente, autenticação (SPF, DKIM e DMARC), links e anexos, e aponta
sinais de phishing por regras fixas. O resultado sai como texto, JSON ou rascunho
de relatório em Markdown. A severidade é uma sugestão: quem conclui é o analista.

O e-mail é entrada não confiável, inclusive os cabeçalhos. Só vale como prova o
que foi escrito pelo servidor da própria empresa, por isso o domínio dela é
obrigatório. Nenhum link é acessado e nenhum anexo é aberto.

Com --explain, uma IA local redige a resposta para quem reportou o e-mail. Ela
recebe a severidade pronta e só as frases fixas de SIGNALS, nunca o texto do
e-mail: assim o atacante não tem como lhe dar instruções.

Limites conhecidos: nomes parecidos com o da empresa ("nuv0ra") não são
reconhecidos; links de rastreamento de newsletters podem parecer disfarçados; e as
palavras de urgência só são procuradas em português.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from email import message_from_bytes, policy
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.message import Message
from email.utils import getaddresses
from html.parser import HTMLParser
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit

import local_ai
from lab_common import TODO, code, is_external, safe

#: Sinal -> (força, frase). A frase não contém nada vindo do e-mail.
SIGNALS = {
    "remetente_imita_empresa": (
        "forte", "O remetente usa o nome da empresa, mas o endereço é de outro domínio."),
    "nome_mostra_outro_endereco": (
        "forte", "O nome do remetente mostra um endereço de e-mail diferente do real."),
    "dmarc_falhou": (
        "forte", "A verificação de autenticidade do remetente (DMARC) falhou."),
    "link_disfarcado": (
        "forte", "O texto de um link mostra um endereço, mas o clique leva a outro."),
    "link_imita_empresa": (
        "forte", "Um link usa o nome da empresa, mas leva a um site de fora dela."),
    "anexo_perigoso": (
        "forte", "Há um anexo de um tipo capaz de executar código ou abrir uma página falsa."),
    "link_incomum": (
        "médio", "Um link usa um formato incomum, que dificulta ver o destino."),
    "resposta_desviada": (
        "médio", "As respostas iriam para um endereço de outro domínio."),
    "remetente_irregular": (
        "médio", "O campo de remetente está ausente, repetido ou malformado."),
    "urgencia": (
        "fraco", "O texto pressiona com prazo ou ameaça de bloqueio."),
    "pede_dados": (
        "fraco", "O texto pede para confirmar dados, conta ou senha."),
}

RISKY_EXTENSIONS = frozenset(
    "exe scr com bat cmd ps1 vbs js jse wsf hta lnk msi jar iso img docm xlsm pptm html htm".split()
)

_URL = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_SHOWN_HOST = re.compile(r"^\s*(?:https?://)?([\w-]+(?:\.[\w-]+)+)", re.IGNORECASE)
_EMAIL = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")
_URGENCY = re.compile(
    r"\bexpira\w*|\burgente|\bimediatamente|\bem até \d+ ?(?:h|min)\w*|\búltimo aviso"
    r"|\bser[áa] (?:bloquead|suspens|cancelad|encerrad)[oa]",
    re.IGNORECASE,
)
_ASKS_DATA = re.compile(
    r"\b(?:confirm|atualiz|valid|inform|digit|verifi)\w*\s+(?:(?:os?|as?|seus?|suas?)\s+)*"
    r"(?:dados|senhas?|conta|cadastro|credenciais)\b",
    re.IGNORECASE,
)
# "from <HELO> (<nome> [<IP>]) by <servidor>", formato do Postfix. Quem envia
# escolhe o HELO, então vale o último par "(... [IP])", escrito por quem recebeu.
_RECEIVED = re.compile(
    r"^from .*\((?:[^()]*\s)?\[(?:IPv6:)?(?P<ip>[0-9A-Fa-f:.]+)\]\) by (?P<by>[^\s;]+)"
)


# ---------------------------------------------------------------------------
# Leitura do e-mail
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Link:
    url: str
    text: str
    host: str
    userinfo: str = ""

    @property
    def shown_host(self) -> str | None:
        """Endereço que o texto do link aparenta mostrar, se mostrar algum."""
        m = _SHOWN_HOST.match(self.text)
        return m[1].lower() if m else None


@dataclass(frozen=True)
class Attachment:
    name: str
    size: int
    sha256: str


@dataclass(frozen=True)
class Signal:
    key: str
    detail: str

    @property
    def strength(self) -> str:
        return SIGNALS[self.key][0]

    @property
    def phrase(self) -> str:
        return SIGNALS[self.key][1]


@dataclass
class Email:
    subject: str = ""
    date: str = ""
    senders: list[tuple[str, str]] = field(default_factory=list)
    reply_to: list[str] = field(default_factory=list)
    return_path: str = ""
    auth: dict[str, str] = field(default_factory=dict)
    origin_ip: str | None = None
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    text: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def sender_name(self) -> str:
        return self.senders[0][0] if self.senders else ""

    @property
    def sender(self) -> str:
        return self.senders[0][1] if self.senders else ""


class _HtmlReader(HTMLParser):
    """Junta o texto visível e os destinos de links e formulários."""

    _BREAKS = frozenset("p div br tr td th li h1 h2 h3 h4 table".split())

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.text: list[str] = []
        self.links: list[tuple[str, str]] = []
        self._open: tuple[str, int] | None = None
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if tag in ("style", "script"):
            self._skip += 1
        if tag in self._BREAKS:
            self.text.append("\n")
        if tag == "a":
            self._close_link()
            if href := attributes.get("href"):
                self._open = (href, len(self.text))
        elif tag == "area" and attributes.get("href"):
            self.links.append((attributes["href"], ""))
        elif tag == "form" and attributes.get("action"):
            self.links.append((attributes["action"], ""))

    def handle_endtag(self, tag):
        if tag in ("style", "script"):
            self._skip = max(0, self._skip - 1)
        elif tag == "a":
            self._close_link()

    def handle_data(self, data):
        if not self._skip:
            self.text.append(data)

    def close(self):
        super().close()
        self._close_link()

    def _close_link(self) -> None:
        if self._open:
            href, start = self._open
            self.links.append((href, " ".join("".join(self.text[start:]).split())))
            self._open = None


def belongs_to(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def _domain(address: str) -> str:
    return address.rpartition("@")[2].strip().rstrip(".").lower()


def _decode(raw: object) -> str:
    """Cabeçalho em texto. Se a codificação for inválida, devolve o original."""
    text = " ".join(str(raw or "").split())
    try:
        return str(make_header(decode_header(text)))
    except (HeaderParseError, LookupError, UnicodeError, ValueError):
        return text


def _addresses(msg: Message, name: str) -> list[tuple[str, str]]:
    # O endereço é separado antes de decodificar o nome: um nome codificado que
    # contenha "<ti@empresa>" não pode virar o endereço do remetente.
    values = [" ".join(str(v).split()) for v in msg.get_all(name, [])]
    return [(_decode(n), a.strip()) for n, a in getaddresses(values) if "@" in a]


def _read_auth(msg: Message, org: str) -> dict[str, str]:
    """SPF, DKIM e DMARC, só do servidor da empresa (o mais recente vem primeiro)."""
    for raw in msg.get_all("Authentication-Results", []):
        value = " ".join(str(raw).split())
        # Texto entre aspas e comentários podem conter algo como "; dmarc=pass".
        value = re.sub(r'"(?:\\.|[^"\\])*"', '""', value)
        value = re.sub(r"\([^()]*\)", "", value)
        server, *results = value.split(";")
        if not belongs_to(server.split(" ")[0].lower(), org):
            continue
        found: dict[str, list[str]] = {}
        for item in results:
            if m := re.match(r"\s*(spf|dkim|dmarc)\s*=\s*(\w+)", item, re.IGNORECASE):
                found.setdefault(m[1].lower(), []).append(m[2].lower())
        # Basta uma assinatura DKIM válida; nos demais, um resultado ruim prevalece.
        return {
            method: "pass"
            if (any if method == "dkim" else all)(v == "pass" for v in values)
            else next(v for v in values if v != "pass")
            for method, values in found.items()
        }
    return {}


def _read_origin(msg: Message, org: str) -> str | None:
    """IP que entregou o e-mail ao servidor da empresa.

    Cada servidor escreve no topo. Do primeiro cabeçalho que não é da empresa para
    baixo, tudo pode ter sido escrito por quem enviou, então a busca para ali.
    """
    for raw in msg.get_all("Received", []):
        m = _RECEIVED.match(" ".join(str(raw).split())[:2000])
        if not m or not belongs_to(m["by"].lower(), org):
            return None
        try:
            if is_external(m["ip"]):
                return str(ip_address(m["ip"]))
        except ValueError:
            return None
    return None


def _make_link(url: str, text: str) -> Link | None:
    """None se não for link de navegação (mailto, tel, âncora)."""
    # O navegador ignora quebras de linha e trata "\" como "/".
    clean = re.sub(r"[\t\r\n]", "", url).strip().replace("\\", "/")
    if clean.startswith("//"):
        clean = "https:" + clean
    scheme = clean.partition(":")[0].lower()
    if scheme in ("data", "javascript"):
        return Link(clean, text, "")
    if scheme not in ("http", "https"):
        return None
    parts = urlsplit(clean)
    return Link(clean, text, (parts.hostname or "").rstrip("."), parts.netloc.rpartition("@")[0])


def parse_email(data: bytes, org: str) -> Email:
    msg = message_from_bytes(data, policy=policy.compat32)
    mail = Email(
        subject=_decode(msg["Subject"]),
        date=_decode(msg["Date"]),
        senders=_addresses(msg, "From"),
        reply_to=[a for _, a in _addresses(msg, "Reply-To")],
        return_path=next((a for _, a in _addresses(msg, "Return-Path")), ""),
        auth=_read_auth(msg, org),
        origin_ip=_read_origin(msg, org),
    )
    if not mail.auth:
        mail.warnings.append(
            f"sem resultado de SPF/DKIM/DMARC gravado por um servidor de {org}")

    found: list[tuple[str, str]] = []
    for part in msg.walk():
        if part.get_content_type() == "message/rfc822":
            mail.warnings.append(
                "há outro e-mail anexado; salve-o e analise em separado para ver os cabeçalhos")
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True) or b""
        if name := _decode(part.get_filename()):
            mail.attachments.append(
                Attachment(name, len(payload), hashlib.sha256(payload).hexdigest()))
        if part.get_content_maintype() != "text":
            continue
        try:
            body = payload.decode(part.get_content_charset() or "utf-8", errors="replace")
        except LookupError:
            body = payload.decode("utf-8", errors="replace")
        shown: set[str] = set()
        if part.get_content_subtype() == "html":
            reader = _HtmlReader()
            reader.feed(body)
            reader.close()
            found += reader.links
            shown = {text for _, text in reader.links}
            body = "".join(reader.text)
        # O endereço mostrado como texto de um link não é um destino.
        urls = (u.rstrip(").,;:!?") for u in _URL.findall(body))
        found += [(u, "") for u in urls if u not in shown]
        mail.text += body + "\n"

    with_text = {url for url, text in found if text}
    for url, text in dict.fromkeys(found):
        if not text and url in with_text:
            continue
        try:
            link = _make_link(url, text)
        except ValueError:
            mail.warnings.append(f"link que não pôde ser lido: {url[:200]}")
            continue
        if link:
            mail.links.append(link)
    return mail


# ---------------------------------------------------------------------------
# Regras
# ---------------------------------------------------------------------------

def _uses_brand(value: str, org: str) -> bool:
    """O nome da empresa aparece como palavra ou, se for longo, dentro de uma."""
    brand = org.split(".")[0]
    words = re.split(r"[\W_]+", value.lower())
    return brand in words or (len(brand) >= 5 and any(brand in w for w in words))


def defang(url: str) -> str:
    """Desarma o link, para ninguém clicar nele a partir do relatório."""
    return re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE).replace(".", "[.]")


def find_signals(mail: Email, org: str) -> list[Signal]:
    details: dict[str, list[str]] = {}

    def add(key: str, detail: str) -> None:
        details.setdefault(key, []).append(detail)

    domain = _domain(mail.sender)
    if len(mail.senders) != 1:
        add("remetente_irregular", f"{len(mail.senders)} endereços no campo From")
    if mail.sender and not belongs_to(domain, org):
        if _uses_brand(mail.sender_name, org) or _uses_brand(domain, org):
            add("remetente_imita_empresa", f"{mail.sender_name} <{mail.sender}>")
    if (m := _EMAIL.search(mail.sender_name)) and m[1].lower() != domain:
        add("nome_mostra_outro_endereco", f"{mail.sender_name} <{mail.sender}>")
    if mail.auth.get("dmarc") == "fail":
        add("dmarc_falhou", f"dmarc=fail para {domain}")
    for address in mail.reply_to:
        other = _domain(address)
        if domain and not (belongs_to(other, domain) or belongs_to(domain, other)):
            add("resposta_desviada", address)

    for link in mail.links:
        shown = link.shown_host
        looks_like_url = re.match(r"\s*(?:https?://|www\.)", link.text, re.IGNORECASE)
        if shown and (looks_like_url or belongs_to(shown, org)):
            if not (belongs_to(link.host, shown) or belongs_to(shown, link.host)):
                add("link_disfarcado", f"mostra {defang(link.text)}, leva a {defang(link.url)}")
        if not belongs_to(link.host, org) and _uses_brand(f"{link.userinfo} {link.host}", org):
            add("link_imita_empresa", defang(link.host))
        if _is_unusual(link):
            add("link_incomum", defang(link.url))

    for item in mail.attachments:
        if item.name.rpartition(".")[2].strip().lower() in RISKY_EXTENSIONS:
            add("anexo_perigoso", item.name)
    content = f"{mail.subject}\n{mail.text}"
    for key, pattern in (("urgencia", _URGENCY), ("pede_dados", _ASKS_DATA)):
        for match in dict.fromkeys(m[0].lower() for m in pattern.finditer(content)):
            add(key, match)

    # Na ordem de SIGNALS, que vai do mais forte ao mais fraco.
    return [
        Signal(key, "; ".join(_short(d) for d in dict.fromkeys(details[key]))[:600])
        for key in SIGNALS
        if key in details
    ]


def _is_unusual(link: Link) -> bool:
    if not link.host or link.userinfo or "xn--" in link.host or not link.host.isascii():
        return True
    try:
        ip_address(link.host)
    except ValueError:
        return False
    return True


def _short(value: str) -> str:
    value = " ".join(value.split())
    return value if len(value) <= 200 else value[:200] + "..."


def verdict(signals: list[Signal]) -> tuple[str, str]:
    """Severidade sugerida e próximo passo. Um e-mail sozinho nunca é CRÍTICO:
    falta saber se alguém clicou."""
    strong = sum(s.strength == "forte" for s in signals)
    medium = sum(s.strength == "médio" for s in signals)
    if strong >= 2:
        return "ALTO", "Tratar como phishing: ver quem mais recebeu e se alguém clicou."
    if strong or medium >= 2:
        return "MÉDIO", "Conferir com o suposto remetente por outro canal."
    if signals:
        return "BAIXO", "Conferir os sinais; sozinhos, eles também aparecem em e-mails comuns."
    return "INFORMATIVO", "Nenhum sinal conhecido. Isso não garante que o e-mail seja seguro."


# ---------------------------------------------------------------------------
# IA local (opcional)
# ---------------------------------------------------------------------------

def draft_reply(signals: list[Signal], model: str) -> str:
    """Resposta para quem reportou o e-mail, redigida por uma IA local.

    Nada do que o remetente escreveu entra no pedido, só as frases de SIGNALS.
    """
    severity, _ = verdict(signals)
    facts = "\n".join(f"- {s.phrase}" for s in signals) or "- Nenhum sinal conhecido."
    reply = local_ai.chat(
        "Você ajuda o time de segurança de uma empresa. Escreva em português do Brasil, em "
        "linguagem simples, uma resposta de até 120 palavras para o colega que reportou um "
        "e-mail suspeito. Agradeça, explique os sinais encontrados e oriente a não clicar, não "
        "responder e avisar o time de segurança se já clicou ou informou a senha. Use só os "
        "fatos abaixo: não invente detalhes, links, telefones nem nomes. A severidade já foi "
        "decidida; não a altere nem diga que o e-mail é seguro.",
        f"Severidade: {severity}\nSinais encontrados:\n{facts}",
        model=model,
    )
    # O pedido não contém endereço nenhum: se a resposta trouxer um, foi inventado.
    if re.search(r"https?://|www\.|\S@\S", reply):
        raise local_ai.LocalAIError("a resposta trouxe um endereço inventado e foi descartada")
    return reply


# ---------------------------------------------------------------------------
# Saída
# ---------------------------------------------------------------------------

def _facts(mail: Email) -> list[tuple[str, str]]:
    auth = ", ".join(f"{m.upper()} {mail.auth[m]}" for m in ("spf", "dkim", "dmarc")
                     if m in mail.auth)
    return [
        ("Assunto", mail.subject),
        ("Data informada", mail.date),
        ("Remetente", f"{mail.sender_name} <{mail.sender}>".strip()),
        ("Responder para", ", ".join(mail.reply_to)),
        ("Return-Path", mail.return_path),
        ("IP de origem", mail.origin_ip or ""),
        ("Autenticação", auth),
    ]


def to_dict(mail: Email, signals: list[Signal], reply: str | None) -> dict:
    severity, next_step = verdict(signals)
    return {
        "severity": severity,
        "next_step": next_step,
        "signals": [
            {"key": s.key, "strength": s.strength, "phrase": s.phrase, "detail": s.detail}
            for s in signals
        ],
        "subject": mail.subject,
        "date": mail.date,
        "from": {"name": mail.sender_name, "address": mail.sender},
        "reply_to": mail.reply_to,
        "return_path": mail.return_path,
        "origin_ip": mail.origin_ip,
        "authentication": mail.auth,
        "links": [{"url": x.url, "text": x.text, "host": x.host} for x in mail.links],
        "attachments": [vars(a) for a in mail.attachments],
        "warnings": mail.warnings,
        "ai_reply_draft": reply,
    }


def render_text(mail: Email, signals: list[Signal], reply: str | None) -> str:
    severity, next_step = verdict(signals)
    lines = [f"[{severity}] {safe(_short(mail.subject)) or '(sem assunto)'}"]
    lines += [f"  {label}: {safe(_short(value)) or '-'}" for label, value in _facts(mail)[2:]]
    lines += ["", f"Sinais: {len(signals)}"]
    for s in signals:
        lines += [f"  ({s.strength}) {s.phrase}", f"      {safe(s.detail)}"]
    if mail.links:
        lines += ["", "Links (desarmados):"]
        lines += [f"  {safe(_short(defang(x.url)))}" for x in mail.links]
    if mail.attachments:
        lines += ["", "Anexos:"]
        lines += [f"  {safe(a.name)} ({a.size} bytes, SHA-256 {a.sha256})"
                  for a in mail.attachments]
    lines += ["", f"Próximo passo: {next_step}"]
    if reply:
        lines += ["", "Rascunho de resposta, escrito por IA local (revise antes de enviar):", "",
                  "\n".join(safe(line) for line in reply.splitlines())]
    return "\n".join(lines)


def render_markdown(mail: Email, signals: list[Signal], source: str) -> str:
    """Rascunho de relatório: só fatos do e-mail. A análise fica em aberto."""
    def cell(value: str) -> str:
        return code(_short(value)) if value else "-"

    out = [
        "# Relatório de incidente (rascunho)",
        "",
        "> **Rascunho gerado por `tools/phishing.py`.** Contém só fatos extraídos do e-mail.",
        "> As partes marcadas como \"a escrever\" dependem do analista.",
        "",
        "| Campo | Valor |",
        "|---|---|",
        "| Estado | Em análise |",
        "| Analista | |",
        f"| Fonte | {code(source)} |",
        f"| Severidade sugerida | {verdict(signals)[0]} |",
        "",
        "## 1. Resumo executivo",
        "",
        TODO,
        "",
        "## 2. Dados do e-mail",
        "",
        "| Campo | Valor |",
        "|---|---|",
        *(f"| {label} | {cell(value)} |" for label, value in _facts(mail)),
        "",
        "Links, desarmados para ninguém clicar:",
        "",
        "| Texto mostrado | Destino real |",
        "|---|---|",
        *(f"| {cell(defang(x.text))} | {cell(defang(x.url))} |" for x in mail.links),
    ]
    if mail.attachments:
        out += ["", "| Anexo | Tamanho | SHA-256 |", "|---|---|---|"]
        out += [f"| {cell(a.name)} | {a.size} bytes | `{a.sha256}` |" for a in mail.attachments]
    out += ["", "## 3. Sinais encontrados", "", "| Sinal | Força | Detalhe |", "|---|---|---|"]
    out += [f"| {s.phrase} | {s.strength} | {code(s.detail)} |" for s in signals]
    for title in ("4. Veredito", "5. Contenção e resposta", "6. Melhoria da detecção"):
        out += ["", f"## {title}", "", TODO]
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Linha de comando
# ---------------------------------------------------------------------------

def _org_domain(value: str) -> str:
    domain = value.strip().strip(".").lower()
    if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", domain):
        raise argparse.ArgumentTypeError("informe um domínio, como empresa.com.br")
    return domain


def _warn(message: str) -> None:
    print(f"aviso: {safe(message)}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Triagem de e-mail suspeito de phishing (.eml).")
    p.add_argument("emlfile", type=Path, help="e-mail a analisar, salvo como .eml")
    p.add_argument("--org-domain", type=_org_domain, required=True,
                   help="domínio de e-mail da empresa, ex.: nuvora.example")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--explain", action="store_true",
                   help="redigir a resposta a quem reportou, com IA local (Ollama)")
    p.add_argument("--model", default=local_ai.DEFAULT_MODEL,
                   help="modelo do Ollama (padrão: %(default)s)")
    args = p.parse_args(argv)

    try:
        data = args.emlfile.read_bytes()
    except OSError as exc:
        print(f"erro: não foi possível ler o e-mail: {exc}", file=sys.stderr)
        return 2
    headers = message_from_bytes(data, policy=policy.compat32)
    if not any(headers[name] for name in ("From", "Received", "Subject")):
        print("erro: o arquivo não parece ser um e-mail (.eml).", file=sys.stderr)
        return 1

    mail = parse_email(data, args.org_domain)
    for warning in mail.warnings:
        _warn(warning)
    signals = find_signals(mail, args.org_domain)

    reply = None
    if args.explain and args.format == "markdown":
        _warn("--explain ignorado: o relatório contém só fatos do e-mail.")
    elif args.explain:
        try:
            reply = draft_reply(signals, args.model)
        except local_ai.LocalAIError as exc:
            _warn(f"sem rascunho da IA: {exc}")

    if args.format == "json":
        print(json.dumps(to_dict(mail, signals, reply), ensure_ascii=False, indent=2))
    elif args.format == "markdown":
        print(render_markdown(mail, signals, args.emlfile.name))
    else:
        print(render_text(mail, signals, reply))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
