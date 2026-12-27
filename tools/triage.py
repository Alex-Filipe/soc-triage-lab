#!/usr/bin/env python3
"""Triagem de autenticação SSH a partir de um auth.log.

Lê o log do sshd, agrupa as tentativas por IP de origem e aponta:

- força bruta: muitas falhas do mesmo IP dentro de uma janela de tempo;
- possível comprometimento: login aceito de um IP que já fez força bruta.

O resultado sai como texto, JSON ou rascunho de relatório em Markdown. A
severidade é uma sugestão calculada por regras fixas: quem conclui é o analista.

O log é entrada não confiável. Quem tenta o login escolhe o nome de usuário, e
esse nome vai parar no log, então ele não pode mudar o IP extraído nem a
formatação da saída.

Limites conhecidos: a análise é por IP, então um ataque distribuído por muitos
IPs aparece como falhas isoladas; e tentativas mais espaçadas que a janela não
contam como força bruta.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path

#: 5 falhas do mesmo IP em 15 min. A janela longa pega também a força bruta
#: lenta, que passa por baixo da regra nativa do Wazuh (8 falhas em 120 s).
MIN_FAILURES = 5
WINDOW_SECONDS = 900

#: Abaixo do limiar, a partir de quantas falhas um login aceito merece conferência.
SUSPECT_FAILURES = 3

SEVERITIES = ("CRÍTICO", "ALTO", "MÉDIO", "BAIXO", "INFORMATIVO")
NEEDS_ATTENTION = SEVERITIES[:3]

# O que não está aqui é "externo". As faixas de documentação (RFC 5737), usadas
# nos logs de exemplo, contam como externas: representam IPs da internet.
_INTERNAL_NETS = [
    ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
]

# Data no formato syslog tradicional ("Dec 27 03:11:45") ou ISO 8601, padrão do
# rsyslog no Debian 12. O processo é "sshd" ou, no OpenSSH 9.8+, "sshd-session".
_LINE = re.compile(
    r"^(?:(?P<syslog>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})|(?P<iso>\d{4}-\d{2}-\d{2}T\S+))"
    r"\s+(?P<host>\S+)\s+sshd(?:-session|-auth)?(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
# rsyslog com redução de repetidas (padrão no Ubuntu).
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ ?(?P<msg>.*)\]$")
# O usuário (".*") é escolhido por quem ataca e pode conter "from 10.0.0.1 port
# 22". Por ser guloso e a expressão terminar em "$", vale sempre o último "from",
# que é o escrito pelo sshd.
_FAILED = re.compile(
    r"^Failed (?:password|keyboard-interactive(?:/\S+)?) for (?P<invalid>invalid user )?"
    r"(?P<user>.*) from (?P<srcip>\S+) port (?P<port>\d+)(?: ssh\d)?$"
)
# Um login aceito é sempre de conta existente, sem espaço no nome.
_ACCEPTED = re.compile(
    r"^Accepted \S+ for (?P<user>\S+) from (?P<srcip>\S+) port (?P<port>\d+)(?: ssh\d)?(?:: .*)?$"
)
# Linhas que deveriam virar evento. Se não viram, o usuário é avisado.
_LOOKS_LIKE_AUTH = re.compile(
    r"\bsshd\b.*\b(?:Failed (?:password|keyboard-interactive\S*)|Accepted \S+) for "
)


# ---------------------------------------------------------------------------
# Leitura do log
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AuthEvent:
    ts: datetime
    host: str
    accepted: bool
    user: str
    srcip: str
    port: int
    invalid_user: bool
    raw: str
    count: int = 1  # maior que 1 em "message repeated N times"


@dataclass
class ParsedLog:
    events: list[AuthEvent] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)
    formats: set[str] = field(default_factory=set)

    @property
    def timezone(self) -> str:
        if self.formats == {"iso"}:
            return "UTC"
        return "hora local do servidor (o log não informa o fuso)"


def _timestamp(m: re.Match[str], year: int, prev: datetime | None) -> datetime:
    """Data da linha, sem fuso. ISO é convertido para UTC. Pode lançar ValueError."""
    if m["iso"]:
        ts = datetime.fromisoformat(m["iso"])
        return ts.astimezone(UTC).replace(tzinfo=None) if ts.tzinfo else ts
    # O formato syslog não traz o ano: ele vem da linha anterior, com ajuste na
    # virada de dezembro para janeiro (e na volta, se houver linha fora de ordem).
    current = prev.year if prev else year
    ts = datetime.strptime(f"{current} {m['syslog']}", "%Y %b %d %H:%M:%S")
    if prev and ts < prev - timedelta(days=300):
        return ts.replace(year=current + 1)
    if prev and ts > prev + timedelta(days=300):
        return ts.replace(year=current - 1)
    return ts


def _parse(text: str, year: int) -> ParsedLog:
    log = ParsedLog()
    prev: datetime | None = None
    for raw in text.split("\n"):
        line = raw.strip()
        event = None
        if m := _LINE.match(line):
            msg, count = m["msg"], 1
            if r := _REPEATED.match(msg):
                msg, count = r["msg"], int(r["n"])
            failed = _FAILED.match(msg)
            if o := failed or _ACCEPTED.match(msg):
                try:
                    ts = _timestamp(m, year, prev)
                    ip_address(o["srcip"])
                except ValueError:
                    pass  # data ou IP inválido: cai em "unparsed"
                else:
                    prev = max(prev, ts) if prev else ts
                    log.formats.add("iso" if m["iso"] else "syslog")
                    event = AuthEvent(
                        ts=ts,
                        host=m["host"],
                        accepted=not failed,
                        user=o["user"],
                        srcip=o["srcip"],
                        port=int(o["port"]),
                        invalid_user=bool(failed and failed["invalid"]),
                        raw=line,
                        count=count,
                    )
        if event:
            log.events.append(event)
        elif _LOOKS_LIKE_AUTH.search(line):
            log.unparsed.append(line)
    return log


def parse_log(text: str, year: int | None = None, now: datetime | None = None) -> ParsedLog:
    """Extrai as tentativas de login.

    Sem `year`, usa o ano corrente, ou o anterior se isso puser o log no futuro
    (o caso de ler em janeiro um log de dezembro).
    """
    if year is not None:
        return _parse(text, year)
    now = now or datetime.now()
    log = _parse(text, now.year)
    if log.events and log.events[-1].ts > now + timedelta(days=1):
        log = _parse(text, now.year - 1)
    return log


# ---------------------------------------------------------------------------
# Análise
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Burst:
    start: datetime
    end: datetime
    failures: int


@dataclass(frozen=True)
class LoginAfterFailures:
    event: AuthEvent
    failures_before: int  # desde o login aceito anterior do mesmo IP
    last_failure: datetime


@dataclass
class SourceSummary:
    srcip: str
    failures: int = 0
    accepts: int = 0
    hosts: set[str] = field(default_factory=set)
    users_failed: set[str] = field(default_factory=set)
    invalid_users: set[str] = field(default_factory=set)
    users_accepted: set[str] = field(default_factory=set)
    first_failure: AuthEvent | None = None
    last_failure: AuthEvent | None = None
    threshold_event: AuthEvent | None = None  # falha que atingiu o limiar
    burst: Burst | None = None  # janela com mais falhas, se o limiar foi atingido
    compromise: list[LoginAfterFailures] = field(default_factory=list)
    suspect_logins: list[LoginAfterFailures] = field(default_factory=list)

    @property
    def is_external(self) -> bool:
        addr = ip_address(self.srcip)
        return not any(addr in net for net in _INTERNAL_NETS)


def _summarize(
    srcip: str, events: list[AuthEvent], min_failures: int, window: timedelta
) -> SourceSummary:
    """Percorre os eventos de um IP uma única vez, em ordem."""
    s = SourceSummary(srcip)
    recent: deque[AuthEvent] = deque()
    in_window = 0
    since_login = 0
    peak: Burst | None = None
    for e in events:
        s.hosts.add(e.host)
        if e.accepted:
            s.accepts += e.count
            s.users_accepted.add(e.user)
            if s.last_failure:
                login = LoginAfterFailures(e, since_login, s.last_failure.ts)
                if s.threshold_event:
                    s.compromise.append(login)
                elif since_login >= SUSPECT_FAILURES:
                    s.suspect_logins.append(login)
            since_login = 0
            continue

        s.failures += e.count
        since_login += e.count
        s.users_failed.add(e.user)
        if e.invalid_user:
            s.invalid_users.add(e.user)
        s.first_failure = s.first_failure or e
        s.last_failure = e

        recent.append(e)
        in_window += e.count
        while e.ts - recent[0].ts > window:
            in_window -= recent.popleft().count
        if peak is None or in_window > peak.failures:
            peak = Burst(recent[0].ts, e.ts, in_window)
        if s.threshold_event is None and in_window >= min_failures:
            s.threshold_event = e
    if s.threshold_event:
        s.burst = peak
    return s


def analyze(
    events: list[AuthEvent],
    min_failures: int = MIN_FAILURES,
    window_seconds: int = WINDOW_SECONDS,
) -> list[SourceSummary]:
    """Um resumo por IP de origem, do mais grave para o menos grave."""
    by_ip: dict[str, list[AuthEvent]] = defaultdict(list)
    for e in sorted(events, key=lambda e: e.ts):
        by_ip[e.srcip].append(e)
    window = timedelta(seconds=window_seconds)
    summaries = [_summarize(ip, evs, min_failures, window) for ip, evs in by_ip.items()]
    return sorted(summaries, key=lambda s: (SEVERITIES.index(verdict(s)[0]), -s.failures))


def verdict(s: SourceSummary) -> tuple[str, str]:
    """Severidade sugerida e próximo passo para um IP de origem."""
    if s.compromise:
        return (
            "CRÍTICO",
            "Login aceito de um IP que fez força bruta: possível comprometimento. "
            "Confirmar com o dono da conta e investigar a sessão.",
        )
    if s.burst:
        origin = (
            "Avaliar o bloqueio do IP na borda."
            if s.is_external
            else "O IP é interno: investigar a máquina de origem antes de bloquear."
        )
        return ("ALTO", f"Força bruta sem login aceito neste log. {origin}")
    if s.suspect_logins:
        return (
            "MÉDIO",
            "Algumas falhas seguidas de login aceito: erro de digitação ou senha "
            "adivinhada. Confirmar com o dono da conta.",
        )
    if s.failures:
        return ("BAIXO", "Poucas falhas, abaixo do limiar de força bruta. Monitorar.")
    return ("INFORMATIVO", "Só logins aceitos, sem falhas deste IP.")


# ---------------------------------------------------------------------------
# Reputação do IP (opcional)
# ---------------------------------------------------------------------------

def abuseipdb(ip: str, key: str, timeout: int = 10) -> dict:
    """Consulta o AbuseIPDB. Só o endereço IP é enviado ao serviço."""
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 90})
    req = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/check?{query}",
        headers={"Key": key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)["data"]
    except (OSError, ValueError, KeyError) as exc:  # a triagem segue sem a reputação
        return {"error": str(exc)}
    return {
        "abuse_confidence_score": data.get("abuseConfidenceScore"),
        "country": data.get("countryCode"),
        "isp": data.get("isp"),
        "total_reports": data.get("totalReports"),
    }


def lookup_reputation(summaries: list[SourceSummary], key: str) -> dict[str, dict]:
    """Reputação só dos IPs públicos de verdade que pedem atenção."""
    return {
        s.srcip: abuseipdb(s.srcip, key)
        for s in summaries
        if verdict(s)[0] in NEEDS_ATTENTION and ip_address(s.srcip).is_global
    }


# ---------------------------------------------------------------------------
# Saída
# ---------------------------------------------------------------------------

def _safe(value: str) -> str:
    """Neutraliza caracteres de controle (ex.: sequências de escape do terminal)."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in value)


def _code(value: str) -> str:
    """Trecho de código em Markdown que não quebra a tabela nem vira link."""
    return "`" + _safe(value).replace("`", "'").replace("|", "\\|") + "`"


def _login_dict(login: LoginAfterFailures) -> dict:
    return {
        "ts": login.event.ts.isoformat(),
        "host": login.event.host,
        "user": login.event.user,
        "failures_before": login.failures_before,
        "last_failure": login.last_failure.isoformat(),
        "raw": login.event.raw,
    }


def to_dict(log: ParsedLog, summaries: list[SourceSummary], reputation: dict[str, dict]) -> dict:
    sources = []
    for s in summaries:
        severity, next_step = verdict(s)
        entry = {
            "srcip": s.srcip,
            "is_external": s.is_external,
            "severity": severity,
            "next_step": next_step,
            "hosts": sorted(s.hosts),
            "failures": s.failures,
            "accepts": s.accepts,
            "users_failed": sorted(s.users_failed),
            "invalid_users": sorted(s.invalid_users),
            "users_accepted": sorted(s.users_accepted),
            "bruteforce": s.burst
            and {
                "start": s.burst.start.isoformat(),
                "end": s.burst.end.isoformat(),
                "failures": s.burst.failures,
            },
            "logins_after_bruteforce": [_login_dict(x) for x in s.compromise],
            "suspect_logins": [_login_dict(x) for x in s.suspect_logins],
        }
        if s.srcip in reputation:
            entry["reputation"] = reputation[s.srcip]
        sources.append(entry)
    return {
        "events": len(log.events),
        "unparsed_auth_lines": len(log.unparsed),
        "timezone": log.timezone,
        "sources": sources,
    }


def render_text(
    log: ParsedLog, summaries: list[SourceSummary], reputation: dict[str, dict]
) -> str:
    lines = [
        f"Triagem SSH: {len(log.events)} eventos, {len(summaries)} IPs de origem",
        f"Horários em: {log.timezone}",
    ]
    for s in summaries:
        severity, next_step = verdict(s)
        lines += [
            "",
            f"[{severity}] {s.srcip} ({'externo' if s.is_external else 'interno'})",
            f"  Falhas: {s.failures}   Logins aceitos: {s.accepts}",
        ]
        if s.users_failed:
            lines.append(f"  Contas com falha: {', '.join(map(_safe, sorted(s.users_failed)))}")
        if s.burst:
            lines.append(
                f"  Força bruta: {s.burst.failures} falhas entre {s.burst.start} e {s.burst.end}"
            )
        logins = s.compromise or s.suspect_logins
        lines += [
            f"  Login aceito após falhas: '{_safe(x.event.user)}' em {x.event.ts}"
            for x in logins[:3]
        ]
        if len(logins) > 3:
            lines.append(f"  ... e mais {len(logins) - 3} logins (use --format json)")
        rep = reputation.get(s.srcip)
        if rep and "error" in rep:
            lines.append(f"  Reputação: consulta falhou ({_safe(rep['error'])})")
        elif rep:
            lines.append(
                f"  Reputação: {rep['abuse_confidence_score']}/100, "
                f"{rep['total_reports']} denúncias, {rep['country']}, {_safe(str(rep['isp']))}"
            )
        lines.append(f"  Próximo passo: {next_step}")
    return "\n".join(lines)


_TODO = "_A escrever pelo analista._"


def render_markdown(log: ParsedLog, summaries: list[SourceSummary], source: str) -> str:
    """Rascunho de relatório: só fatos do log. A análise fica em aberto."""
    timeline: list[tuple[datetime, str, AuthEvent]] = []
    for s in summaries:
        if verdict(s)[0] not in NEEDS_ATTENTION:
            continue
        ip = _code(s.srcip)
        if s.first_failure:
            timeline.append((s.first_failure.ts, f"Primeira falha de {ip}", s.first_failure))
        if s.threshold_event:
            text = f"{ip} atinge o limiar de força bruta"
            timeline.append((s.threshold_event.ts, text, s.threshold_event))
        if s.last_failure:
            timeline.append((s.last_failure.ts, f"Última falha de {ip}", s.last_failure))
        for x in s.compromise or s.suspect_logins:
            text = f"Login aceito de {_code(x.event.user)}, vindo de {ip}"
            timeline.append((x.event.ts, text, x.event))
    timeline.sort(key=lambda row: row[0])

    out = [
        "# Relatório de incidente (rascunho)",
        "",
        "> **Rascunho gerado por `tools/triage.py`.** Contém só fatos extraídos do log.",
        "> As partes marcadas como \"a escrever\" dependem do analista.",
        "",
        "| Campo | Valor |",
        "|---|---|",
        "| Estado | Em análise |",
        "| Analista | |",
        f"| Fonte | {_code(source)} |",
        f"| Horários em | {log.timezone} |",
        "",
        "## 1. Resumo executivo",
        "",
        _TODO,
        "",
        "## 2. Linha do tempo",
        "",
        "| Horário | Evento |",
        "|---|---|",
        *(f"| {ts} | {text} |" for ts, text, _ in timeline),
        "",
        "## 3. Evidências",
        "",
        "| IP de origem | Origem | Falhas | Contas com falha | Logins aceitos | "
        "Severidade sugerida |",
        "|---|---|---|---|---|---|",
    ]
    for s in summaries:
        failed = ", ".join(map(_code, sorted(s.users_failed))) or "-"
        accepted = ", ".join(map(_code, sorted(s.users_accepted))) or "-"
        out.append(
            f"| {_code(s.srcip)} | {'externo' if s.is_external else 'interno'} | {s.failures} "
            f"| {failed} | {accepted} | {verdict(s)[0]} |"
        )
    out += [
        "",
        "Linhas do log citadas na linha do tempo:",
        "",
        "```text",
        *dict.fromkeys(_safe(e.raw) for _, _, e in timeline),
        "```",
    ]
    for title in ("4. Veredito", "5. Contenção e resposta", "6. Melhoria da detecção"):
        out += ["", f"## {title}", "", _TODO]
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Linha de comando
# ---------------------------------------------------------------------------

def _positive(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("deve ser maior que zero")
    return n


def _warn(message: str) -> None:
    print(f"aviso: {message}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Triagem de autenticação SSH (auth.log).")
    p.add_argument("logfile", type=Path, help="auth.log a analisar")
    p.add_argument("--format", choices=["text", "json", "markdown"], default="text")
    p.add_argument("--year", type=int, help="ano do início do log, se ele não informar")
    p.add_argument("--min-failures", type=_positive, default=MIN_FAILURES,
                   help="falhas do mesmo IP que caracterizam força bruta (padrão: %(default)s)")
    p.add_argument("--window", type=_positive, default=WINDOW_SECONDS,
                   help="janela em segundos (padrão: %(default)s)")
    p.add_argument("--enrich", action="store_true",
                   help="consultar o AbuseIPDB (requer ABUSEIPDB_API_KEY)")
    args = p.parse_args(argv)

    try:
        text = args.logfile.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"erro: não foi possível ler o log: {exc}", file=sys.stderr)
        return 2

    log = parse_log(text, args.year)
    if log.unparsed:
        _warn(
            f"{len(log.unparsed)} linha(s) de login não reconhecida(s); a análise está "
            f"incompleta. Primeira: {_safe(log.unparsed[0])}"
        )
    if len(log.formats) > 1:
        _warn("o log mistura dois formatos de data; os horários podem não ser comparáveis.")
    if not log.events:
        print("erro: nenhum login SSH reconhecido neste arquivo.", file=sys.stderr)
        return 1

    summaries = analyze(log.events, args.min_failures, args.window)
    reputation: dict[str, dict] = {}
    if args.enrich:
        if key := os.environ.get("ABUSEIPDB_API_KEY"):
            reputation = lookup_reputation(summaries, key)
        else:
            _warn("--enrich ignorado: defina ABUSEIPDB_API_KEY.")

    if args.format == "json":
        print(json.dumps(to_dict(log, summaries, reputation), ensure_ascii=False, indent=2))
    elif args.format == "markdown":
        print(render_markdown(log, summaries, args.logfile.name))
    else:
        print(render_text(log, summaries, reputation))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
