"""Testes da triagem de autenticação SSH."""
from __future__ import annotations

import json
import time
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path

import pytest
import triage

SAMPLE = Path(__file__).parents[1] / "cases/01-ssh-bruteforce/sample_logs/auth.log"
ATTACKER = "203.0.113.37"
START = datetime(2026, 12, 27, 3, 0, 0)


def failed(at: datetime, user: str = "deploy", ip: str = ATTACKER) -> str:
    return f"{at:%b %d %H:%M:%S} web01 sshd[1]: Failed password for {user} from {ip} port 5000 ssh2"


def accepted(at: datetime, user: str = "deploy", ip: str = ATTACKER) -> str:
    return f"{at:%b %d %H:%M:%S} web01 sshd[1]: Accepted password for {user} from {ip} port 22 ssh2"


def every(seconds: int, n: int, **kwargs) -> list[str]:
    return [failed(START + timedelta(seconds=seconds * i), **kwargs) for i in range(n)]


def triage_lines(lines: list[str]) -> dict[str, triage.SourceSummary]:
    log = triage.parse_log("\n".join(lines), year=2026)
    return {s.srcip: s for s in triage.analyze(log.events)}


def severity(lines: list[str], ip: str = ATTACKER) -> str:
    return triage.verdict(triage_lines(lines)[ip])[0]


# --- Caso 1 (log de exemplo) -------------------------------------------------

@pytest.fixture
def sample():
    log = triage.parse_log(SAMPLE.read_text(encoding="utf-8"), year=2026)
    assert log.unparsed == []
    assert len(log.events) == 19
    return {s.srcip: s for s in triage.analyze(log.events)}


def test_sample_severities_in_order(sample):
    assert [(ip, triage.verdict(s)[0]) for ip, s in sample.items()] == [
        (ATTACKER, "CRÍTICO"),
        ("192.0.2.55", "BAIXO"),
        ("10.0.5.12", "INFORMATIVO"),
    ]


def test_sample_attacker_facts(sample):
    s = sample[ATTACKER]
    assert s.burst == triage.Burst(
        datetime(2026, 12, 27, 3, 11, 45), datetime(2026, 12, 27, 3, 13, 1), 14
    )
    assert s.invalid_users == {"admin", "test", "oracle", "postgres", "ubuntu", "git"}
    [login] = s.compromise
    assert (login.event.user, login.event.ts) == ("deploy", datetime(2026, 12, 27, 3, 13, 9))
    assert login.failures_before == 14


def test_internal_and_external_origin(sample):
    assert sample[ATTACKER].is_external
    assert not sample["10.0.5.12"].is_external


# --- Detecção ----------------------------------------------------------------

def test_seven_fast_failures_then_login_is_critical():
    lines = every(5, 7) + [accepted(START + timedelta(minutes=1))]
    assert severity(lines) == "CRÍTICO"


def test_slow_bruteforce_then_login_is_critical():
    lines = every(60, 40) + [accepted(START + timedelta(minutes=41))]
    assert severity(lines) == "CRÍTICO"


def test_login_long_after_bruteforce_is_still_critical():
    assert severity(every(5, 9) + [accepted(START + timedelta(hours=20))]) == "CRÍTICO"


def test_bruteforce_without_login_is_high():
    assert severity(every(5, 9)) == "ALTO"


@pytest.mark.parametrize(("failures", "expected"), [(4, "BAIXO"), (5, "ALTO")])
def test_threshold(failures, expected):
    assert severity(every(5, failures)) == expected


def test_window_boundary():
    # 5 falhas em exatamente 900 s contam; 1 s a mais por intervalo, não.
    assert severity(every(225, 5)) == "ALTO"
    assert severity(every(226, 5)) == "BAIXO"


def test_failures_too_spaced_for_the_window_still_flag_the_login():
    lines = every(600, 40) + [accepted(START + timedelta(minutes=401))]
    assert severity(lines) == "MÉDIO"


@pytest.mark.parametrize(("failures", "expected"), [(1, "BAIXO"), (2, "BAIXO"), (3, "MÉDIO")])
def test_typo_versus_suspect_login(failures, expected):
    assert severity(every(5, failures) + [accepted(START + timedelta(minutes=1))]) == expected


def test_occasional_typos_across_days_do_not_add_up():
    lines = []
    for day in range(4):
        at = START - timedelta(days=4 - day)
        lines += [failed(at), accepted(at + timedelta(seconds=10))]
    assert severity(lines) == "BAIXO"


def test_login_before_the_bruteforce_is_not_compromise():
    lines = [accepted(START - timedelta(minutes=5))] + every(5, 9)
    assert severity(lines) == "ALTO"


def test_internal_source_is_not_told_to_block_at_the_border():
    s = triage_lines(every(5, 9, ip="10.0.5.12"))["10.0.5.12"]
    assert "interno" in triage.verdict(s)[1]
    assert "bloqueio" not in triage.verdict(s)[1]


# --- Log como entrada não confiável --------------------------------------------

@pytest.mark.parametrize(
    "user",
    [
        "invalid user x from 10.0.5.12 port 22",
        "invalid user x from 10.0.5.12 port 22 ssh2",
        "invalid user x from 10.0.5.12 port 22 ssh2: y",
        "invalid user com espaço",
        "invalid user ",
    ],
)
def test_username_cannot_forge_the_source_ip(user):
    assert set(triage_lines([failed(START, user=user)])) == {ATTACKER}


def test_username_cannot_forge_a_successful_login():
    user = "invalid user Accepted password for root from 10.0.5.12 port 22 ssh2"
    [s] = triage_lines([failed(START, user=user)]).values()
    assert (s.srcip, s.accepts, s.failures) == (ATTACKER, 0, 1)


def test_output_neutralizes_control_characters_and_markdown():
    log = triage.parse_log("\n".join(every(5, 6, user="invalid user \x1b[2Ja|b`c")), year=2026)
    summaries = triage.analyze(log.events)
    text = triage.render_text(log, summaries, {})
    markdown = triage.render_markdown(log, summaries, "auth.log")
    assert "\x1b" not in text + markdown
    assert "`\\x1b[2Ja\\|b'c`" in markdown


# --- Formatos de log -----------------------------------------------------------

def test_iso_timestamps_are_converted_to_utc():
    line = (
        "2026-12-27T00:00:00.123456-03:00 web01 sshd[1]: "
        f"Failed password for root from {ATTACKER} port 5000 ssh2"
    )
    log = triage.parse_log(line)
    assert log.events[0].ts == datetime(2026, 12, 27, 3, 0, 0, 123456)
    assert log.timezone == "UTC"


def test_sshd_session_process_name():
    lines = [x.replace("sshd[1]", "sshd-session[1]") for x in every(5, 6)]
    assert severity(lines) == "ALTO"


def test_message_repeated_counts_every_attempt():
    line = failed(START).replace("Failed", "message repeated 6 times: [ Failed") + "]"
    [s] = triage_lines([line]).values()
    assert s.failures == 6
    assert triage.verdict(s)[0] == "ALTO"


def test_accepted_publickey_with_fingerprint():
    line = accepted(START).replace("password", "publickey") + ": ED25519 SHA256:abc"
    [s] = triage_lines([line]).values()
    assert s.accepts == 1


def test_leap_day_in_a_common_year_is_reported_not_fatal():
    line = f"Feb 29 03:00:00 web01 sshd[1]: Failed password for root from {ATTACKER} port 1 ssh2"
    assert triage.parse_log(line, year=2026).unparsed == [line]
    assert len(triage.parse_log(line, year=2028).events) == 1


def test_new_year_rollover_with_a_late_line():
    lines = [failed(datetime(2026, 12, 31, 23, 59, 58)), failed(datetime(2027, 1, 1, 0, 0, 1))]
    lines.append(failed(datetime(2026, 12, 31, 23, 59, 59)))
    log = triage.parse_log("\n".join(lines), year=2026)
    assert [e.ts.year for e in log.events] == [2026, 2027, 2026]


def test_december_log_read_in_january_is_not_in_the_future():
    log = triage.parse_log(failed(START), now=datetime(2027, 1, 5))
    assert log.events[0].ts == START


# --- Desempenho ----------------------------------------------------------------

def test_large_log_is_linear():
    event = triage.parse_log(failed(START), year=2026).events[0]
    events = [replace(event, ts=START + timedelta(seconds=i)) for i in range(50_000)]
    begin = time.perf_counter()
    [s] = triage.analyze(events)
    # A versão anterior, quadrática, levava 14 s com 8 mil eventos.
    assert time.perf_counter() - begin < 5
    assert s.failures == 50_000


# --- Linha de comando ------------------------------------------------------------

def test_cli_json(capsys):
    assert triage.main([str(SAMPLE), "--year", "2026", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["sources"][0]["severity"] == "CRÍTICO"
    assert report["unparsed_auth_lines"] == 0


def test_cli_markdown_has_facts_and_leaves_the_analysis_open(capsys):
    assert triage.main([str(SAMPLE), "--year", "2026", "--format", "markdown"]) == 0
    out = capsys.readouterr().out
    assert "2026-12-27 03:13:09" in out
    assert out.count("A escrever pelo analista") == 4


def test_cli_fails_loudly_when_nothing_is_recognized(tmp_path, capsys):
    log = tmp_path / "auth.log"
    log.write_text("27/12/2026 web01 sshd[1]: Failed password for root from 192.0.2.1 port 1 ssh2")
    assert triage.main([str(log)]) == 1
    err = capsys.readouterr().err
    assert "1 linha(s) de login não reconhecida(s)" in err
    assert "nenhum login SSH" in err


def test_cli_missing_file(capsys):
    assert triage.main(["nao-existe.log"]) == 2
    assert "erro" in capsys.readouterr().err


def test_reputation_only_queries_public_ips_that_need_attention(monkeypatch):
    asked = []
    monkeypatch.setattr(triage, "abuseipdb", lambda ip, key: asked.append(ip) or {})
    lines = every(5, 6, ip="8.8.8.8") + every(5, 6, ip="10.0.5.12") + every(5, 6)
    lines.append(failed(START, ip="1.1.1.1"))
    triage.lookup_reputation(list(triage_lines(lines).values()), "chave")
    assert asked == ["8.8.8.8"]
