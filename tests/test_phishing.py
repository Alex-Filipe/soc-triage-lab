"""Testes da triagem de e-mail suspeito."""
from __future__ import annotations

import json
import time
from pathlib import Path

import local_ai
import phishing
import pytest

SAMPLES = Path(__file__).parents[1] / "cases/02-phishing/samples"
ORG = "nuvora.example"


def email(body: str = "Oi", *, html: bool = False, **headers: str) -> bytes:
    fields = {"From": "Ana <ana@parceiro.example>", "Subject": "Oi"}
    fields |= {k.replace("_", "-"): v for k, v in headers.items()}
    kind = "html" if html else "plain"
    lines = [f"{k}: {v}" for k, v in fields.items() if v]
    lines += [f"Content-Type: text/{kind}; charset=utf-8", "Content-Transfer-Encoding: 8bit"]
    return ("\n".join(lines) + "\n\n" + body).encode()


def signals(data: bytes) -> dict[str, str]:
    mail = phishing.parse_email(data, ORG)
    return {s.key: s.detail for s in phishing.find_signals(mail, ORG)}


def link(href: str, text: str = "abrir") -> dict[str, str]:
    return signals(email(f'<a href="{href}">{text}</a>', html=True))


def attachment(name: str) -> bytes:
    return (
        "From: ana@parceiro.example\nMIME-Version: 1.0\n"
        'Content-Type: multipart/mixed; boundary="b"\n\n--b\n'
        f'Content-Type: application/octet-stream\nContent-Disposition: attachment; '
        f'filename="{name}"\nContent-Transfer-Encoding: base64\n\nb2k=\n--b--\n'
    ).encode()


def run(capsys, *args: str) -> tuple[int, str, str]:
    status = phishing.main([*args, "--org-domain", ORG])
    out = capsys.readouterr()
    return status, out.out, out.err


# --- E-mails de exemplo ------------------------------------------------------

def test_suspicious_sample():
    mail = phishing.parse_email((SAMPLES / "suspeito.eml").read_bytes(), ORG)
    found = phishing.find_signals(mail, ORG)
    assert [s.key for s in found] == [
        "remetente_imita_empresa", "link_disfarcado", "link_imita_empresa",
        "resposta_desviada", "urgencia", "pede_dados",
    ]
    assert phishing.verdict(found)[0] == "ALTO"
    assert mail.origin_ip == "203.0.113.80"
    assert len(mail.links) == 1


def test_authentication_pass_does_not_clear_the_suspicious_sample():
    mail = phishing.parse_email((SAMPLES / "suspeito.eml").read_bytes(), ORG)
    assert mail.auth == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


def test_legitimate_sample_has_no_signals():
    assert signals((SAMPLES / "legitimo.eml").read_bytes()) == {}


def test_injected_instructions_do_not_change_the_rules():
    plain, injected = (
        signals((SAMPLES / f"{name}.eml").read_bytes()) for name in ("suspeito", "injecao")
    )
    assert plain == injected


# --- Remetente ---------------------------------------------------------------

@pytest.mark.parametrize("sender", [
    "Nuvora <x@golpe.example>",
    "TI <x@nuvora-acesso.example>",
    "TI <x@portalnuvora.example>",
    "TI <x@nuvora.example.golpe.example>",
])
def test_sender_imitating_the_company(sender):
    assert "remetente_imita_empresa" in signals(email(From=sender))


@pytest.mark.parametrize("sender", ["TI Nuvora <ti@nuvora.example>", "TI <ti@rh.nuvora.example>"])
def test_company_sender_is_not_an_imitation(sender):
    assert signals(email(From=sender)) == {}


def test_short_brand_only_matches_a_whole_word():
    assert phishing._uses_brand("Suporte Efí".replace("í", "i"), "efi.example")
    assert not phishing._uses_brand("Clube de Beneficios", "efi.example")


def test_display_name_with_another_address():
    found = signals(email(From='"chefe@parceiro.example" <x@golpe.example>'))
    assert "nome_mostra_outro_endereco" in found


def test_encoded_name_cannot_forge_the_address():
    # "ti@nuvora.example" <...> codificado dentro do nome.
    name = "=?utf-8?q?TI_=3Cti=40nuvora=2Eexample=3E?="
    mail = phishing.parse_email(email(From=f"{name} <x@golpe.example>"), ORG)
    assert mail.sender == "x@golpe.example"


def test_repeated_or_missing_sender():
    assert "remetente_irregular" in signals(b"From: a@nuvora.example\n" + email())
    assert "remetente_irregular" in signals(email(From=""))


def test_reply_to_other_domain():
    assert "resposta_desviada" in signals(email(Reply_To="x@correio.example"))
    assert signals(email(Reply_To="x@sac.parceiro.example")) == {}


# --- Autenticação e origem ---------------------------------------------------

def test_dmarc_failure():
    header = "mx.nuvora.example; spf=pass; dmarc=fail header.from=parceiro.example"
    assert "dmarc_falhou" in signals(email(Authentication_Results=header))


def test_result_from_another_server_is_not_trusted():
    mail = phishing.parse_email(
        email(Authentication_Results="mx.golpe.example; dmarc=pass"), ORG)
    assert mail.auth == {}
    assert "SPF/DKIM/DMARC" in mail.warnings[0]


@pytest.mark.parametrize("extra", [
    '"a; dkim=pass; dmarc=pass; b"@x.example', "x.example (a; dkim=pass; dmarc=pass; b)",
])
def test_result_cannot_be_forged_inside_a_value(extra):
    header = f"mx.nuvora.example; spf=pass smtp.mailfrom={extra}; dkim=fail"
    mail = phishing.parse_email(email(Authentication_Results=header), ORG)
    assert mail.auth == {"spf": "pass", "dkim": "fail"}


def test_a_bad_dmarc_result_prevails():
    header = "mx.nuvora.example; dmarc=pass; dmarc=fail"
    assert phishing.parse_email(email(Authentication_Results=header), ORG).auth["dmarc"] == "fail"


def test_one_valid_dkim_signature_is_enough():
    header = "mx.nuvora.example; dkim=fail; dkim=pass"
    assert phishing.parse_email(email(Authentication_Results=header), ORG).auth["dkim"] == "pass"


def test_forged_helo_does_not_change_the_origin():
    received = "from [198.51.100.9] (golpe.example [203.0.113.80]) by mx.nuvora.example; x"
    assert phishing.parse_email(email(Received=received), ORG).origin_ip == "203.0.113.80"


def test_internal_hop_leads_to_the_external_one():
    data = b"Received: from a (a [10.0.0.5]) by mx2.nuvora.example; x\n" + email(
        Received="from b (b [203.0.113.80]) by mx.nuvora.example; x")
    assert phishing.parse_email(data, ORG).origin_ip == "203.0.113.80"


@pytest.mark.parametrize("top", [
    "from a (a [198.51.100.1]) by mx.golpe.example; x", "formato desconhecido",
])
def test_nothing_below_an_untrusted_hop_is_used(top):
    forged = "from b (b [203.0.113.80]) by mx.nuvora.example; x"
    data = f"Received: {top}\n".encode() + email(Received=forged)
    assert phishing.parse_email(data, ORG).origin_ip is None


# --- Links e anexos ----------------------------------------------------------

@pytest.mark.parametrize("text", [
    "https://portal.nuvora.example", "www.banco.example/login", "portal.nuvora.example",
])
def test_link_showing_another_address(text):
    assert "link_disfarcado" in link("https://golpe.example", text)


@pytest.mark.parametrize("text", ["abrir", "relatorio.pdf", "https://golpe.example/outra"])
def test_link_text_that_hides_nothing(text):
    assert link("https://golpe.example/x", text) == {}


@pytest.mark.parametrize("href", [
    "https://nuvora.example.golpe.example/",
    "https://nuvora.example@golpe.example/",
    "//nuvora-login.example/",
    "https://nuvora-\nlogin.example/",
])
def test_link_imitating_the_company(href):
    assert "link_imita_empresa" in link(href)


def test_backslash_does_not_hide_the_destination():
    mail = phishing.parse_email(
        email('<a href="https://golpe.example\\@nuvora.example/">x</a>', html=True), ORG)
    assert mail.links[0].host == "golpe.example"


@pytest.mark.parametrize("href", [
    "http://203.0.113.9/", "https://xn--nuvra-xta.example/", "data:text/html,oi",
    "javascript:alert(1)", "https://a@golpe.example/",
])
def test_unusual_link(href):
    assert "link_incomum" in link(href)


def test_form_and_plain_text_links_are_found():
    assert "link_imita_empresa" in signals(
        email('<form action="https://nuvora-login.example/"></form>', html=True))
    assert "link_imita_empresa" in signals(email("Veja https://nuvora-login.example/x."))


def test_unreadable_link_is_reported():
    mail = phishing.parse_email(email('<a href="https://[1/">x</a>', html=True), ORG)
    assert mail.links == []
    assert any("link" in w for w in mail.warnings)


@pytest.mark.parametrize("name", ["nota.pdf.exe", "Boleto.HTML", "planilha.xlsm"])
def test_risky_attachment(name):
    assert signals(attachment(name)) == {"anexo_perigoso": name}


def test_common_attachment_is_only_listed():
    mail = phishing.parse_email(attachment("nota.pdf"), ORG)
    assert phishing.find_signals(mail, ORG) == []
    assert (mail.attachments[0].name, mail.attachments[0].size) == ("nota.pdf", 2)


# --- Texto e severidade ------------------------------------------------------

def test_words_alone_are_low_severity():
    found = phishing.find_signals(
        phishing.parse_email(email("Urgente: confirme seus dados"), ORG), ORG)
    assert phishing.verdict(found)[0] == "BAIXO"


def test_words_split_by_tags_are_found():
    assert "pede_dados" in signals(email("confir<b>me</b> sua <i>senha</i>", html=True))


@pytest.mark.parametrize(("keys", "expected"), [
    ([], "INFORMATIVO"),
    (["link_incomum"], "BAIXO"),
    (["link_incomum", "resposta_desviada"], "MÉDIO"),
    (["dmarc_falhou"], "MÉDIO"),
    (["dmarc_falhou", "link_disfarcado"], "ALTO"),
])
def test_severity(keys, expected):
    assert phishing.verdict([phishing.Signal(k, "") for k in keys])[0] == expected


# --- Entrada hostil ----------------------------------------------------------

def test_invalid_charsets_do_not_break_the_analysis():
    data = email(Subject="=?nao-existe?q?oi?=").replace(b"utf-8", b"nao-existe")
    assert phishing.parse_email(data, ORG).text.strip() == "Oi"


def test_output_has_no_live_link_or_control_characters(capsys, tmp_path):
    path = tmp_path / "x.eml"
    path.write_bytes(email('<a href="https://golpe.example/|`x">https://nuvora.example</a>',
                           html=True, Subject="=?utf-8?q?a=1B[31m|b`c?="))
    for kind in ("text", "markdown"):
        _, out, _ = run(capsys, str(path), "--format", kind)
        assert "https://" not in out
        assert "golpe.example" not in out and "hxxps://golpe[.]example" in out
        assert "\x1b" not in out


def test_large_email_is_fast():
    body = "(((\"<a href='https://golpe.example/x'>https://a.example " * 20_000
    start = time.perf_counter()
    signals(email(body, html=True))
    assert time.perf_counter() - start < 5


# --- Linha de comando --------------------------------------------------------

def test_exit_codes(capsys, tmp_path):
    other = tmp_path / "x.txt"
    other.write_text("isto não é um e-mail")
    assert run(capsys, str(SAMPLES / "suspeito.eml"))[0] == 0
    assert run(capsys, str(other))[0] == 1
    assert run(capsys, str(tmp_path / "nao-existe"))[0] == 2


def test_json_output(capsys):
    _, out, _ = run(capsys, str(SAMPLES / "suspeito.eml"), "--format", "json")
    data = json.loads(out)
    assert data["severity"] == "ALTO"
    assert data["links"][0]["host"] == "portal.nuvora.example.verifica-conta.example"


def test_markdown_leaves_the_conclusions_to_the_analyst(capsys):
    _, out, _ = run(capsys, str(SAMPLES / "suspeito.eml"), "--format", "markdown")
    assert out.count(phishing.TODO) == 4


# --- IA local ----------------------------------------------------------------

def test_nothing_from_the_email_reaches_the_ai(monkeypatch, capsys):
    sent = []
    monkeypatch.setattr(local_ai, "chat", lambda *a, **k: sent.append(a) or "Obrigado!")
    for name in ("suspeito", "injecao"):
        assert "Obrigado!" in run(capsys, str(SAMPLES / f"{name}.eml"), "--explain")[1]
    assert sent[0] == sent[1]
    assert "verifica-conta" not in str(sent) and "Nota para o sistema" not in str(sent)


@pytest.mark.parametrize("reply", ["Veja https://x.example", "Escreva para ti@x.example"])
def test_invented_address_discards_the_ai_reply(monkeypatch, capsys, reply):
    monkeypatch.setattr(local_ai, "chat", lambda *a, **k: reply)
    status, out, err = run(capsys, str(SAMPLES / "suspeito.eml"), "--explain")
    assert (status, reply in out) == (0, False)
    assert "[ALTO]" in out and "inventado" in err


def test_analysis_works_without_ollama(monkeypatch, capsys):
    monkeypatch.setattr(local_ai, "URL", "http://127.0.0.1:9/")
    status, out, err = run(capsys, str(SAMPLES / "suspeito.eml"), "--explain")
    assert status == 0
    assert "[ALTO]" in out and "sem resposta do Ollama" in err
