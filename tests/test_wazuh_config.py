"""Checagens estáticas da configuração do Wazuh (não exigem Docker)."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import triage
import wazuh_lab
import yaml

WAZUH = Path(__file__).parents[1] / "wazuh"
COMPOSE = yaml.safe_load((WAZUH / "docker-compose.yml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("service", COMPOSE["services"])
def test_ports_only_listen_on_this_machine(service):
    # As senhas são as de demonstração: nenhuma porta pode ficar aberta para a rede.
    for port in COMPOSE["services"][service].get("ports", []):
        assert str(port).startswith("127.0.0.1:"), port


def test_versioned_files_mounted_by_compose_exist():
    for service in COMPOSE["services"].values():
        for volume in service["volumes"]:
            source = volume.split(":")[0]
            # Os certificados são gerados localmente e não vão para o git.
            if source.startswith("./") and "ssl_certs" not in source:
                assert (WAZUH / source).is_file(), source


def test_local_rules_use_the_same_threshold_as_the_script():
    rules = {r.attrib["id"]: r.attrib
             for r in ET.parse(WAZUH / "config/local_rules.xml").getroot().iter("rule")}
    assert set(rules) == {"100100", wazuh_lab.BRUTE_FORCE, wazuh_lab.COMPROMISE}
    brute_force = rules[wazuh_lab.BRUTE_FORCE]
    assert int(brute_force["frequency"]) == triage.MIN_FAILURES
    assert int(brute_force["timeframe"]) == triage.WINDOW_SECONDS


@pytest.mark.parametrize(("lines", "expected"), wazuh_lab.scenarios().values(),
                         ids=wazuh_lab.scenarios())
def test_script_agrees_with_what_is_expected_from_the_rules(lines, expected):
    log = triage.parse_log("\n".join(lines), year=2026)
    [source] = [s for s in triage.analyze(log.events) if s.srcip == wazuh_lab.ATTACKER] or [None]
    fired = set()
    if source and source.burst:
        fired.add(wazuh_lab.BRUTE_FORCE)
    if source and source.compromise:
        fired.add(wazuh_lab.COMPROMISE)
    assert fired == expected


def test_reads_the_rules_from_logtest_output():
    output = (
        "**Phase 1: Completed pre-decoding.\n\n"
        "**Phase 3: Completed filtering (rules).\n\tid: '5715'\n\tlevel: '3'\n\n"
        "**Phase 1: Completed pre-decoding.\n\n"
        "**Phase 3: Completed filtering (rules).\n\tid: '100102'\n\tlevel: '12'\n"
    )
    assert wazuh_lab.fired_rules(output) == ["5715", "100102"]


def test_vulnerability_feed_is_off():
    # Ligada, ela baixa uma base de mais de 11 GB e enche o disco do laboratório.
    text = (WAZUH / "config/wazuh_cluster/wazuh_manager.conf").read_text(encoding="utf-8")
    section = text.split("<vulnerability-detection>")[1].split("</vulnerability-detection>")[0]
    assert "<enabled>no</enabled>" in section


@pytest.mark.parametrize("name", ["docker-compose.yml", "generate-indexer-certs.yml"])
def test_upstream_copyright_notice_is_kept(name):
    first_line = (WAZUH / name).read_text(encoding="utf-8").splitlines()[0]
    assert "Wazuh Inc. (License GPLv2)" in first_line
