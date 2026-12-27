"""Checagens estáticas da configuração do Wazuh (não exigem Docker)."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import triage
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


def test_local_rule_uses_the_same_threshold_as_the_script():
    [rule] = ET.parse(WAZUH / "config/local_rules.xml").getroot().iter("rule")
    assert int(rule.attrib["id"]) >= 100_000
    assert int(rule.attrib["frequency"]) == triage.MIN_FAILURES
    assert int(rule.attrib["timeframe"]) == triage.WINDOW_SECONDS


@pytest.mark.parametrize("name", ["docker-compose.yml", "generate-indexer-certs.yml"])
def test_upstream_copyright_notice_is_kept(name):
    first_line = (WAZUH / name).read_text(encoding="utf-8").splitlines()[0]
    assert "Wazuh Inc. (License GPLv2)" in first_line
