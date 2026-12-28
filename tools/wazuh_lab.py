#!/usr/bin/env python3
"""Testa as regras locais e alimenta o Wazuh do laboratório.

  check   passa cenários pelo wazuh-logtest e confere quais regras disparam
  replay  copia um log para o arquivo que o Wazuh vigia, linha a linha, para os
          alertas aparecerem no painel

Os dois só escrevem linhas de texto dentro do contêiner do laboratório.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).parents[1]
CASE_01 = ROOT / "cases/01-ssh-bruteforce/sample_logs/auth.log"
COMPOSE = ("docker", "compose", "-f", str(ROOT / "wazuh/docker-compose.yml"))
WATCHED = "/var/ossec/logs/lab/auth.log"

BRUTE_FORCE, COMPROMISE = "100101", "100102"
ATTACKER, OWNER = "203.0.113.37", "10.0.5.12"


def _line(message: str) -> str:
    return f"Dec 27 03:00:00 web01 sshd[1]: {message} port 5000 ssh2"


def failed(ip: str = ATTACKER, user: str = "deploy") -> str:
    return _line(f"Failed password for {user} from {ip}")


def accepted(ip: str = ATTACKER, method: str = "password") -> str:
    return _line(f"Accepted {method} for deploy from {ip}")


def scenarios() -> dict[str, tuple[list[str], set[str]]]:
    """Nome -> (linhas do log, regras locais que devem disparar)."""
    unknown = failed(user="invalid user admin")
    both = {BRUTE_FORCE, COMPROMISE}
    return {
        "caso 01": (CASE_01.read_text(encoding="utf-8").splitlines(), both),
        "5 falhas em conta existente e login": ([failed()] * 5 + [accepted()], both),
        "5 falhas em conta inexistente e login": ([unknown] * 5 + [accepted()], both),
        "3 inexistentes, 2 existentes e login": (
            [unknown] * 3 + [failed()] * 2 + [accepted()], both),
        "5 falhas e login por chave": ([failed()] * 5 + [accepted(method="publickey")], both),
        "5 falhas sem login": ([failed()] * 5, {BRUTE_FORCE}),
        "5 falhas e login de outro IP": ([failed()] * 5 + [accepted(OWNER)], {BRUTE_FORCE}),
        "4 falhas e login": ([failed()] * 4 + [accepted()], set()),
        "5 falhas de 5 IPs e login": (
            [failed(f"203.0.113.{n}") for n in range(5)] + [accepted()], set()),
        "só login": ([accepted()], set()),
    }


def _in_manager(*command: str, text: str = "") -> str:
    done = subprocess.run(
        [*COMPOSE, "exec", "-T", "wazuh.manager", *command],
        input=text, capture_output=True, text=True, timeout=120,
    )
    if done.returncode:
        raise SystemExit(f"erro: o Wazuh está ligado? {done.stderr.strip()[-300:]}")
    return done.stdout + done.stderr


def fired_rules(output: str) -> list[str]:
    """ID da regra final de cada linha analisada pelo wazuh-logtest."""
    return re.findall(r"\*\*Phase 3[^\n]*\n\s*id: '(\d+)'", output)


def check() -> int:
    def run(item: tuple[str, tuple[list[str], set[str]]]) -> bool:
        name, (lines, expected) = item
        output = _in_manager("/var/ossec/bin/wazuh-logtest", text="\n".join(lines) + "\n")
        rules = fired_rules(output)
        ok = len(rules) == len(lines) and set(rules) & {BRUTE_FORCE, COMPROMISE} == expected
        print(f"{'ok   ' if ok else 'FALHA'} {name}: {', '.join(sorted(expected)) or 'nenhuma'}"
              + ("" if ok else f" (obtido: {rules})"))
        return ok

    with ThreadPoolExecutor(3) as pool:
        return 0 if all(list(pool.map(run, scenarios().items()))) else 1


def replay(log: Path, interval: float) -> int:
    lines = [x for x in log.read_text(encoding="utf-8").splitlines() if x.strip()]
    # O coletor só abre o arquivo ao iniciar, então na primeira vez é preciso reiniciar.
    created = _in_manager("sh", "-c", f"""
        [ -f {WATCHED} ] && exit
        mkdir -p $(dirname {WATCHED}) && touch {WATCHED}
        chown -R root:wazuh $(dirname {WATCHED})
        /var/ossec/bin/wazuh-control restart > /dev/null 2>&1; echo criado""")
    if "criado" in created:
        time.sleep(10)
    for number, line in enumerate(lines):
        if number:
            time.sleep(interval)
        _in_manager("sh", "-c", f"cat >> {WATCHED}", text=line + "\n")
        print(line, flush=True)
    print(f"\n{len(lines)} linhas enviadas. Veja os alertas em https://localhost:8443")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Wazuh do laboratório: testar regras e enviar logs.")
    commands = p.add_subparsers(dest="command", required=True)
    commands.add_parser("check", help="conferir as regras locais")
    r = commands.add_parser("replay", help="enviar um log ao Wazuh")
    r.add_argument("logfile", type=Path, nargs="?", default=CASE_01)
    r.add_argument("--interval", type=float, default=1,
                   help="segundos entre as linhas (padrão: %(default)s)")
    args = p.parse_args(argv)
    if args.command == "check":
        return check()
    try:
        return replay(args.logfile, args.interval)
    except OSError as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
