"""Funções usadas por mais de um script do laboratório."""
from __future__ import annotations

from ipaddress import ip_address, ip_network

#: Marca, nos rascunhos de relatório, o que depende do analista.
TODO = "_A escrever pelo analista._"

# O que não está aqui é "externo". As faixas de documentação (RFC 5737), usadas
# nos dados de exemplo, contam como externas: representam IPs da internet.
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


def is_external(ip: str) -> bool:
    addr = ip_address(ip)
    return not any(addr in net for net in _INTERNAL_NETS)


def safe(value: str) -> str:
    """Neutraliza caracteres de controle (ex.: sequências de escape do terminal)."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in value)


def code(value: str) -> str:
    """Trecho de código em Markdown que não quebra a tabela nem vira link."""
    return "`" + safe(value).replace("`", "'").replace("|", "\\|") + "`"
