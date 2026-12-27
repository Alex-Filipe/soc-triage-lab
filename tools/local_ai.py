"""Acesso a um modelo de linguagem local, pelo Ollama.

O endereço é fixo no próprio computador e o proxy do sistema é ignorado: nada do
que é enviado ao modelo sai da máquina.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

URL = "http://127.0.0.1:11434/api/chat"
DEFAULT_MODEL = "qwen2.5:7b-instruct"


class LocalAIError(Exception):
    """O modelo local não respondeu ou respondeu algo inutilizável."""


def chat(
    system: str,
    user: str,
    *,
    model: str = DEFAULT_MODEL,
    schema: dict | None = None,
    temperature: float = 0,
    seed: int = 1,
    timeout: float = 120,
) -> str:
    """Resposta do modelo. Com `schema`, ela sai como JSON nesse formato."""
    body: dict = {
        "model": model,
        "stream": False,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        "options": {"temperature": temperature, "seed": seed, "num_predict": 400},
    }
    if schema:
        body["format"] = schema
    request = urllib.request.Request(
        URL, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            text = json.load(response)["message"]["content"].strip()
    except urllib.error.HTTPError as exc:
        raise LocalAIError(f"o Ollama recusou o pedido ({exc.code}); o modelo {model} "
                           "está instalado?") from exc
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise LocalAIError(f"sem resposta do Ollama em {URL} ({exc})") from exc
    if not text:
        raise LocalAIError("o modelo devolveu uma resposta vazia")
    return text
