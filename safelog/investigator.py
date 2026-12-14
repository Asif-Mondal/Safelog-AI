"""Stage 4: ask a LOCAL model (Ollama) for hypotheses, behind a safety gate."""

import os

import requests

from safelog.sanitizer import find_leaks

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
MODEL = os.getenv("SAFELOG_MODEL", "mistral")

INSTRUCTIONS = """You are an experienced SRE helping during an incident.
The log summary below was sanitized: tokens like <IP>, <HOST>, <EMAIL> are intentional placeholders.
Use ONLY the summary. Do not invent facts.

Answer with:
1. Most likely root cause hypotheses (ranked, with the evidence for each)
2. Next checks a human should run to confirm or rule them out
3. What you cannot determine from this data
"""


class LeakError(RuntimeError):
    """Raised when the prompt still contains something that looks sensitive."""


class InvestigatorError(RuntimeError):
    pass


def build_prompt(summary_text: str) -> str:
    return f"{INSTRUCTIONS}\n---\n{summary_text}\n"


def assert_safe(prompt: str) -> None:
    leaks = find_leaks(prompt)
    if leaks:
        kinds = sorted({k for k, _ in leaks})
        raise LeakError(f"Refusing to send: prompt still matches sensitive rules {kinds}")


def ask_ollama(prompt: str, model: str = MODEL, url: str = OLLAMA_URL, timeout: int = 120) -> str:
    assert_safe(prompt)  # the gate: nothing leaves without passing this
    try:
        r = requests.post(f"{url}/api/generate", json={"model": model, "prompt": prompt, "stream": False}, timeout=timeout)
        r.raise_for_status()
        return r.json()["response"].strip()
    except requests.RequestException as e:
        raise InvestigatorError(
            f"Could not reach Ollama at {url} ({e}). Is it running, and did you run `ollama pull {model}`? "
            "Use --dry-run to skip the AI step."
        ) from e
