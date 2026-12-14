import pytest

from safelog.investigator import LeakError, ask_ollama, assert_safe, build_prompt
from safelog.tokens import compare, estimate_tokens


def test_estimate_tokens():
    assert estimate_tokens("") == 0
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 2


def test_compare_reports_savings():
    r = compare("x" * 4000, "x" * 400)
    assert r["saved_pct"] == 90.0 and r["fits_budget"]


def test_gate_blocks_raw_sensitive_data():
    with pytest.raises(LeakError):
        assert_safe(build_prompt("error for bob@example.com from 10.0.0.1"))


def test_ask_ollama_never_calls_network_when_unsafe(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network must not be touched")

    monkeypatch.setattr("safelog.investigator.requests.post", boom)
    with pytest.raises(LeakError):
        ask_ollama("leaked ip 10.0.0.1")
