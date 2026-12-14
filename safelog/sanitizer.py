"""Stage 1: replace sensitive values with stable placeholders.

The same real value always maps to the same placeholder (<IP_1> stays <IP_1>),
so an investigator can still see "one IP caused 300 errors" without knowing
which IP it was. The placeholder -> real value mapping stays on your machine.
"""

import re
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    kind: str
    pattern: re.Pattern


# Order matters: specific patterns first. If a pattern has a capture group,
# only that group is replaced (so "token=abc" becomes "token=<SECRET_1>").
# The (?!<) guard stops us from re-matching our own placeholders.
RULES = [
    Rule("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    Rule("JWT", re.compile(r"\beyJ[\w-]+\.[\w-]+\.[\w-]+")),
    Rule("BEARER", re.compile(r"(?i)\bbearer\s+((?!<)[A-Za-z0-9\-._~+/]+=*)")),
    Rule("SECRET", re.compile(r"(?i)\b(?:token|api[_-]?key|secret|password|passwd)=((?!<)[^\s\"']+)")),
    Rule("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
    Rule("HOST", re.compile(r"(?i)\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:internal|corp|local|lan)\b")),
    Rule("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    Rule("REQUEST_ID", re.compile(r"(?i)\breq(?:uest)?_?id=((?!<)[\w-]+)")),
    Rule("USER_ID", re.compile(r"(?i)\buser_?id=((?!<)\d+)")),
]


class Sanitizer:
    def __init__(self):
        self._by_value: dict[tuple[str, str], str] = {}
        self._counts: Counter = Counter()
        self.mapping: dict[str, str] = {}  # placeholder -> original (keep local!)

    def _placeholder(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self._by_value:
            self._counts[kind] += 1
            ph = f"<{kind}_{self._counts[kind]}>"
            self._by_value[key] = ph
            self.mapping[ph] = value
        return self._by_value[key]

    def sanitize_line(self, line: str) -> str:
        for rule in RULES:

            def repl(m, rule=rule):
                if rule.pattern.groups:
                    off = m.start()
                    s, e = m.span(1)
                    full = m.group(0)
                    return full[: s - off] + self._placeholder(rule.kind, m.group(1)) + full[e - off :]
                return self._placeholder(rule.kind, m.group(0))

            line = rule.pattern.sub(repl, line)
        return line

    def sanitize_text(self, text: str) -> str:
        return "\n".join(self.sanitize_line(line) for line in text.splitlines())


def find_leaks(text: str) -> list[tuple[str, str]]:
    """Re-scan text with every rule. Anything that still matches is a leak."""
    leaks = []
    for rule in RULES:
        for m in rule.pattern.finditer(text):
            leaks.append((rule.kind, m.group(0)))
    return leaks
