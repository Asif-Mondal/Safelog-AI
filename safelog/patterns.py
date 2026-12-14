"""Stage 2: collapse thousands of log lines into a short list of patterns."""

import re
from collections import defaultdict
from dataclasses import dataclass, field

LINE_RE = re.compile(r"^(?P<ts>\S+) (?P<level>DEBUG|INFO|WARN|ERROR) (?P<service>\S+) (?P<rest>.*)$")
PLACEHOLDER_RE = re.compile(r"<([A-Z_]+)_\d+>")
NOISE_RE = re.compile(r"\b(?:req_id|user_id|ip)=\S+\s*")  # per-request context, not part of the message
BIG_NUMBER_RE = re.compile(r"\d{4,}")
SEVERITY = {"ERROR": 0, "WARN": 1, "INFO": 2, "DEBUG": 3}


def normalize(message: str) -> str:
    """Turn '<HOST_3> timed out after 30000ms' into '<HOST> timed out after <N>ms'."""
    message = NOISE_RE.sub("", message)
    message = PLACEHOLDER_RE.sub(r"<\1>", message)
    return BIG_NUMBER_RE.sub("<N>", message).strip()


@dataclass
class Pattern:
    level: str
    service: str
    template: str
    count: int = 0
    first_seen: str = ""
    last_seen: str = ""
    sample: str = field(default="", repr=False)


def extract_patterns(lines: list[str], top: int = 10) -> dict:
    groups: dict[tuple, Pattern] = {}
    levels: dict[str, int] = defaultdict(int)
    stamps = []
    unparsed = 0

    for line in lines:
        m = LINE_RE.match(line)
        if not m:
            unparsed += 1
            continue
        ts, level, svc = m["ts"], m["level"], m["service"]
        template = normalize(m["rest"])
        key = (level, svc, template)
        p = groups.setdefault(key, Pattern(level, svc, template, first_seen=ts, sample=line))
        p.count += 1
        p.last_seen = ts
        levels[level] += 1
        stamps.append(ts)

    ranked = sorted(groups.values(), key=lambda p: (SEVERITY[p.level], -p.count))
    return {
        "total_lines": len(lines),
        "unparsed": unparsed,
        "levels": dict(levels),
        "window": (min(stamps), max(stamps)) if stamps else None,
        "patterns": ranked[:top],
    }


def summary_to_text(summary: dict) -> str:
    """Compact text form: this is the ONLY log-derived content sent to the AI."""
    lvl = ", ".join(f"{k}: {v}" for k, v in sorted(summary["levels"].items(), key=lambda kv: SEVERITY[kv[0]]))
    out = ["LOG SUMMARY (sanitized)"]
    if summary["window"]:
        out.append(f"Time window: {summary['window'][0]} to {summary['window'][1]}")
    out.append(f"Total lines: {summary['total_lines']} ({lvl})")
    out.append("Top patterns, ranked by severity then frequency:")
    for i, p in enumerate(summary["patterns"], 1):
        out.append(f"{i}. [{p.level} x{p.count} | {p.service} | {p.first_seen} -> {p.last_seen}] {p.template}")
    return "\n".join(out)
