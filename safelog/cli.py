import argparse
import json
from pathlib import Path

from safelog import investigator, patterns, tokens
from safelog.generator import generate_logs
from safelog.sanitizer import Sanitizer


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def cmd_generate(a):
    _write(Path(a.out), "\n".join(generate_logs(a.lines, a.seed)) + "\n")
    print(f"wrote {a.lines} fake log lines -> {a.out}")


def cmd_sanitize(a):
    s = Sanitizer()
    clean = s.sanitize_text(Path(a.input).read_text(encoding="utf-8"))
    _write(Path(a.out), clean + "\n")
    _write(Path(a.mapping), json.dumps(s.mapping, indent=2))
    print(f"sanitized -> {a.out} | {len(s.mapping)} unique values masked | mapping (KEEP LOCAL) -> {a.mapping}")


def cmd_patterns(a):
    lines = Path(a.input).read_text(encoding="utf-8").splitlines()
    text = patterns.summary_to_text(patterns.extract_patterns(lines, a.top))
    _write(Path(a.out), text + "\n")
    print(text)


def cmd_investigate(a):
    summary = Path(a.input).read_text(encoding="utf-8")
    prompt = investigator.build_prompt(summary)
    investigator.assert_safe(prompt)
    if a.dry_run:
        print("--- DRY RUN: this is exactly what would be sent ---\n" + prompt)
        return
    print(investigator.ask_ollama(prompt, a.model))


def cmd_demo(a):
    out = Path(a.out_dir)
    raw, clean, summ, report = out / "raw.log", out / "sanitized.log", out / "summary.txt", out / "report.md"

    raw_text = "\n".join(generate_logs(a.lines)) + "\n"
    _write(raw, raw_text)

    s = Sanitizer()
    clean_text = s.sanitize_text(raw_text)
    _write(clean, clean_text + "\n")
    _write(out / "mapping.json", json.dumps(s.mapping, indent=2))

    summary_text = patterns.summary_to_text(patterns.extract_patterns(clean_text.splitlines()))
    _write(summ, summary_text + "\n")

    prompt = investigator.build_prompt(summary_text)
    stats = tokens.compare(raw_text, prompt)
    investigator.assert_safe(prompt)

    if a.dry_run:
        analysis = "_Dry run: AI step skipped. Prompt that would be sent:_\n\n```\n" + prompt + "\n```"
    else:
        analysis = investigator.ask_ollama(prompt, a.model)

    _write(
        report,
        f"# Incident report\n\n## Summary sent to AI\n```\n{summary_text}\n```\n\n"
        f"## Token check\nraw logs ~{stats['raw_tokens']} tokens -> sent ~{stats['sent_tokens']} tokens "
        f"({stats['saved_pct']}% smaller, fits budget: {stats['fits_budget']})\n\n"
        f"## AI analysis (hypotheses, validate before acting)\n{analysis}\n",
    )
    print(f"done. raw ~{stats['raw_tokens']} tokens -> sent ~{stats['sent_tokens']} ({stats['saved_pct']}% less). Report: {report}")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="safelog", description="Sanitize logs before AI ever sees them.")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="create fake logs")
    g.add_argument("--lines", type=int, default=500)
    g.add_argument("--seed", type=int, default=42)
    g.add_argument("--out", default="data/raw.log")
    g.set_defaults(fn=cmd_generate)

    s = sub.add_parser("sanitize", help="mask sensitive values")
    s.add_argument("--input", default="data/raw.log")
    s.add_argument("--out", default="data/sanitized.log")
    s.add_argument("--mapping", default="data/mapping.json")
    s.set_defaults(fn=cmd_sanitize)

    pt = sub.add_parser("patterns", help="group lines into patterns")
    pt.add_argument("--input", default="data/sanitized.log")
    pt.add_argument("--out", default="data/summary.txt")
    pt.add_argument("--top", type=int, default=10)
    pt.set_defaults(fn=cmd_patterns)

    i = sub.add_parser("investigate", help="ask the local AI about the summary")
    i.add_argument("--input", default="data/summary.txt")
    i.add_argument("--model", default=investigator.MODEL)
    i.add_argument("--dry-run", action="store_true")
    i.set_defaults(fn=cmd_investigate)

    d = sub.add_parser("demo", help="run the whole pipeline")
    d.add_argument("--lines", type=int, default=500)
    d.add_argument("--out-dir", default="data")
    d.add_argument("--model", default=investigator.MODEL)
    d.add_argument("--dry-run", action="store_true")
    d.set_defaults(fn=cmd_demo)

    a = p.parse_args(argv)
    try:
        a.fn(a)
    except (investigator.InvestigatorError, investigator.LeakError) as e:
        print(f"error: {e}")
        return 1
    return 0
