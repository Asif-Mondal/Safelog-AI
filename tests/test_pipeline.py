from safelog.cli import main
from safelog.sanitizer import find_leaks


def test_demo_dry_run_end_to_end(tmp_path):
    assert main(["demo", "--dry-run", "--out-dir", str(tmp_path)]) == 0
    raw = (tmp_path / "raw.log").read_text()
    clean = (tmp_path / "sanitized.log").read_text()
    summary = (tmp_path / "summary.txt").read_text()
    assert find_leaks(raw)  # the fake raw logs DO contain sensitive-looking data
    assert find_leaks(clean) == [] and find_leaks(summary) == []
    assert "Connection timeout" in summary  # the incident is still visible
    assert (tmp_path / "report.md").exists()
