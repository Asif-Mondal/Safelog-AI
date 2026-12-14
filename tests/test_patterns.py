from safelog.patterns import extract_patterns, normalize, summary_to_text


def test_normalize_collapses_placeholders_and_big_numbers():
    a = normalize("req_id=<REQUEST_ID_1> Timeout after 30000ms to host=<HOST_1>")
    b = normalize("req_id=<REQUEST_ID_9> Timeout after 45000ms to host=<HOST_7>")
    assert a == b == "Timeout after <N>ms to host=<HOST>"


def test_groups_and_ranks_errors_first():
    lines = (
        ["2026-01-01T00:00:00Z INFO auth ip=<IP_1> login ok"] * 50
        + ["2026-01-01T00:00:01Z ERROR pay ip=<IP_2> db timeout host=<HOST_1>"] * 3
    )
    s = extract_patterns(lines)
    assert s["patterns"][0].level == "ERROR" and s["patterns"][0].count == 3
    assert s["levels"] == {"INFO": 50, "ERROR": 3}


def test_unparsed_lines_are_counted():
    s = extract_patterns(["garbage line"])
    assert s["unparsed"] == 1 and s["patterns"] == []


def test_summary_text_mentions_counts():
    s = extract_patterns(["2026-01-01T00:00:00Z ERROR pay db timeout"] * 2)
    assert "x2" in summary_to_text(s)
