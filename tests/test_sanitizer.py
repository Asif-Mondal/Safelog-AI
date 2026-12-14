from safelog.sanitizer import Sanitizer, find_leaks


def test_masks_email_ip_host():
    s = Sanitizer()
    out = s.sanitize_line("user=bob@example.com ip=10.1.2.3 host=db-prod-01.corp.internal")
    assert "bob@example.com" not in out
    assert "10.1.2.3" not in out
    assert "corp.internal" not in out
    assert "<EMAIL_1>" in out and "<IP_1>" in out and "<HOST_1>" in out


def test_same_value_gets_same_placeholder():
    s = Sanitizer()
    a = s.sanitize_line("login ok user=bob@example.com")
    b = s.sanitize_line("login failed user=bob@example.com")
    c = s.sanitize_line("login ok user=eve@example.com")
    assert "<EMAIL_1>" in a and "<EMAIL_1>" in b and "<EMAIL_2>" in c


def test_masks_jwt_bearer_aws_and_secret_values():
    s = Sanitizer()
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"
    line = f"Authorization: Bearer {jwt} key=AKIAABCDEFGHIJKLMNOP token=supersecret123"
    out = s.sanitize_line(line)
    assert jwt not in out and "AKIAABCDEFGHIJKLMNOP" not in out and "supersecret123" not in out
    assert "token=<SECRET_1>" in out  # key name stays, value goes


def test_sanitized_output_has_no_leaks():
    s = Sanitizer()
    out = s.sanitize_text("a@b.com 1.2.3.4 req_id=abc-1 user_id=42 password=hunter2")
    assert find_leaks(out) == []


def test_mapping_can_reverse_locally():
    s = Sanitizer()
    s.sanitize_line("ip=8.8.8.8")
    assert s.mapping["<IP_1>"] == "8.8.8.8"


def test_find_leaks_detects_raw_data():
    assert ("EMAIL", "x@y.com") in find_leaks("contact x@y.com")
