"""Generate fake production-style logs for the demo. All data is synthetic."""

import base64
import random
from datetime import datetime, timedelta, timezone

SERVICES = ["auth-service", "payment-api", "order-service"]
NAMES = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi"]
DOMAINS = ["example.com", "mail.test", "demo-corp.org"]
DB_HOST = "db-prod-01.corp.internal"
OTHER_HOSTS = ["cache-02.corp.internal", "ip-10-0-1-5.ec2.internal"]


def _b64(rng: random.Random, n: int) -> str:
    return base64.urlsafe_b64encode(rng.randbytes(n)).decode().rstrip("=")


def _fake_jwt(rng):
    return f"eyJ{_b64(rng, 12)}.eyJ{_b64(rng, 18)}.{_b64(rng, 20)}"


def _fake_aws_key(rng):
    chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    return "AKIA" + "".join(rng.choice(chars) for _ in range(16))


def _context(rng):
    email = f"{rng.choice(NAMES)}{rng.randint(1, 99)}@{rng.choice(DOMAINS)}"
    ip = f"{rng.choice([10, 172, 192])}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    req = f"req-{rng.randbytes(4).hex()}"
    return email, ip, req, rng.randint(1000, 9999)


def generate_logs(lines: int = 500, seed: int = 42) -> list[str]:
    """Return `lines` fake log lines with an incident (DB timeouts) in the middle."""
    rng = random.Random(seed)
    start = datetime(2026, 1, 15, 10, 0, 0, tzinfo=timezone.utc)
    out = []
    incident = range(int(lines * 0.4), int(lines * 0.6))

    for i in range(lines):
        ts = (start + timedelta(seconds=i * 3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        email, ip, req, uid = _context(rng)
        roll = rng.random()

        if i in incident and roll < 0.6:
            level, svc = "ERROR", "payment-api"
            msg = f"Connection timeout after 30000ms to host={DB_HOST}"
        elif i in incident and roll < 0.8:
            level, svc = "WARN", "payment-api"
            msg = f"slow query took {rng.randint(1000, 4999)}ms on host={DB_HOST}"
        elif roll < 0.50:
            level, svc = "INFO", rng.choice(SERVICES)
            msg = f"login ok user={email}"
        elif roll < 0.70:
            level, svc = "INFO", "order-service"
            msg = f"request completed Authorization: Bearer {_fake_jwt(rng)}"
        elif roll < 0.80:
            level, svc = "INFO", "payment-api"
            msg = "payment processed"
        elif roll < 0.88:
            level, svc = "WARN", "auth-service"
            msg = f"session expired token={_b64(rng, 18)}"
        elif roll < 0.93:
            level, svc = "ERROR", "order-service"
            msg = f"HTTP 503 from upstream host={rng.choice(OTHER_HOSTS)}"
        elif roll < 0.96:
            level, svc = "ERROR", "auth-service"
            msg = f"STS rejected access key {_fake_aws_key(rng)}"
        else:
            level, svc = "WARN", "order-service"
            msg = f"retrying cache lookup host={rng.choice(OTHER_HOSTS)}"

        out.append(f"{ts} {level} {svc} req_id={req} user_id={uid} ip={ip} {msg}")
    return out
