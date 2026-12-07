import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "security"))

from app.models import ParsedSpan
from app.rules import RuleEngine


def span(ip="10.0.0.9", port=8000, status=200, t=1000.0, target="/orders"):
    ns = int(t * 1e9)
    return ParsedSpan(
        trace_id="t" * 32, span_id="s" * 16, service_name="gateway", name="x",
        kind=2, start_time_ns=ns, end_time_ns=ns + 1_000_000, duration_ms=1.0,
        status_code=0, http_status_code=status, http_target=target,
        peer_ip=ip, host_port=port,
    )


def rules_fired(findings):
    return {f.rule for f in findings}


def test_normal_traffic_is_quiet():
    e = RuleEngine()
    found = []
    for i in range(10):
        found += e.evaluate(span(t=1000 + i))
    assert found == []


def test_healthcheck_and_localhost_ignored():
    e = RuleEngine()
    assert e.evaluate(span(ip="127.0.0.1", port=9999)) == []
    assert e.evaluate(span(target="/health", port=9999)) == []


def test_unusual_port():
    e = RuleEngine()
    assert "unusual_port" in rules_fired(e.evaluate(span(port=6379)))


def test_port_scan():
    e = RuleEngine()
    found = []
    for i, p in enumerate([22, 80, 443, 3306, 5432]):
        found += e.evaluate(span(port=p, t=1000 + i * 0.1))
    assert "port_scan" in rules_fired(found)


def test_traffic_spike():
    e = RuleEngine()
    found = []
    for i in range(250):
        found += e.evaluate(span(t=1000 + i * 0.01))
    assert "traffic_spike" in rules_fired(found)


def test_high_failure_rate():
    e = RuleEngine()
    found = []
    for i in range(25):
        found += e.evaluate(span(status=401, t=1000 + i * 0.1))
    assert "high_failure_rate" in rules_fired(found)


def test_cooldown_stops_repeats():
    e = RuleEngine()
    count = 0
    for i in range(30):
        count += sum(f.rule == "high_failure_rate" for f in e.evaluate(span(status=500, t=1000 + i * 0.1)))
    assert count == 1