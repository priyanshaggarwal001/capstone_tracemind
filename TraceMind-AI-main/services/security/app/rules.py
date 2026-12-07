from collections import defaultdict, deque

from . import config
from .models import Finding, ParsedSpan


class RuleEngine:
    def __init__(self):
        self.events = defaultdict(deque)    # ip -> deque[t]
        self.ports = defaultdict(deque)     # ip -> deque[(t, port)]
        self.results = defaultdict(deque)   # ip -> deque[(t, failed)]
        self.last_fired = {}                # (rule, key) -> t

    # ---- helpers ----
    def _prune(self, dq, now):
        cutoff = now - config.WINDOW_SECONDS
        while dq and (dq[0][0] if isinstance(dq[0], tuple) else dq[0]) < cutoff:
            dq.popleft()

    def _cooldown_ok(self, rule, key, now):
        last = self.last_fired.get((rule, key))
        if last is not None and now - last < config.COOLDOWN_SECONDS:
            return False
        self.last_fired[(rule, key)] = now
        return True

    def _finding(self, rule, severity, span, desc, evidence):
        return Finding(
            rule=rule, severity=severity,
            service_name=span.service_name,
            trace_id=span.trace_id, span_id=span.span_id,
            peer_ip=span.peer_ip, description=desc, evidence=evidence,
        )

    # ---- main entry ----
    def evaluate(self, span: ParsedSpan) -> list[Finding]:
        if span.peer_ip in config.IGNORE_PEERS:
            return []
        if span.http_target in config.IGNORE_PATHS:
            return []

        now = span.start_time_ns / 1e9
        ip = span.peer_ip or "unknown"
        out: list[Finding] = []

        # 1. unusual port (stateless)
        if span.host_port is not None and span.host_port not in config.ALLOWED_PORTS:
            if self._cooldown_ok("unusual_port", (ip, span.host_port), now):
                out.append(self._finding(
                    "unusual_port", "MEDIUM", span,
                    f"Request to unexpected port {span.host_port} from {ip}",
                    {"host_port": span.host_port, "allowed": sorted(config.ALLOWED_PORTS)},
                ))

        # 2. traffic spike
        ev = self.events[ip]
        ev.append(now)
        self._prune(ev, now)
        if len(ev) > config.TRAFFIC_SPIKE_THRESHOLD:
            if self._cooldown_ok("traffic_spike", ip, now):
                out.append(self._finding(
                    "traffic_spike", "MEDIUM", span,
                    f"{len(ev)} requests from {ip} in {config.WINDOW_SECONDS}s",
                    {"count": len(ev), "window_s": config.WINDOW_SECONDS},
                ))

        # 3. port scan (many distinct ports from one IP)
        if span.host_port is not None:
            pd = self.ports[ip]
            pd.append((now, span.host_port))
            self._prune(pd, now)
            distinct = {p for _, p in pd}
            if len(distinct) >= config.PORT_SCAN_MIN_PORTS:
                if self._cooldown_ok("port_scan", ip, now):
                    out.append(self._finding(
                        "port_scan", "HIGH", span,
                        f"{ip} hit {len(distinct)} distinct ports in {config.WINDOW_SECONDS}s",
                        {"ports": sorted(distinct), "window_s": config.WINDOW_SECONDS},
                    ))

        # 4. high failure rate
        rd = self.results[ip]
        failed = span.http_status_code is not None and span.http_status_code >= 400
        rd.append((now, failed))
        self._prune(rd, now)
        if len(rd) >= config.FAILURE_MIN_REQUESTS:
            rate = sum(1 for _, f in rd if f) / len(rd)
            if rate >= config.FAILURE_RATE_THRESHOLD:
                if self._cooldown_ok("high_failure_rate", ip, now):
                    out.append(self._finding(
                        "high_failure_rate", "HIGH", span,
                        f"{rate:.0%} of {len(rd)} requests from {ip} failed",
                        {"failure_rate": round(rate, 2), "requests": len(rd),
                         "window_s": config.WINDOW_SECONDS},
                    ))

        return out