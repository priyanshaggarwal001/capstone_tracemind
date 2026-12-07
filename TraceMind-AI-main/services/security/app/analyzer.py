from .models import ParsedSpan, ThreatEvent
from .rules import RuleEngine
from .threat_detector import to_threat


class Analyzer:
    def __init__(self):
        self.engine = RuleEngine()

    def analyze(self, spans: list[ParsedSpan]) -> list[ThreatEvent]:
        threats: list[ThreatEvent] = []
        for s in sorted(spans, key=lambda x: x.start_time_ns):
            for finding in self.engine.evaluate(s):
                threats.append(to_threat(finding))
        return threats