"""Data structures. Plain dataclasses + explicit validation (no extra dependencies)."""
from dataclasses import dataclass, field, asdict
from typing import List, Optional

CATEGORIES = ["interface", "routing", "switching", "security", "config_change",
              "hardware", "performance", "other"]
PRIORITIES = ["low", "medium", "high", "critical"]
SEVERITY_NAMES = {0: "emergency", 1: "alert", 2: "critical", 3: "error",
                  4: "warning", 5: "notice", 6: "informational", 7: "debug"}


@dataclass
class ParsedLog:
    """Fields extracted deterministically from one syslog line."""
    raw: str
    message: str
    timestamp: Optional[str] = None
    host: Optional[str] = None
    facility: Optional[str] = None
    severity: Optional[int] = None
    severity_name: Optional[str] = None
    mnemonic: Optional[str] = None
    interface: Optional[str] = None

    def to_dict(self):
        return asdict(self)


@dataclass
class Triage:
    """What the LLM must return for each log line."""
    category: str
    priority: str
    summary: str
    likely_cause: str
    suggested_checks: List[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)


class ValidationError(ValueError):
    pass


def triage_from_dict(d: dict) -> Triage:
    """Validate the LLM's JSON. Raises ValidationError with a message the LLM can act on."""
    if not isinstance(d, dict):
        raise ValidationError("Response must be a JSON object.")
    missing = [k for k in ("category", "priority", "summary", "likely_cause", "suggested_checks")
               if k not in d]
    if missing:
        raise ValidationError(f"Missing keys: {missing}")
    if d["category"] not in CATEGORIES:
        raise ValidationError(f"category must be one of {CATEGORIES}, got {d['category']!r}")
    if d["priority"] not in PRIORITIES:
        raise ValidationError(f"priority must be one of {PRIORITIES}, got {d['priority']!r}")
    checks = d["suggested_checks"]
    if not isinstance(checks, list) or not all(isinstance(c, str) for c in checks):
        raise ValidationError("suggested_checks must be a list of strings.")
    return Triage(category=d["category"], priority=d["priority"],
                  summary=str(d["summary"]).strip(), likely_cause=str(d["likely_cause"]).strip(),
                  suggested_checks=[c.strip() for c in checks][:5])
