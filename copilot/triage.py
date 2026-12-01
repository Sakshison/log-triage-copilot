"""Day 1 pipeline: raw log line -> parsed fields (code) -> triage JSON (LLM) -> validated Triage."""
from typing import Optional, Tuple

from .llm import LLMClient
from .log_parser import parse_line
from .schema import CATEGORIES, PRIORITIES, ParsedLog, Triage, ValidationError, triage_from_dict

SYSTEM_PROMPT = f"""You are a network operations assistant helping an engineer triage Cisco device log messages.

Reply with ONE JSON object and nothing else, with exactly these keys:
  "category": one of {CATEGORIES}
  "priority": one of {PRIORITIES}
  "summary": one short sentence describing what happened
  "likely_cause": one or two sentences, based only on the log and standard networking knowledge
  "suggested_checks": a list of 2 to 4 read-only checks an engineer could run (e.g. show commands)

Rules:
- Use only the information in the log. If the cause is unclear, say so in likely_cause.
- Suggest read-only checks. Never suggest changing configuration or restarting anything as a first step.
- Do not invent device names, IP addresses or interfaces that are not in the log."""


def build_user_prompt(p: ParsedLog) -> str:
    return (f"Log line:\n{p.raw}\n\nParsed fields:\n"
            f"host: {p.host}\nfacility: {p.facility}\nseverity: {p.severity} ({p.severity_name})\n"
            f"mnemonic: {p.mnemonic}\ninterface: {p.interface}\nmessage: {p.message}")


def triage_log(raw: str, client: LLMClient, max_retries: int = 1) -> Tuple[Optional[ParsedLog], Optional[Triage], Optional[str]]:
    """Returns (parsed, triage, error). If the line cannot be parsed or the model keeps
    returning invalid JSON, triage is None and error says why."""
    parsed = parse_line(raw)
    if parsed is None:
        return None, None, "Not a recognizable Cisco IOS syslog line."
    prompt = build_user_prompt(parsed)
    last_error = None
    for _ in range(max_retries + 1):
        try:
            return parsed, triage_from_dict(client.complete_json(SYSTEM_PROMPT, prompt)), None
        except (ValidationError, ValueError) as e:
            last_error = str(e)
            # tell the model exactly what was wrong on the retry
            prompt = build_user_prompt(parsed) + f"\n\nYour previous reply was invalid: {last_error}. Reply again with valid JSON only."
    return parsed, None, f"Model output failed validation: {last_error}"
