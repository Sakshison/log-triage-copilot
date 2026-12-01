"""LLM access behind one small interface, so the rest of the code never cares which provider is used.

- AnthropicClient: real model calls (needs ANTHROPIC_API_KEY).
- MockClient: deterministic keyword rules. It lets you run and test the whole pipeline offline,
  and it doubles as a simple rule-based baseline to compare the LLM against.
"""
import json
import os
import re
from typing import Protocol


class LLMClient(Protocol):
    def complete_json(self, system: str, user: str) -> dict: ...


def extract_json(text: str) -> dict:
    """Pull a JSON object out of a model reply, even if it is wrapped in ``` fences or prose."""
    text = text.strip()
    text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end == -1:
        raise ValueError("No JSON object found in model reply.")
    return json.loads(text[start:end + 1])


class AnthropicClient:
    def __init__(self, model: str = None, max_tokens: int = 600):
        import anthropic  # imported here so mock mode works without the package installed
        self._client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY from the environment
        self.model = model or os.getenv("ANTHROPIC_MODEL", "claude-haiku-5-5")
        self.max_tokens = max_tokens

    def complete_json(self, system: str, user: str) -> dict:
        resp = self._client.messages.create(
            model=self.model, max_tokens=self.max_tokens, temperature=0,
            system=system, messages=[{"role": "user", "content": user}],
        )
        text = "".join(block.text for block in resp.content if block.type == "text")
        return extract_json(text)


# mnemonic -> (category, priority, likely cause, checks)
_RULES = {
    "UPDOWN": ("interface", "medium", "Link state changed; could be cable, remote device, or admin action.",
               ["show interfaces <if> status", "Check cable/SFP and the remote end", "Look for repeated flaps in the log"]),
    "ERR_DISABLE": ("interface", "high", "Port was shut down by an error-detection feature (e.g. BPDU guard, port security, link flap).",
                    ["show interfaces status err-disabled", "Identify the err-disable reason", "Fix the cause, then shut/no shut the port"]),
    "ADJCHG": ("routing", "high", "Routing adjacency changed state; neighbor may be down or unreachable.",
               ["show ip ospf neighbor", "Check the link and timers/MTU/area settings", "Ping the neighbor"]),
    "ADJCHANGE": ("routing", "high", "BGP neighbor changed state.",
                  ["show ip bgp summary", "Check reachability and the TCP session to the peer", "Review recent config changes"]),
    "NBRCHANGE": ("routing", "high", "EIGRP neighbor changed state.",
                  ["show ip eigrp neighbors", "Check the link to the neighbor", "Verify AS number and K-values"]),
    "CONFIG_I": ("config_change", "low", "Device was configured from a console or remote session.",
                 ["Confirm the change was planned", "Review the config diff", "Check who was logged in"]),
    "PORT_SECURITY": ("security", "high", "Port security violation, unexpected MAC address seen.",
                      ["show port-security interface <if>", "Identify the offending MAC", "Verify whether the device is authorized"]),
    "TOPOTRAP": ("switching", "medium", "Spanning-tree topology changed.",
                 ["show spanning-tree detail | include ieee|occurr|from|is exec", "Find the port causing changes", "Check for flapping links"]),
    "CPUHOG": ("performance", "high", "A process is holding the CPU for too long.",
               ["show processes cpu sorted", "Identify the process and recent traffic changes", "Check for loops or storms"]),
}


class MockClient:
    """Offline stand-in. Reads the mnemonic out of the prompt and applies fixed rules."""

    def complete_json(self, system: str, user: str) -> dict:
        m = re.search(r"mnemonic:\s*(\S+)", user)
        mnemonic = m.group(1) if m else ""
        for key, (cat, pri, cause, checks) in _RULES.items():
            if key in mnemonic:
                return {"category": cat, "priority": pri, "summary": f"{mnemonic} event detected.",
                        "likely_cause": cause, "suggested_checks": checks}
        return {"category": "other", "priority": "low", "summary": "Unrecognized event.",
                "likely_cause": "No matching rule.", "suggested_checks": ["Review the full log context"]}


def get_client() -> LLMClient:
    provider = os.getenv("LLM_PROVIDER", "").lower()
    if provider == "mock" or (not provider and not os.getenv("ANTHROPIC_API_KEY")):
        return MockClient()
    return AnthropicClient()
