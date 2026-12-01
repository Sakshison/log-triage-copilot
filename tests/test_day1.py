import unittest
from copilot.log_parser import parse_line
from copilot.llm import MockClient, extract_json
from copilot.schema import ValidationError, triage_from_dict
from copilot.triage import triage_log


class ParserTests(unittest.TestCase):
    def test_link_updown(self):
        p = parse_line("SW-ACC-01 *Dec  1 10:15:22.123: %LINK-3-UPDOWN: Interface GigabitEthernet1/0/12, changed state to down")
        self.assertEqual((p.host, p.facility, p.severity, p.mnemonic), ("SW-ACC-01", "LINK", 3, "UPDOWN"))
        self.assertEqual(p.interface, "GigabitEthernet1/0/12")
        self.assertEqual(p.timestamp, "Dec  1 10:15:22.123")
        self.assertEqual(p.severity_name, "error")

    def test_no_host_with_sequence_number(self):
        p = parse_line("000123: *Dec  1 10:15:22: %SYS-5-CONFIG_I: Configured from console by admin")
        self.assertIsNone(p.host)
        self.assertEqual(p.mnemonic, "CONFIG_I")

    def test_short_interface_name(self):
        p = parse_line("SW-ACC-02 *Dec  1 10:21:07.441: %PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/7, putting Gi1/0/7 in err-disable state")
        self.assertEqual(p.interface, "Gi1/0/7")

    def test_non_log_returns_none(self):
        self.assertIsNone(parse_line("this is not a cisco log line"))


class ValidationTests(unittest.TestCase):
    good = {"category": "interface", "priority": "high", "summary": "s", "likely_cause": "c", "suggested_checks": ["a"]}

    def test_valid(self):
        self.assertEqual(triage_from_dict(self.good).category, "interface")

    def test_bad_category(self):
        with self.assertRaises(ValidationError):
            triage_from_dict({**self.good, "category": "banana"})

    def test_missing_key(self):
        with self.assertRaises(ValidationError):
            triage_from_dict({"category": "interface"})

    def test_extract_json_from_fenced_reply(self):
        self.assertEqual(extract_json('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(extract_json('Sure! {"a": 1} Hope that helps'), {"a": 1})


class FlakyClient:
    """Returns invalid output once, then valid output: checks the retry path."""
    def __init__(self):
        self.calls = 0

    def complete_json(self, system, user):
        self.calls += 1
        if self.calls == 1:
            return {"category": "banana"}
        return ValidationTests.good


class PipelineTests(unittest.TestCase):
    def test_end_to_end_mock(self):
        parsed, triage, err = triage_log(
            "SW-ACC-02 *Dec  1 10:21:07.441: %PM-4-ERR_DISABLE: bpduguard error detected on Gi1/0/7", MockClient())
        self.assertIsNone(err)
        self.assertEqual((triage.category, triage.priority), ("interface", "high"))

    def test_retry_recovers(self):
        c = FlakyClient()
        _, triage, err = triage_log("SW *Dec  1 10:00:00: %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down", c)
        self.assertIsNone(err)
        self.assertEqual(c.calls, 2)

    def test_unparseable_line(self):
        _, triage, err = triage_log("garbage", MockClient())
        self.assertIsNone(triage)
        self.assertIn("recognizable", err)


if __name__ == "__main__":
    unittest.main()
