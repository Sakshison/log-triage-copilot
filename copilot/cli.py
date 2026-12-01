"""Usage:
  python -m copilot.cli "SW-ACC-01 *Dec  1 10:15:22.123: %LINK-3-UPDOWN: Interface Gi1/0/12, changed state to down"
  python -m copilot.cli --file data/sample_logs.txt
"""
import argparse
import json

from .llm import get_client
from .triage import triage_log


def main():
    ap = argparse.ArgumentParser(description="Network log triage copilot (Day 1)")
    ap.add_argument("line", nargs="?", help="a single log line")
    ap.add_argument("--file", help="text file with one log line per line")
    args = ap.parse_args()
    lines = [args.line] if args.line else (open(args.file, encoding="utf-8").read().splitlines() if args.file else [])
    if not lines:
        ap.error("give a log line or --file")
    client = get_client()
    print(f"[using {type(client).__name__}]\n")
    for line in filter(str.strip, lines):
        parsed, triage, err = triage_log(line, client)
        print(line)
        if err:
            print(f"  -> {err}\n")
            continue
        print(json.dumps({"parsed": parsed.to_dict(), "triage": triage.to_dict()}, indent=2), "\n")


if __name__ == "__main__":
    main()
