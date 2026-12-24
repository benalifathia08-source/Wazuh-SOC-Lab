#!/usr/bin/env python3
"""Checks that need no Wazuh server: valid XML, rule numbers, tests that match the rules, links that work."""
import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors = []

rules = [r for g in ET.fromstring(f"<x>{(ROOT / 'rules/soc_lab_rules.xml').read_text('utf-8')}</x>") for r in g.iter("rule")]
ids = [r.get("id") for r in rules]
if len(ids) != len(set(ids)):
    errors.append("a rule number is used twice")
for r in rules:
    for name in ("description", "group", "mitre"):
        if r.find(name) is None:
            errors.append(f"rule {r.get('id')}: no {name}")
    if re.search(r"\s", r.findtext("group", "")):
        errors.append(f"rule {r.get('id')}: spaces in the group list")
    # An early counting rule in this group takes failures away from the built-in rules (README, "How my rule hid a break-in")
    if r.get("frequency") and "authentication_failures" not in r.findtext("group", ""):
        errors.append(f"rule {r.get('id')}: counts failures but is not in the group authentication_failures")

tests = json.loads((ROOT / "tests/sequences.json").read_text("utf-8"))
tested = {rule for t in tests for rule in [t.get("last"), *t.get("at", {}).values()]}
LIVE_ONLY = {"100120", "100121", "100200"}   # file monitoring and Windows events: tested live only
for i in sorted(set(ids) - tested - LIVE_ONLY):
    errors.append(f"rule {i}: no test")

for md in ROOT.rglob("*.md"):
    for link in re.findall(r"\]\((?!https?:|#)([^)#]+)", md.read_text("utf-8")):
        if not (md.parent / link).exists():
            errors.append(f"{md.relative_to(ROOT)}: broken link {link}")

print("\n".join(errors) or f"OK: {len(ids)} rules, {len(tests)} test sequences")
sys.exit(bool(errors))
