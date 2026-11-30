"""Summarise SIL custom-rule alerts (ids 100100-100399) from the Wazuh alert log.

Run inside the manager with Wazuh's bundled Python:
  docker compose exec -T wazuh.manager /var/ossec/framework/python/bin/python3 /opt/sil-simulators/summarize-alerts.py
"""

import json
from collections import Counter

ALERTS = "/var/ossec/logs/alerts/alerts.json"
counts: Counter = Counter()
info: dict = {}
last: dict = {}

with open(ALERTS, encoding="utf-8", errors="replace") as handle:
    for line in handle:
        try:
            alert = json.loads(line)
        except ValueError:
            continue
        rule = alert.get("rule", {})
        rid = rule.get("id", "")
        if rid.isdigit() and 100100 <= int(rid) <= 100399:
            counts[rid] += 1
            info[rid] = (rule.get("level"), rule.get("description", ""))
            last[rid] = alert.get("timestamp", "")

print(f"{'rule':<7} {'lvl':>3} {'count':>5}  {'last seen (UTC)':<24} description")
for rid in sorted(counts):
    level, description = info[rid]
    print(f"{rid:<7} {level:>3} {counts[rid]:>5}  {last[rid][:23]:<24} {description[:110]}")
print(f"\n{sum(counts.values())} alerts from {len(counts)} SIL rules")
