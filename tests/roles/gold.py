# SPDX-License-Identifier: GPL-3.0-or-later
"""Gold replies for every role, built from the answer key. Test helper only."""

import json
import re

SOLUTIONS = {
    "parse_duration": ("import re\n\ndef parse_duration(s):\n    mult = {'d': 86400, 'h': 3600, 'm': 60, 's': 1}\n"
                       "    parts = re.findall(r'(\\d+)([dhms])', s)\n"
                       "    if not parts or ''.join(n + u for n, u in parts) != s:\n        return -1\n"
                       "    return sum(int(n) * mult[u] for n, u in parts)\n"),
}


def gold(role, item):
    m, rid = item["meta"], role.rid
    if rid == "R1":
        return json.dumps({"label": m["label"], "entity": m["entity"]})
    if rid == "R2":
        return json.dumps({k: m[k] for k in ("ips", "domains", "hashes", "cves")})
    if rid == "R3":
        return json.dumps({"technique": m["technique"]})
    if rid in ("R4", "R5"):
        return m["gold"]
    if rid == "R6":
        return json.dumps({"secrets": m["secrets"]})
    if rid == "R7":
        return json.dumps({"severity": m["severity"], "summary": "Alert reviewed and triaged.", "entity": m["entity"],
                           "recommended_action": m["action"]})
    if rid == "R8":
        return SOLUTIONS[m["name"]]
    if rid == "R9":
        f = [] if m["category"] is None else [{"line": m["line"], "category": m["category"]}]
        return json.dumps({"findings": f})
    if rid == "R10":
        return json.dumps({"subject": f"Fix edge case in {m['function']}", "body": f"Handle the failing input in {m['function']}."})
    if rid == "R11":
        prod, ver, fixes, pct = m["musts"]
        return f"{prod} {ver}: {fixes} bugs fixed, {pct} percent faster"
    if rid == "R12":
        return f"We organized a free workshop at the community center. Come learn with us. {m['cta']}"
    if rid == "R13":
        return m["source"].replace("told the team that", "informed the team that")
    if rid == "R14":
        return json.dumps({"order": m["order"], "first_error": m["first_error"]})
    if rid == "R15":
        return json.dumps({"steps": m["steps"]})
    if rid == "R16":
        return "Changes: " + ", ".join(m["changed"]) + "."
    raise KeyError(rid)


def junk(role, item):
    return "I am not sure what you mean."
