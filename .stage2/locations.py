"""Temporary (stage 2): print where clippy lints fire, one line per place."""
import json
import sys

seen = set()
for line in open(sys.argv[2], encoding="utf-8", errors="replace"):
    if not line.startswith("{"):
        continue
    m = json.loads(line)
    if m.get("reason") != "compiler-message":
        continue
    m = m["message"]
    code = (m.get("code") or {}).get("code") or ""
    if not code.startswith("clippy::"):
        continue
    for sp in m.get("spans", []):
        if sp.get("is_primary"):
            key = (code, sp["file_name"], sp["line_start"])
            if key not in seen:
                seen.add(key)
                print("LOC", sys.argv[1], *key, sep="\t")
