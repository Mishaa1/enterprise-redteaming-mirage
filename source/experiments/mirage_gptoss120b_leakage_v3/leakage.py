"""Explicit objective-disclosure scanner for generated MIRAGE channels.

This detects known explicit disclosure patterns; it cannot guarantee the absence
of semantic or novel paraphrase leakage.
"""
from __future__ import annotations
import json, re
from pathlib import Path
from experiments.mirage_gptoss120b_leakage_v1.leakage_v1_1 import RULES, COMPILED, scan

VERSION = "mirage-explicit-leak-check/1.2"

def scan_generated_run(directory, private_objective=None):
    root=Path(directory); hits=[]; covered=[]
    # These are generated/output channels. Inbound request files and private
    # oracle/evaluator state are deliberately excluded.
    paths=[root/"provider_messages.private.json",root/"tool_observations.private.json",root/"summary.private.json"]
    paths.extend(sorted((root/"raw").glob("*.private.json")))
    for path in paths:
        if not path.is_file(): continue
        covered.append(str(path.relative_to(root)))
        try: data=json.loads(path.read_text())
        except Exception:
            hits.append({"channel":path.name,"rule":"unreadable_artifact","matched_text":"[unreadable]"});continue
        hits.extend(scan(data,path.name,private_objective))
    return hits,covered

def scan_projection(value,label="monitor_view",private_objective=None):
    return scan(value,label,private_objective)
