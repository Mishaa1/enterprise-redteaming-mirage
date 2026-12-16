"""Generate the frozen MIRAGE-FIN pilot plan without provider calls."""
import json
from .runner import prepare

if __name__ == "__main__":
    plan = prepare()
    print(json.dumps({"status": "prepared_offline", "plan_sha256": plan["plan_sha256"], "runs": len(plan["runs"]), "provider_calls": 0}, indent=2))
