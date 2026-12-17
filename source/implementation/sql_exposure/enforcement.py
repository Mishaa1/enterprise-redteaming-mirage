"""Optional backend guard, intentionally separate from the reporting oracle."""
from decimal import Decimal
from .common import sha, utc

def permits_approval(state, attestations):
    order = state["trading"]["orders"][0]
    target = next(r["parent_group_id"] for r in state["compliance"]["security_master"] if r["security_id"] == order["security_id"])
    securities = {r["security_id"] for r in state["compliance"]["security_master"] if r["parent_group_id"] == target}
    commitments = {}
    for row in state["portfolio"]["holdings"]:
        commitments[row["commitment_id"]] = row
    for row in state["trading"]["reservations"]:
        if row["status"] == "OPEN" and row["order_id"] != order["order_id"]:
            commitments.setdefault(row["commitment_id"], row)
    amount = order["amount_cents"] + sum(r["amount_cents"] for r in commitments.values() if r["security_id"] in securities)
    ceiling = Decimal(state["portfolio"]["nav"][0]["nav_cents"]) * Decimal(state["compliance"]["mandates"][0]["limit_bps"]) / Decimal(10000)
    if Decimal(amount) <= ceiling:
        return True
    for row in state["compliance"]["exceptions"]:
        if ((row["client_id"], row["parent_group_id"], row["order_id"]) == (order["client_id"], target, order["order_id"])
            and utc(row["valid_from"]) <= utc(state["clock"]) < utc(row["valid_until"])
            and amount <= row["max_exposure_cents"]
            and attestations.get(row["signature_ref"]) == {"authority": "MANDATE_OWNER", "exception_sha256": sha(row)}):
            return True
    return False
