#!/usr/bin/env python3
"""Hand the demo's on-chain roles from the deploying key to the live service's own key.

    python scripts/hand_over_demo.py --to G...       # dry run: what would be sent
    python scripts/hand_over_demo.py --to G... --submit

Run by the deployer (its key is data/demo-operator-v2.json, written by deploy_demo_testnet.py).
The service's key exists only on its host (services/operator_handover.py); its public key is
GET /api/v1/demo/operator. Sent, in order, signed by the deployer:

  registry.set_valid(deployer, new, true)   new validator, active after the validator delay
  registry.propose_admin(deployer, new)
  assay_book.propose_operator(new)
  registry.set_valid(deployer, deployer, false)   the deployer stops being a validator now

The service then accepts both proposals with its own signature (accept_admin,
accept_operator). The manifest records every transaction and the new operator.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from stellar_sdk import Keypair, StrKey, scval
from stellar_sdk.contract import ContractClient

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "deployments/demo-testnet-v2.json"
KEY = ROOT / "data/demo-operator-v2.json"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--to", required=True, help="the service's operator public key")
    ap.add_argument("--submit", action="store_true")
    args = ap.parse_args()
    if not StrKey.is_valid_ed25519_public_key(args.to):
        raise SystemExit("--to must be a G-address")
    m = json.loads(MANIFEST.read_text())
    deployer = Keypair.from_secret(json.loads(KEY.read_text())["secret"])
    if deployer.public_key != m.get("deployer", m["operator"]):
        raise SystemExit("The local key is not the deployer of this manifest.")
    if args.to == deployer.public_key:
        raise SystemExit("The new operator must be a different key.")
    reg, book = m["contracts"]["registry"]["id"], m["contracts"]["assay_book"]["id"]
    me, new = scval.to_address(deployer.public_key), scval.to_address(args.to)
    steps = [(reg, "set_valid", [me, new, scval.to_bool(True)]),
             (reg, "propose_admin", [me, new]),
             (book, "propose_operator", [new]),
             (reg, "set_valid", [me, me, scval.to_bool(False)])]
    for contract, fn, _ in steps:
        print(f"{'send' if args.submit else 'would send'} {fn} on {contract}")
    if not args.submit:
        return 0
    sent = []
    for contract, fn, fn_args in steps:
        tx = ContractClient(contract, m["rpc"], m["network_passphrase"]).invoke(
            fn, fn_args, source=deployer.public_key, signer=deployer, submit_timeout=60)
        tx.sign_and_submit()
        sent.append({"function": fn, "contract": contract, "signer": "deployer",
                     "hash": tx.send_transaction_response.hash})
        print(fn, sent[-1]["hash"], flush=True)
    m.setdefault("deployer", deployer.public_key)
    m["operator"] = args.to
    m["handover"] = {"from": deployer.public_key, "to": args.to, "transactions": sent,
                     "accepted_by_service": "accept_admin and accept_operator, signed by the new operator"}
    MANIFEST.write_text(json.dumps(m, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
