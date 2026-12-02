"""The demo operator's own key, and the on-chain handover of the demo's roles to it.

On a host that can generate a secret for the service (Render's ``generateValue``), the
operator key is derived from ``DEMO_OPERATOR_SEED`` and exists only on that host: nobody who
deploys or develops Touchmark ever holds it. The contracts were deployed by another key, so
the roles move to this one on chain, with V2's two-step functions:

1. the deployer schedules this key as validator (it becomes active after the registry's
   validator delay), proposes it as registry admin and as assay-book operator, and removes
   itself as validator (scripts/hand_over_demo.py);
2. this service accepts both proposals with its own signature (``accept_pending_roles``).

After that the deployer's key controls nothing in the demo. Every step is a public
transaction, and ``roles()`` reads the result back from the ledger.
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import os

import httpx

from ..stellar.networks import NETWORKS, TESTNET

log = logging.getLogger(__name__)
SEED_ENV = "DEMO_OPERATOR_SEED"
_DOMAIN = b"touchmark.demo-operator.v2|"
_STATE: dict = {"accepted": [], "last_error": ""}


def derived_secret() -> str:
    """The operator secret derived from the host-generated seed, or "" without one."""
    seed = os.environ.get(SEED_ENV, "").strip()
    if not seed:
        return ""
    from stellar_sdk import Keypair
    return Keypair.from_raw_ed25519_seed(hashlib.sha256(_DOMAIN + seed.encode()).digest()).secret


def _contracts() -> dict:
    from .demo_flow import manifest
    data = manifest()
    return {"rpc": data.get("rpc", NETWORKS[TESTNET].rpc_url),
            "passphrase": data.get("network_passphrase", NETWORKS[TESTNET].passphrase),
            "registry": ((data.get("contracts") or {}).get("registry") or {}).get("id", ""),
            "assay_book": ((data.get("contracts") or {}).get("assay_book") or {}).get("id", "")}


def _read(contract: str, fn: str, args: list, c: dict, source: str):
    from stellar_sdk import scval
    from stellar_sdk.contract import ContractClient
    value = ContractClient(contract, c["rpc"], c["passphrase"]).invoke(fn, args, source=source).result()
    return scval.to_native(value)


def _address(value) -> str:
    return value.address if hasattr(value, "address") else (str(value) if value else "")


def roles_sync(public_key: str) -> dict:
    """Who holds each demo role, read from the ledger."""
    from stellar_sdk import scval
    c = _contracts()
    me = scval.to_address(public_key)
    out = {"operator": public_key, "registry": c["registry"], "assay_book": c["assay_book"]}
    if c["registry"]:
        out["registry_admin"] = _address(_read(c["registry"], "admin", [], c, public_key))
        out["registry_pending_admin"] = _address(_read(c["registry"], "pending_admin", [], c, public_key))
        out["validator_active_from"] = _read(c["registry"], "validator_from", [me], c, public_key)
        out["validator_active"] = bool(_read(c["registry"], "is_valid", [me], c, public_key))
    if c["assay_book"]:
        out["book_operator"] = _address(_read(c["assay_book"], "operator", [], c, public_key))
        out["book_pending_operator"] = _address(_read(c["assay_book"], "pending_operator", [], c, public_key))
    out["holds_all_roles"] = (out.get("registry_admin") == public_key and out.get("book_operator") == public_key
                              and out.get("validator_active_from") is not None)
    return out


def _fund_if_missing(public_key: str) -> None:
    net = NETWORKS[TESTNET]
    r = httpx.get(f"{net.horizon_url}/accounts/{public_key}", timeout=20)
    if r.status_code == 404 and net.friendbot_url:
        httpx.get(net.friendbot_url, params={"addr": public_key}, timeout=60).raise_for_status()


def accept_pending_roles_sync(secret: str) -> list[dict]:
    """Accept every role proposed to this key. Returns the transactions sent."""
    from stellar_sdk import Keypair
    from stellar_sdk.contract import ContractClient
    keypair = Keypair.from_secret(secret)
    _fund_if_missing(keypair.public_key)
    c = _contracts()
    sent = []
    for contract, pending_fn, accept_fn in ((c["registry"], "pending_admin", "accept_admin"),
                                            (c["assay_book"], "pending_operator", "accept_operator")):
        if not contract:
            continue
        if _address(_read(contract, pending_fn, [], c, keypair.public_key)) != keypair.public_key:
            continue
        tx = ContractClient(contract, c["rpc"], c["passphrase"]).invoke(
            accept_fn, [], source=keypair.public_key, signer=keypair, submit_timeout=60)
        tx.sign_and_submit()
        sent.append({"function": accept_fn, "contract": contract, "hash": tx.send_transaction_response.hash})
    return sent


async def watch(secret: str, *, every: int = 300, rounds: int = 48) -> None:
    """Accept roles as they are proposed: at start, then every ``every`` seconds while any
    role is still missing (at most ``rounds`` times)."""
    from stellar_sdk import Keypair
    public_key = Keypair.from_secret(secret).public_key
    for _ in range(rounds):
        try:
            _STATE["accepted"] += await asyncio.to_thread(accept_pending_roles_sync, secret)
            if (await asyncio.to_thread(roles_sync, public_key)).get("holds_all_roles"):
                return
            _STATE["last_error"] = ""
        except Exception as exc:  # noqa: BLE001 - retried on the next round
            _STATE["last_error"] = type(exc).__name__
            log.warning("operator handover check failed: %s", exc)
        await asyncio.sleep(every)


def state() -> dict:
    return {"accepted": list(_STATE["accepted"]), "last_error": _STATE["last_error"]}
