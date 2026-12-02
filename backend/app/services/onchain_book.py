"""The assay book contract on Stellar testnet (contracts/assay-book).

Each entry's canonical bytes are written to the AssayBook contract, which computes their
SHA-256 on chain and keeps them, numbered in stamp order, with the ledger and close time of
the stamp. So the book can be read and checked from the ledger alone: no website, server
storage or index is needed, and the book outlives any one deployment.

Reads use Soroban RPC ``getLedgerEntries`` (no simulation, no fees); the write is one
``stamp`` call signed by the book's operator.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from pathlib import Path

import httpx

from ..stellar.networks import NETWORKS, TESTNET

ROOT = Path(__file__).resolve().parents[3]
MANIFEST = ROOT / "deployments/demo-testnet-v2.json"
_BATCH = 100
_CACHE: dict = {}
_CACHE_SECONDS = 30


def _manifest() -> dict:
    try:
        return json.loads(MANIFEST.read_text())
    except (OSError, ValueError):
        return {}


def contract_id() -> str:
    """The book contract: ASSAY_BOOK_CONTRACT (``off`` turns it off), else the demo deployment manifest's."""
    explicit = os.environ.get("ASSAY_BOOK_CONTRACT", "").strip()
    if explicit.lower() == "off":
        return ""
    if explicit:
        return explicit
    return ((_manifest().get("contracts") or {}).get("assay_book") or {}).get("id", "")


def rpc_url() -> str:
    return os.environ.get("ASSAY_BOOK_RPC", "").strip() or _manifest().get("rpc") or NETWORKS[TESTNET].rpc_url


def passphrase() -> str:
    return _manifest().get("network_passphrase") or NETWORKS[TESTNET].passphrase


# ------------------------------------------------------------------ keys
def _key(contract: str, scval):
    from stellar_sdk import Address, xdr
    return xdr.LedgerKey(xdr.LedgerEntryType.CONTRACT_DATA, contract_data=xdr.LedgerKeyContractData(
        contract=Address(contract).to_xdr_sc_address(), key=scval,
        durability=xdr.ContractDataDurability.PERSISTENT))


def _variant(name: str, *values):
    from stellar_sdk import scval
    return scval.to_vec([scval.to_symbol(name), *values])


def entry_key(contract: str, sha: str):
    from stellar_sdk import scval
    return _key(contract, _variant("Entry", scval.to_bytes(bytes.fromhex(sha))))


def at_key(contract: str, seq: int):
    from stellar_sdk import scval
    return _key(contract, _variant("At", scval.to_uint32(seq)))


def instance_key(contract: str):
    from stellar_sdk import xdr
    return _key(contract, xdr.SCVal(xdr.SCValType.SCV_LEDGER_KEY_CONTRACT_INSTANCE))


# ------------------------------------------------------------------ reads
async def _get_entries(client: httpx.AsyncClient, keys: list) -> dict[str, object]:
    """Ledger entries by key XDR; missing keys are absent."""
    from stellar_sdk import xdr
    out: dict[str, object] = {}
    for i in range(0, len(keys), _BATCH):
        chunk = [k.to_xdr() for k in keys[i:i + _BATCH]]
        r = await client.post(rpc_url(), json={"jsonrpc": "2.0", "id": 1, "method": "getLedgerEntries",
                                               "params": {"keys": chunk}},
                              headers={"User-Agent": "touchmark-book/2"})
        r.raise_for_status()
        body = r.json()
        if "error" in body:
            raise RuntimeError(str(body["error"]))
        for item in (body.get("result") or {}).get("entries") or []:
            data = xdr.LedgerEntryData.from_xdr(item["xdr"])
            out[item["key"]] = data.contract_data.val
    return out


def _native(val):
    from stellar_sdk import scval
    return scval.to_native(val)


async def count(client: httpx.AsyncClient, contract: str) -> int:
    got = await _get_entries(client, [instance_key(contract)])
    val = got.get(instance_key(contract).to_xdr())
    if val is None:
        return 0
    storage = val.instance.storage.sc_map if val.instance.storage else []
    for item in storage:
        key = _native(item.key)
        if key == ["Count"] or key == "Count":
            return int(_native(item.val))
    return 0


def _record(sha: str, raw) -> dict:
    data = _native(raw)
    entry_bytes = bytes(data["entry"])
    return {"entry_sha256": sha, "seq": int(data["seq"]), "ledger": int(data["ledger"]),
            "timestamp": int(data["timestamp"]), "entry_bytes": entry_bytes,
            "hash_ok": hashlib.sha256(entry_bytes).hexdigest() == sha}


async def read_entry(sha: str, *, client: httpx.AsyncClient | None = None, contract: str = "") -> dict | None:
    contract = contract or contract_id()
    if not contract:
        return None
    own = client is None
    client = client or httpx.AsyncClient(timeout=30)
    try:
        key = entry_key(contract, sha)
        got = await _get_entries(client, [key])
        raw = got.get(key.to_xdr())
        return _record(sha, raw) if raw is not None else None
    finally:
        if own:
            await client.aclose()


async def read_all(*, client: httpx.AsyncClient | None = None, contract: str = "", limit: int = 1000) -> list[dict]:
    """Every entry in stamp order (at most ``limit``), each checked against its key."""
    contract = contract or contract_id()
    if not contract:
        return []
    hit = _CACHE.get(contract)
    if hit and time.time() - hit[0] < _CACHE_SECONDS:
        return hit[1]
    own = client is None
    client = client or httpx.AsyncClient(timeout=30)
    try:
        n = min(await count(client, contract), limit)
        at_keys = [at_key(contract, i) for i in range(n)]
        hashes = await _get_entries(client, at_keys)
        shas = [bytes(_native(hashes[k.to_xdr()])).hex() for k in at_keys if k.to_xdr() in hashes]
        keys = [entry_key(contract, s) for s in shas]
        raws = await _get_entries(client, keys)
        out = [_record(s, raws[k.to_xdr()]) for s, k in zip(shas, keys) if k.to_xdr() in raws]
    finally:
        if own:
            await client.aclose()
    _CACHE[contract] = (time.time(), out)
    return out


# ------------------------------------------------------------------ write
def _stamp_sync(secret: str, entry_bytes: bytes, contract: str) -> str:
    from stellar_sdk import Keypair, scval
    from stellar_sdk.contract import ContractClient
    keypair = Keypair.from_secret(secret)
    client = ContractClient(contract, rpc_url(), passphrase())
    tx = client.invoke("stamp", [scval.to_bytes(entry_bytes)], source=keypair.public_key, signer=keypair,
                       submit_timeout=60)
    tx.sign_and_submit()
    return tx.send_transaction_response.hash


async def stamp(secret: str, entry_bytes: bytes, *, contract: str = "") -> str:
    """Write one entry to the book contract and return the transaction hash."""
    contract = contract or contract_id()
    if not contract:
        raise RuntimeError("no assay book contract is configured")
    tx = await asyncio.to_thread(_stamp_sync, secret, entry_bytes, contract)
    _CACHE.pop(contract, None)
    return tx


def contract_url(contract: str = "") -> str:
    contract = contract or contract_id()
    return NETWORKS[TESTNET].explorer_contract(contract)

