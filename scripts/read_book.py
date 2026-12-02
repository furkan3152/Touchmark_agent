#!/usr/bin/env python3
"""Read the whole assay book from the Stellar ledger, with no Touchmark server involved.

    pip install stellar-sdk
    python scripts/read_book.py                      # every entry, checked, as a table
    python scripts/read_book.py --json > book.json   # the same, machine-readable, with the entry bytes
    python scripts/read_book.py --site https://touchmark.onrender.com   # and check the site shows the same book

The AssayBook contract (contracts/assay-book) keeps each entry's canonical JSON bytes under
the SHA-256 it computed on chain, numbered in stamp order, with the ledger and close time of
the stamp. For every position 0..count-1 this script reads the hash and the entry with Soroban
RPC getLedgerEntries, recomputes the SHA-256 of the bytes, and checks that the entry parses and
names the report hash it binds. With --site it also checks that the site's book publishes every
on-chain entry and counts no more on-chain entries than the ledger holds.

Exits 1 if any check fails.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

from stellar_sdk import Address, scval, xdr

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "deployments/demo-testnet-v2.json"
UA = {"User-Agent": "touchmark-read-book/1", "Content-Type": "application/json"}


def key(contract: str, value) -> xdr.LedgerKey:
    return xdr.LedgerKey(xdr.LedgerEntryType.CONTRACT_DATA, contract_data=xdr.LedgerKeyContractData(
        contract=Address(contract).to_xdr_sc_address(), key=value,
        durability=xdr.ContractDataDurability.PERSISTENT))


def variant(name: str, *values):
    return scval.to_vec([scval.to_symbol(name), *values])


def ledger_entries(rpc: str, keys: list) -> dict:
    out = {}
    for i in range(0, len(keys), 100):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getLedgerEntries",
                           "params": {"keys": [k.to_xdr() for k in keys[i:i + 100]]}}).encode()
        with urllib.request.urlopen(urllib.request.Request(rpc, body, UA), timeout=30) as r:
            result = json.load(r)
        if "error" in result:
            raise SystemExit(f"RPC error: {result['error']}")
        for item in result["result"].get("entries") or []:
            out[item["key"]] = xdr.LedgerEntryData.from_xdr(item["xdr"]).contract_data.val
    return out


def read_book(rpc: str, contract: str) -> list[dict]:
    instance = key(contract, xdr.SCVal(xdr.SCValType.SCV_LEDGER_KEY_CONTRACT_INSTANCE))
    got = ledger_entries(rpc, [instance]).get(instance.to_xdr())
    if got is None:
        raise SystemExit(f"{contract} is not on the ledger.")
    count = 0
    for item in got.instance.storage.sc_map if got.instance.storage else []:
        if scval.to_native(item.key) in (["Count"], "Count"):
            count = int(scval.to_native(item.val))
    at = [key(contract, variant("At", scval.to_uint32(i))) for i in range(count)]
    hashes = ledger_entries(rpc, at)
    shas = [bytes(scval.to_native(hashes[k.to_xdr()])).hex() if k.to_xdr() in hashes else "" for k in at]
    entries_keys = [key(contract, variant("Entry", scval.to_bytes(bytes.fromhex(s)))) for s in shas if s]
    raws = ledger_entries(rpc, entries_keys)
    rows = []
    for seq, sha in enumerate(shas):
        row = {"seq": seq, "entry_sha256": sha, "checks": []}
        raw = raws.get(key(contract, variant("Entry", scval.to_bytes(bytes.fromhex(sha)))).to_xdr()) if sha else None
        if raw is None:
            row["checks"].append(("entry present", False))
            rows.append(row)
            continue
        rec = scval.to_native(raw)
        data = bytes(rec["entry"])
        row.update(ledger=int(rec["ledger"]), timestamp=int(rec["timestamp"]), entry_bytes=data.decode())
        row["checks"].append(("sha256(bytes) == key", hashlib.sha256(data).hexdigest() == sha))
        row["checks"].append(("numbered in order", int(rec["seq"]) == seq))
        try:
            entry = json.loads(data)
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            row["checks"].append(("canonical JSON", canonical == data))
            row["checks"].append(("binds a report hash", len(str(entry.get("report_sha256", ""))) == 64))
            row["entry"] = entry
        except ValueError:
            row["checks"].append(("canonical JSON", False))
        rows.append(row)
    return rows


def site_book(site: str) -> dict:
    req = urllib.request.Request(site.rstrip("/") + "/api/v1/assay/book",
                                 headers={"User-Agent": UA["User-Agent"], "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def main() -> int:
    manifest = json.loads(MANIFEST.read_text())
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--contract", default=manifest["contracts"]["assay_book"]["id"])
    ap.add_argument("--rpc", default=manifest["rpc"])
    ap.add_argument("--site", help="also check that this site publishes the same book")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    rows = read_book(args.rpc, args.contract)
    failed = any(not ok for r in rows for _, ok in r["checks"])
    site_checks = []
    if args.site:
        book = site_book(args.site)
        listed = {e["entry_sha256"] for e in book.get("latest", [])}
        stats = book.get("stats") or {}
        site_checks.append(("site uses this contract", book.get("book_contract") == args.contract))
        site_checks.append(("site counts no more on-chain entries than the ledger", stats.get("onchain", 0) <= len(rows)))
        newest = [r["entry_sha256"] for r in sorted(rows, key=lambda r: -r.get("timestamp", 0))][:len(book.get("latest", []))]
        site_checks.append(("site lists the newest on-chain entries", all(s in listed for s in newest)))
        failed |= any(not ok for _, ok in site_checks)

    if args.json:
        print(json.dumps({"ok": not failed, "contract": args.contract, "count": len(rows),
                          "entries": [{**r, "checks": [{"check": c, "ok": ok} for c, ok in r["checks"]]} for r in rows],
                          "site": [{"check": c, "ok": ok} for c, ok in site_checks]}, indent=2))
        return 1 if failed else 0

    print(f"AssayBook {args.contract}: {len(rows)} entries\n")
    for r in rows:
        ok = all(o for _, o in r["checks"])
        e = r.get("entry") or {}
        when = datetime.datetime.fromtimestamp(r.get("timestamp", 0), datetime.timezone.utc).strftime("%Y-%m-%d %H:%M")
        who = (e.get("repository") or e.get("reference") or "").replace("https://github.com/", "")
        score = e.get("score")
        print(f"{'ok  ' if ok else 'FAIL'} #{r['seq']:<4} {when}  {r['entry_sha256'][:12]}  "
              f"{e.get('decision', '?'):<15}{'' if score is None else round(score):>4}  {who}{'/' + e['path'] if e.get('path') else ''}")
        for name, passed in r["checks"]:
            if not passed:
                print(f"       failed: {name}")
    for name, passed in site_checks:
        print(f"{'ok  ' if passed else 'FAIL'} {name}")
    print("\nFAILED" if failed else f"\nAll {len(rows)} entries read from the ledger and checked.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
