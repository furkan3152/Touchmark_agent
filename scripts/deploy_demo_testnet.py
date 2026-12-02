"""Deploy the public demo contracts on Stellar TESTNET: registry, credential and assay book.

One Friendbot-funded operator is registry admin, the only approved validator and the assay
book's operator. Its secret stays in gitignored data/demo-operator-v2.json (mode 0600); the
public manifest goes to deployments/demo-testnet-v2.json. Never mainnet. Run from the
repository root after scripts/build_contracts.sh.

The registry is deployed with a validator activation delay (VALIDATOR_DELAY seconds of ledger
time): the operator's own approval as validator is scheduled at deployment and takes effect
once the delay has passed. The first deployment (v1, deployments/demo-testnet.json) keeps
its manifest as a record.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import requests
from stellar_sdk import Keypair, Network, SorobanServer, scval
from stellar_sdk.contract import ContractClient

RPC = "https://soroban-testnet.stellar.org"
NETWORK = Network.TESTNET_NETWORK_PASSPHRASE
KEY = Path("data/demo-operator-v2.json")
MANIFEST = Path("deployments/demo-testnet-v2.json")
WASM = Path("target/wasm32v1-none/release")
VALIDATOR_DELAY = 3600
CONTRACTS = (("registry", "agent_veritas_registry.wasm"),
             ("credential", "agent_veritas_credential.wasm"),
             ("assay_book", "touchmark_assay_book.wasm"))


def operator() -> Keypair:
    KEY.parent.mkdir(exist_ok=True)
    if not KEY.exists():
        fd = os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as handle:
            json.dump({"secret": Keypair.random().secret}, handle)
    keypair = Keypair.from_secret(json.loads(KEY.read_text())["secret"])
    account = requests.get(f"https://horizon-testnet.stellar.org/accounts/{keypair.public_key}", timeout=20)
    if account.status_code == 404:
        requests.get("https://friendbot.stellar.org", params={"addr": keypair.public_key}, timeout=60).raise_for_status()
    return keypair


def constructor(name: str, admin: Keypair, manifest: dict) -> list:
    if name == "registry":
        return [scval.to_address(admin.public_key), scval.to_uint64(VALIDATOR_DELAY)]
    if name == "credential":
        return [scval.to_address(manifest["contracts"]["registry"]["id"])]
    return [scval.to_address(admin.public_key)]


def main() -> None:
    admin = operator()
    manifest = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else {
        "schema": "touchmark.demo-deployment.v2", "network": "testnet", "rpc": RPC,
        "network_passphrase": NETWORK, "operator": admin.public_key, "contracts": {}, "transactions": [],
        "validator_delay_seconds": VALIDATOR_DELAY,
        "purpose": "Public demo (V2): audit a reference, stamp it in the on-chain assay book, and issue a "
                   "credential for a passing report. One operator is registry admin, validator and book "
                   "operator. If the audited commit names an owner, the owner signs the registration and "
                   "the credential is issued to that account; otherwise the credential names the operator.",
        "previous": "deployments/demo-testnet.json",
    }
    if manifest["operator"] != admin.public_key:
        raise SystemExit(f"{MANIFEST} belongs to another operator identity.")

    def save() -> None:
        MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")

    server = SorobanServer(RPC)
    for name, filename in CONTRACTS:
        if name in manifest["contracts"]:
            continue
        wasm = (WASM / filename).read_bytes()
        wasm_hash = ContractClient.upload_contract_wasm(wasm, admin.public_key, admin, server, network_passphrase=NETWORK)
        assert wasm_hash.hex() == hashlib.sha256(wasm).hexdigest()
        contract = ContractClient.create_contract(wasm_hash, admin.public_key, admin, server,
                                                  constructor_args=constructor(name, admin, manifest),
                                                  network_passphrase=NETWORK)
        manifest["contracts"][name] = {"id": contract, "wasm_sha256": wasm_hash.hex()}
        save()
        print(name, contract, flush=True)
    if not manifest.get("validator_scheduled"):
        client = ContractClient(manifest["contracts"]["registry"]["id"], RPC, NETWORK)
        address = scval.to_address(admin.public_key)
        tx = client.invoke("set_valid", [address, address, scval.to_bool(True)], source=admin.public_key,
                           signer=admin, submit_timeout=60)
        tx.sign_and_submit()
        manifest["transactions"].append({"function": "set_valid", "hash": tx.send_transaction_response.hash})
        active_from = client.invoke("validator_from", [address], source=admin.public_key).result()
        manifest["validator_scheduled"] = True
        manifest["validator_active_from"] = scval.to_native(active_from)
        save()
    print("Demo contracts ready:", MANIFEST, flush=True)


if __name__ == "__main__":
    main()
