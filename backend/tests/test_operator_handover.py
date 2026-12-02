"""The demo operator's host-generated key and the on-chain handover of the demo's roles."""

from __future__ import annotations

from fastapi.testclient import TestClient
from stellar_sdk import Keypair

from backend.app import api
from backend.app.services import demo_flow, operator_handover


def test_the_operator_key_is_derived_from_the_host_seed_and_only_from_it(monkeypatch):
    monkeypatch.delenv("DEMO_OPERATOR_SECRET", raising=False)
    monkeypatch.delenv(operator_handover.SEED_ENV, raising=False)
    assert operator_handover.derived_secret() == ""
    monkeypatch.setenv(operator_handover.SEED_ENV, "seed-one")
    first = operator_handover.derived_secret()
    assert Keypair.from_secret(first).public_key.startswith("G")
    assert operator_handover.derived_secret() == first  # stable across restarts
    monkeypatch.setenv(operator_handover.SEED_ENV, "seed-two")
    assert operator_handover.derived_secret() != first


def test_an_explicit_secret_wins_over_the_seed(monkeypatch):
    explicit = Keypair.random().secret
    monkeypatch.setenv(operator_handover.SEED_ENV, "seed-one")
    monkeypatch.setenv("DEMO_OPERATOR_SECRET", explicit)
    assert demo_flow._operator_secret() == explicit
    monkeypatch.delenv("DEMO_OPERATOR_SECRET")
    assert demo_flow._operator_secret() == operator_handover.derived_secret()


def test_the_roles_route_reads_the_ledger_and_never_returns_the_secret(monkeypatch):
    monkeypatch.delenv("DEMO_OPERATOR_SECRET", raising=False)
    monkeypatch.setenv(operator_handover.SEED_ENV, "seed-three")
    secret = operator_handover.derived_secret()
    public = Keypair.from_secret(secret).public_key
    seen = []

    def roles(pk):
        seen.append(pk)
        return {"operator": pk, "registry_admin": pk, "book_operator": pk, "validator_active_from": 1,
                "holds_all_roles": True}

    monkeypatch.setattr(operator_handover, "roles_sync", roles)
    api._ROLES_CACHE.clear()
    body = TestClient(api.app, client=("192.0.2.95", 50000)).get("/api/v1/demo/operator").json()
    assert seen == [public] and body["operator"] == public and body["holds_all_roles"]
    assert body["key_source"] == "host_generated_seed"
    assert secret not in str(body) and "seed-three" not in str(body)


def test_only_roles_proposed_to_this_key_are_accepted(monkeypatch):
    keypair = Keypair.random()
    other = Keypair.random().public_key
    pending = {"pending_admin": keypair.public_key, "pending_operator": other}
    invoked = []

    class Tx:
        class send_transaction_response:
            hash = "f" * 64

        def sign_and_submit(self):
            return None

    class Client:
        def __init__(self, contract, rpc, passphrase):
            self.contract = contract

        def invoke(self, fn, args, source=None, signer=None, submit_timeout=None):
            invoked.append((self.contract, fn, signer.public_key))
            return Tx()

    monkeypatch.setattr(operator_handover, "_fund_if_missing", lambda pk: None)
    monkeypatch.setattr(operator_handover, "_contracts", lambda: {"rpc": "r", "passphrase": "p",
                                                                  "registry": "CREG", "assay_book": "CBOOK"})
    monkeypatch.setattr(operator_handover, "_read", lambda contract, fn, args, c, source: pending[fn])
    import stellar_sdk.contract
    monkeypatch.setattr(stellar_sdk.contract, "ContractClient", Client)
    sent = operator_handover.accept_pending_roles_sync(keypair.secret)
    assert invoked == [("CREG", "accept_admin", keypair.public_key)]
    assert [s["function"] for s in sent] == ["accept_admin"]
