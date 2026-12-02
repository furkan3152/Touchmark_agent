#![no_std]
//! The assay book on Stellar.
//!
//! Each audit the Touchmark demo runs is a small canonical JSON entry (see
//! `backend/app/services/assay_book.py`). The operator writes the entry's bytes here; the
//! contract computes their SHA-256 itself, refuses an entry it already holds, and keeps the
//! bytes with the ledger and close time they were written in. Entries are numbered in the
//! order they were stamped and are never changed or removed, so anyone can read the whole
//! book from the ledger, in order, without the website that wrote it.

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contractmeta, contracttype,
    panic_with_error, Address, Bytes, BytesN, Env, Vec,
};

contractmeta!(key = "name", val = "Touchmark Assay Book");
contractmeta!(key = "version", val = "1.0.0");
contractmeta!(
    key = "purpose",
    val = "append-only, content-addressed record of every Touchmark audit"
);

/// Entries are a few hundred bytes; the cap keeps one write well inside a transaction's limits.
pub const MAX_ENTRY_BYTES: u32 = 4_096;
/// The most hashes one `page` call returns.
pub const MAX_PAGE: u32 = 100;

const INSTANCE_TTL_MIN: u32 = 17_280;
const INSTANCE_TTL_EXTEND: u32 = 518_400;
const ENTRY_TTL_MIN: u32 = 518_400;

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Stamped {
    /// Position in the book, from 0.
    pub seq: u32,
    /// The canonical JSON entry, exactly as hashed.
    pub entry: Bytes,
    /// Ledger sequence and close time of the stamp: the ledger's clock, not the server's.
    pub ledger: u32,
    pub timestamp: u64,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Operator,
    PendingOperator,
    Count,
    Entry(BytesN<32>),
    At(u32),
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    NotInit = 1,
    Unauthorized = 2,
    Exists = 3,
    NotFound = 4,
    BadEntry = 5,
    NoPending = 6,
    Overflow = 7,
}

#[contractevent(topics = ["assay_book", "stamped"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryStamped {
    #[topic]
    pub entry_sha256: BytesN<32>,
    pub seq: u32,
}

#[contractevent(topics = ["assay_book", "op_proposed"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorProposed {
    pub current: Address,
    pub proposed: Address,
}

#[contractevent(topics = ["assay_book", "op_changed"])]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorChanged {
    pub previous: Address,
    pub operator: Address,
}

#[contract]
pub struct AssayBook;

#[contractimpl]
impl AssayBook {
    pub fn __constructor(env: Env, operator: Address) {
        env.storage().instance().set(&DataKey::Operator, &operator);
        env.storage().instance().set(&DataKey::Count, &0u32);
        Self::bump_instance(&env);
    }

    /// Write one entry. Only the operator can stamp; the hash is computed here, so the key an
    /// entry is stored under always matches its bytes.
    pub fn stamp(env: Env, entry: Bytes) -> BytesN<32> {
        let operator = Self::operator(env.clone());
        operator.require_auth();
        if entry.is_empty() || entry.len() > MAX_ENTRY_BYTES {
            panic_with_error!(&env, Error::BadEntry);
        }
        // A canonical entry is a JSON object.
        if entry.get(0) != Some(b'{') || entry.get(entry.len() - 1) != Some(b'}') {
            panic_with_error!(&env, Error::BadEntry);
        }
        let hash: BytesN<32> = env.crypto().sha256(&entry).into();
        let key = DataKey::Entry(hash.clone());
        if env.storage().persistent().has(&key) {
            panic_with_error!(&env, Error::Exists);
        }
        let seq: u32 = env.storage().instance().get(&DataKey::Count).unwrap_or(0);
        let next = seq
            .checked_add(1)
            .unwrap_or_else(|| panic_with_error!(&env, Error::Overflow));
        let record = Stamped {
            seq,
            entry,
            ledger: env.ledger().sequence(),
            timestamp: env.ledger().timestamp(),
        };
        env.storage().persistent().set(&key, &record);
        let at = DataKey::At(seq);
        env.storage().persistent().set(&at, &hash);
        env.storage().instance().set(&DataKey::Count, &next);
        Self::bump_entry(&env, &key);
        Self::bump_entry(&env, &at);
        Self::bump_instance(&env);
        EntryStamped {
            entry_sha256: hash.clone(),
            seq,
        }
        .publish(&env);
        hash
    }

    /// The entry stored under this SHA-256.
    pub fn entry(env: Env, entry_sha256: BytesN<32>) -> Stamped {
        let key = DataKey::Entry(entry_sha256);
        let record = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| panic_with_error!(&env, Error::NotFound));
        Self::bump_entry(&env, &key);
        record
    }

    /// Whether the book holds this hash.
    pub fn has(env: Env, entry_sha256: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::Entry(entry_sha256))
    }

    /// The hash stamped at position `seq`.
    pub fn hash_at(env: Env, seq: u32) -> BytesN<32> {
        let key = DataKey::At(seq);
        let hash = env
            .storage()
            .persistent()
            .get(&key)
            .unwrap_or_else(|| panic_with_error!(&env, Error::NotFound));
        Self::bump_entry(&env, &key);
        hash
    }

    /// Up to `limit` hashes (at most MAX_PAGE) starting at position `start`.
    pub fn page(env: Env, start: u32, limit: u32) -> Vec<BytesN<32>> {
        let count = Self::count(env.clone());
        let limit = limit.min(MAX_PAGE);
        let mut out = Vec::new(&env);
        let mut seq = start;
        while seq < count && out.len() < limit {
            out.push_back(Self::hash_at(env.clone(), seq));
            seq += 1;
        }
        out
    }

    pub fn count(env: Env) -> u32 {
        env.storage().instance().get(&DataKey::Count).unwrap_or(0)
    }

    pub fn operator(env: Env) -> Address {
        env.storage()
            .instance()
            .get(&DataKey::Operator)
            .unwrap_or_else(|| panic_with_error!(&env, Error::NotInit))
    }

    /// Step one of an operator change: the current operator names the next one.
    pub fn propose_operator(env: Env, proposed: Address) {
        let current = Self::operator(env.clone());
        current.require_auth();
        env.storage()
            .instance()
            .set(&DataKey::PendingOperator, &proposed);
        Self::bump_instance(&env);
        OperatorProposed { current, proposed }.publish(&env);
    }

    /// Step two: the proposed operator accepts with its own signature, so the book can never be
    /// handed to an address nobody controls.
    pub fn accept_operator(env: Env) {
        let proposed: Address = env
            .storage()
            .instance()
            .get(&DataKey::PendingOperator)
            .unwrap_or_else(|| panic_with_error!(&env, Error::NoPending));
        proposed.require_auth();
        let previous = Self::operator(env.clone());
        env.storage().instance().set(&DataKey::Operator, &proposed);
        env.storage().instance().remove(&DataKey::PendingOperator);
        Self::bump_instance(&env);
        OperatorChanged {
            previous,
            operator: proposed,
        }
        .publish(&env);
    }

    pub fn pending_operator(env: Env) -> Option<Address> {
        env.storage().instance().get(&DataKey::PendingOperator)
    }

    fn bump_instance(env: &Env) {
        env.storage()
            .instance()
            .extend_ttl(INSTANCE_TTL_MIN, INSTANCE_TTL_EXTEND);
    }

    fn bump_entry(env: &Env, key: &DataKey) {
        let max = env.storage().max_ttl();
        env.storage()
            .persistent()
            .extend_ttl(key, ENTRY_TTL_MIN, max);
    }
}

#[cfg(test)]
mod test;
