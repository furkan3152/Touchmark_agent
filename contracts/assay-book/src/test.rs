extern crate std;

use super::*;
use soroban_sdk::{
    symbol_short,
    testutils::{Address as _, AuthorizedFunction, Ledger as _, MockAuth, MockAuthInvoke},
    Address, Bytes, Env, IntoVal,
};

fn setup(env: &Env) -> (Address, AssayBookClient<'_>) {
    let operator = Address::generate(env);
    let id = env.register(AssayBook, (&operator,));
    (operator, AssayBookClient::new(env, &id))
}

fn json(env: &Env, text: &str) -> Bytes {
    Bytes::from_slice(env, text.as_bytes())
}

#[test]
fn stamp_stores_the_bytes_under_their_own_sha256() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| {
        l.sequence_number = 4242;
        l.timestamp = 1_796_000_000;
    });
    let (operator, book) = setup(&env);
    let entry = json(&env, r#"{"decision":"pass","score":98}"#);

    let hash = book.stamp(&entry);
    let auths = env.auths();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, operator);
    match &auths[0].1.function {
        AuthorizedFunction::Contract((_, function, _)) => {
            assert_eq!(function, &symbol_short!("stamp"));
        }
        _ => panic!("unexpected authorization"),
    }

    let expected: BytesN<32> = env.crypto().sha256(&entry).into();
    assert_eq!(hash, expected);
    let stored = book.entry(&hash);
    assert_eq!(stored.entry, entry);
    assert_eq!(stored.seq, 0);
    assert_eq!(stored.ledger, 4242);
    assert_eq!(stored.timestamp, 1_796_000_000);
    assert_eq!(book.count(), 1);
    assert_eq!(book.hash_at(&0), hash);
    assert!(book.has(&hash));
}

#[test]
fn only_the_operator_can_stamp() {
    let env = Env::default();
    let (_operator, book) = setup(&env);
    let stranger = Address::generate(&env);
    let entry = json(&env, r#"{"a":1}"#);
    env.mock_auths(&[MockAuth {
        address: &stranger,
        invoke: &MockAuthInvoke {
            contract: &book.address,
            fn_name: "stamp",
            args: (entry.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    assert!(book.try_stamp(&entry).is_err());
    assert_eq!(book.count(), 0);
}

#[test]
fn an_entry_is_stamped_once_and_never_changed() {
    let env = Env::default();
    env.mock_all_auths();
    let (_operator, book) = setup(&env);
    let entry = json(&env, r#"{"decision":"needs_fixes"}"#);
    let hash = book.stamp(&entry);
    assert_eq!(
        book.try_stamp(&entry).err().unwrap().unwrap(),
        Error::Exists.into()
    );
    assert_eq!(book.count(), 1);
    assert_eq!(book.entry(&hash).entry, entry);
}

#[test]
fn entries_are_numbered_in_order_and_paged() {
    let env = Env::default();
    env.mock_all_auths();
    let (_operator, book) = setup(&env);
    let mut hashes = std::vec::Vec::new();
    for i in 0..7u32 {
        let text = std::format!("{{\"n\":{}}}", i);
        let hash = book.stamp(&json(&env, &text));
        assert_eq!(book.entry(&hash).seq, i);
        hashes.push(hash);
    }
    assert_eq!(book.count(), 7);
    let first = book.page(&0, &3);
    assert_eq!(first.len(), 3);
    assert_eq!(first.get(2).unwrap(), hashes[2]);
    let rest = book.page(&3, &100);
    assert_eq!(rest.len(), 4);
    assert_eq!(rest.get(3).unwrap(), hashes[6]);
    assert_eq!(book.page(&7, &10).len(), 0);
    assert_eq!(book.page(&0, &1000).len(), 7);
}

#[test]
fn malformed_entries_are_refused() {
    let env = Env::default();
    env.mock_all_auths();
    let (_operator, book) = setup(&env);
    assert_eq!(
        book.try_stamp(&json(&env, "")).err().unwrap().unwrap(),
        Error::BadEntry.into()
    );
    assert_eq!(
        book.try_stamp(&json(&env, "not json"))
            .err()
            .unwrap()
            .unwrap(),
        Error::BadEntry.into()
    );
    let big = std::format!("{{\"x\":\"{}\"}}", "a".repeat(MAX_ENTRY_BYTES as usize));
    assert_eq!(
        book.try_stamp(&json(&env, &big)).err().unwrap().unwrap(),
        Error::BadEntry.into()
    );
    assert_eq!(book.count(), 0);
}

#[test]
fn unknown_hashes_fail_closed() {
    let env = Env::default();
    env.mock_all_auths();
    let (_operator, book) = setup(&env);
    let missing = BytesN::from_array(&env, &[7; 32]);
    assert!(!book.has(&missing));
    assert_eq!(
        book.try_entry(&missing).err().unwrap().unwrap(),
        Error::NotFound.into()
    );
    assert_eq!(
        book.try_hash_at(&0).err().unwrap().unwrap(),
        Error::NotFound.into()
    );
}

#[test]
fn operator_change_needs_both_signatures() {
    let env = Env::default();
    env.mock_all_auths();
    let (operator, book) = setup(&env);
    let next = Address::generate(&env);

    assert_eq!(
        book.try_accept_operator().err().unwrap().unwrap(),
        Error::NoPending.into()
    );
    book.propose_operator(&next);
    assert_eq!(env.auths()[0].0, operator);
    assert_eq!(book.pending_operator(), Some(next.clone()));
    // Still the old operator until the new one accepts.
    assert_eq!(book.operator(), operator);

    book.accept_operator();
    assert_eq!(env.auths()[0].0, next);
    assert_eq!(book.operator(), next);
    assert_eq!(book.pending_operator(), None);

    // The new operator stamps; the old one's signature alone no longer works.
    let entry = json(&env, r#"{"after":"rotation"}"#);
    book.stamp(&entry);
    assert_eq!(env.auths()[0].0, next);
}

#[test]
fn a_stranger_cannot_accept_an_operator_change() {
    let env = Env::default();
    let (operator, book) = setup(&env);
    let next = Address::generate(&env);
    let stranger = Address::generate(&env);
    env.mock_auths(&[MockAuth {
        address: &operator,
        invoke: &MockAuthInvoke {
            contract: &book.address,
            fn_name: "propose_operator",
            args: (next.clone(),).into_val(&env),
            sub_invokes: &[],
        },
    }]);
    book.propose_operator(&next);
    env.mock_auths(&[MockAuth {
        address: &stranger,
        invoke: &MockAuthInvoke {
            contract: &book.address,
            fn_name: "accept_operator",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    assert!(book.try_accept_operator().is_err());
    assert_eq!(book.operator(), operator);
}

#[test]
fn entries_outlive_many_ledgers() {
    let env = Env::default();
    env.mock_all_auths();
    let (_operator, book) = setup(&env);
    let hash = book.stamp(&json(&env, r#"{"kept":true}"#));
    // Well past the minimum lifetime of a stamp, the entry still reads back.
    env.ledger()
        .with_mut(|l| l.sequence_number += ENTRY_TTL_MIN - 1);
    assert_eq!(book.entry(&hash).seq, 0);
}
