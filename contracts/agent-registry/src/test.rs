extern crate std;

use super::*;
use soroban_sdk::{
    symbol_short,
    testutils::{Address as _, AuthorizedFunction, Ledger as _, MockAuth, MockAuthInvoke},
    Address, BytesN, Env, IntoVal, String,
};

fn b32(env: &Env, value: u8) -> BytesN<32> {
    BytesN::from_array(env, &[value; 32])
}

#[test]
fn registration_requests_exact_owner_authorization() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract_id = env.register(AgentRegistry, (&admin, &0u64));
    let client = AgentRegistryClient::new(&env, &contract_id);
    let owner = Address::generate(&env);
    let agent_id = b32(&env, 40);

    client.reg_agent(
        &owner,
        &agent_id,
        &String::from_str(&env, "ipfs://agent"),
        &b32(&env, 41),
        &b32(&env, 42),
        &1,
    );

    let auths = env.auths();
    assert_eq!(auths.len(), 1);
    assert_eq!(auths[0].0, owner);
    match &auths[0].1.function {
        AuthorizedFunction::Contract((authorized_contract, function, args)) => {
            assert_eq!(authorized_contract, &contract_id);
            assert_eq!(function, &symbol_short!("reg_agent"));
            assert_eq!(args.len(), 6);
        }
        _ => panic!("unexpected authorization function"),
    }
    assert!(auths[0].1.sub_invocations.is_empty());
}

#[test]
fn full_validation_and_unique_review_flow() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract_id = env.register(AgentRegistry, (&admin, &0u64));
    let client = AgentRegistryClient::new(&env, &contract_id);
    let owner = Address::generate(&env);
    let requester = Address::generate(&env);
    let validator = Address::generate(&env);
    let reviewer = Address::generate(&env);
    let agent_id = b32(&env, 1);
    let req_id = b32(&env, 2);

    client.set_valid(&admin, &validator, &true);
    client.set_reviewer(&admin, &reviewer, &true);
    client.reg_agent(
        &owner,
        &agent_id,
        &String::from_str(&env, "ipfs://agent"),
        &b32(&env, 3),
        &b32(&env, 4),
        &1,
    );
    client.req_valid(&requester, &req_id, &agent_id, &validator);
    let done = client.respond(
        &validator,
        &req_id,
        &88,
        &String::from_str(&env, "ipfs://report"),
        &b32(&env, 5),
    );
    assert_eq!(done.state, ValState::Complete);
    assert_eq!(done.score, 88);

    client.review(&reviewer, &req_id, &91);
    assert_eq!(client.avg_score(&agent_id), 91);
}

#[test]
#[should_panic(expected = "Error(Contract, #9)")]
fn assigned_validator_cannot_be_replaced() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract_id = env.register(AgentRegistry, (&admin, &0u64));
    let client = AgentRegistryClient::new(&env, &contract_id);
    let owner = Address::generate(&env);
    let requester = Address::generate(&env);
    let validator = Address::generate(&env);
    let attacker = Address::generate(&env);
    let agent_id = b32(&env, 10);
    let req_id = b32(&env, 11);

    client.set_valid(&admin, &validator, &true);
    client.set_valid(&admin, &attacker, &true);
    client.reg_agent(
        &owner,
        &agent_id,
        &String::from_str(&env, "ipfs://agent"),
        &b32(&env, 12),
        &b32(&env, 13),
        &1,
    );
    client.req_valid(&requester, &req_id, &agent_id, &validator);
    client.respond(
        &attacker,
        &req_id,
        &100,
        &String::from_str(&env, "ipfs://fake"),
        &b32(&env, 14),
    );
}

#[test]
#[should_panic(expected = "Error(Contract, #10)")]
fn reviewer_cannot_double_count() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract_id = env.register(AgentRegistry, (&admin, &0u64));
    let client = AgentRegistryClient::new(&env, &contract_id);
    let owner = Address::generate(&env);
    let requester = Address::generate(&env);
    let validator = Address::generate(&env);
    let reviewer = Address::generate(&env);
    let agent_id = b32(&env, 20);
    let req_id = b32(&env, 21);

    client.set_valid(&admin, &validator, &true);
    client.set_reviewer(&admin, &reviewer, &true);
    client.reg_agent(
        &owner,
        &agent_id,
        &String::from_str(&env, "ipfs://agent"),
        &b32(&env, 22),
        &b32(&env, 23),
        &1,
    );
    client.req_valid(&requester, &req_id, &agent_id, &validator);
    client.respond(
        &validator,
        &req_id,
        &80,
        &String::from_str(&env, "ipfs://report"),
        &b32(&env, 24),
    );
    client.review(&reviewer, &req_id, &50);
    client.review(&reviewer, &req_id, &99);
}

#[test]
#[should_panic(expected = "Error(Contract, #12)")]
fn unapproved_reviewer_cannot_change_reputation() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract_id = env.register(AgentRegistry, (&admin, &0u64));
    let client = AgentRegistryClient::new(&env, &contract_id);
    let owner = Address::generate(&env);
    let requester = Address::generate(&env);
    let validator = Address::generate(&env);
    let attacker = Address::generate(&env);
    let agent_id = b32(&env, 30);
    let req_id = b32(&env, 31);

    client.set_valid(&admin, &validator, &true);
    client.reg_agent(
        &owner,
        &agent_id,
        &String::from_str(&env, "ipfs://agent"),
        &b32(&env, 32),
        &b32(&env, 33),
        &1,
    );
    client.req_valid(&requester, &req_id, &agent_id, &validator);
    client.respond(
        &validator,
        &req_id,
        &80,
        &String::from_str(&env, "ipfs://report"),
        &b32(&env, 34),
    );
    client.review(&attacker, &req_id, &100);
}

#[test]
#[should_panic(expected = "Error(Contract, #15)")]
fn zero_report_hash_is_rejected() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract_id = env.register(AgentRegistry, (&admin, &0u64));
    let client = AgentRegistryClient::new(&env, &contract_id);
    let owner = Address::generate(&env);
    let requester = Address::generate(&env);
    let validator = Address::generate(&env);
    let agent_id = b32(&env, 50);
    let req_id = b32(&env, 51);

    client.set_valid(&admin, &validator, &true);
    client.reg_agent(
        &owner,
        &agent_id,
        &String::from_str(&env, "ipfs://agent"),
        &b32(&env, 52),
        &b32(&env, 53),
        &1,
    );
    client.req_valid(&requester, &req_id, &agent_id, &validator);
    client.respond(
        &validator,
        &req_id,
        &80,
        &String::from_str(&env, "ipfs://report"),
        &BytesN::from_array(&env, &[0; 32]),
    );
}

#[test]
fn response_cannot_attest_to_changed_agent_version() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let id = env.register(AgentRegistry, (&admin, &0u64));
    let c = AgentRegistryClient::new(&env, &id);
    let owner = Address::generate(&env);
    let validator = Address::generate(&env);
    c.set_valid(&admin, &validator, &true);
    c.reg_agent(
        &owner,
        &b32(&env, 1),
        &String::from_str(&env, "ipfs://old"),
        &b32(&env, 2),
        &b32(&env, 3),
        &1,
    );
    let request = c.req_valid(&owner, &b32(&env, 4), &b32(&env, 1), &validator);
    assert_eq!(request.version, 1);
    c.upd_agent(
        &owner,
        &b32(&env, 1),
        &String::from_str(&env, "ipfs://new"),
        &b32(&env, 5),
        &b32(&env, 6),
        &2,
    );
    assert!(c
        .try_respond(
            &validator,
            &b32(&env, 4),
            &90,
            &String::from_str(&env, "ipfs://report"),
            &b32(&env, 7)
        )
        .is_err());
}

#[test]
fn constructor_prevents_initialization_takeover() {
    let env = Env::default();
    env.mock_all_auths();
    let admin = Address::generate(&env);
    let contract_id = env.register(AgentRegistry, (&admin, &0u64));
    let c = AgentRegistryClient::new(&env, &contract_id);
    let attacker = Address::generate(&env);
    assert!(c.try_init(&attacker, &0u64).is_err());
    assert!(c.try_set_valid(&attacker, &attacker, &true).is_err());
}

fn register_with_delay(env: &Env, delay: u64) -> (Address, AgentRegistryClient<'_>) {
    let admin = Address::generate(env);
    let id = env.register(AgentRegistry, (&admin, &delay));
    (admin, AgentRegistryClient::new(env, &id))
}

#[test]
fn a_new_validator_waits_out_the_delay_before_it_can_be_assigned() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = 1_000_000);
    let (admin, c) = register_with_delay(&env, 3_600);
    let validator = Address::generate(&env);
    let owner = Address::generate(&env);
    let agent_id = b32(&env, 61);
    c.reg_agent(
        &owner,
        &agent_id,
        &String::from_str(&env, "ipfs://a"),
        &b32(&env, 62),
        &b32(&env, 63),
        &1,
    );

    c.set_valid(&admin, &validator, &true);
    assert_eq!(c.validator_delay(), 3_600);
    assert_eq!(c.validator_from(&validator), Some(1_003_600));
    assert!(!c.is_valid(&validator));
    assert_eq!(
        c.try_req_valid(&owner, &b32(&env, 64), &agent_id, &validator)
            .err()
            .unwrap()
            .unwrap(),
        Error::NotValidator.into()
    );

    env.ledger().with_mut(|l| l.timestamp = 1_003_599);
    assert!(!c.is_valid(&validator));
    env.ledger().with_mut(|l| l.timestamp = 1_003_600);
    assert!(c.is_valid(&validator));
    c.req_valid(&owner, &b32(&env, 64), &agent_id, &validator);
}

#[test]
fn approving_again_does_not_reset_or_shorten_the_schedule() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = 50);
    let (admin, c) = register_with_delay(&env, 100);
    let validator = Address::generate(&env);
    c.set_valid(&admin, &validator, &true);
    env.ledger().with_mut(|l| l.timestamp = 120);
    c.set_valid(&admin, &validator, &true);
    assert_eq!(c.validator_from(&validator), Some(150));
}

#[test]
fn removing_a_validator_is_immediate_and_reapproval_waits_again() {
    let env = Env::default();
    env.mock_all_auths();
    env.ledger().with_mut(|l| l.timestamp = 10);
    let (admin, c) = register_with_delay(&env, 60);
    let validator = Address::generate(&env);
    c.set_valid(&admin, &validator, &true);
    env.ledger().with_mut(|l| l.timestamp = 100);
    assert!(c.is_valid(&validator));

    c.set_valid(&admin, &validator, &false);
    assert!(!c.is_valid(&validator));
    assert_eq!(c.validator_from(&validator), None);

    c.set_valid(&admin, &validator, &true);
    assert_eq!(c.validator_from(&validator), Some(160));
    assert!(!c.is_valid(&validator));
}

#[test]
fn the_delay_is_bounded_at_deployment() {
    let env = Env::default();
    let admin = Address::generate(&env);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        env.mock_all_auths();
        env.register(AgentRegistry, (&admin, &(MAX_VALIDATOR_DELAY + 1)))
    }));
    assert!(result.is_err());
}

#[test]
fn admin_change_needs_the_new_admin_to_accept() {
    let env = Env::default();
    env.mock_all_auths();
    let (admin, c) = register_with_delay(&env, 0);
    let next = Address::generate(&env);
    let validator = Address::generate(&env);

    assert_eq!(
        c.try_accept_admin().err().unwrap().unwrap(),
        Error::NoPending.into()
    );
    c.propose_admin(&admin, &next);
    assert_eq!(c.pending_admin(), Some(next.clone()));
    assert_eq!(c.admin(), admin);

    c.accept_admin();
    assert_eq!(env.auths()[0].0, next);
    assert_eq!(c.admin(), next);
    assert_eq!(c.pending_admin(), None);

    // The old admin is out; the new one manages validators.
    assert_eq!(
        c.try_set_valid(&admin, &validator, &true)
            .err()
            .unwrap()
            .unwrap(),
        Error::Unauthorized.into()
    );
    c.set_valid(&next, &validator, &true);
    assert!(c.is_valid(&validator));
}

#[test]
fn only_the_admin_can_propose_and_only_the_proposed_can_accept() {
    let env = Env::default();
    env.mock_all_auths();
    let (admin, c) = register_with_delay(&env, 0);
    let next = Address::generate(&env);
    let stranger = Address::generate(&env);

    assert_eq!(
        c.try_propose_admin(&stranger, &stranger)
            .err()
            .unwrap()
            .unwrap(),
        Error::Unauthorized.into()
    );
    c.propose_admin(&admin, &next);

    env.mock_auths(&[MockAuth {
        address: &stranger,
        invoke: &MockAuthInvoke {
            contract: &c.address,
            fn_name: "accept_admin",
            args: ().into_val(&env),
            sub_invokes: &[],
        },
    }]);
    assert!(c.try_accept_admin().is_err());
    assert_eq!(c.admin(), admin);
}
