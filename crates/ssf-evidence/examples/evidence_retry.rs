//! Verify one risk signal before and after its evidence becomes available.
//! Both keys are ephemeral. The transmitter stays in monitor mode.

use dsse::Ed25519Signer;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::json;
use ssf_evidence::evidence::{IN_TOTO_PAYLOAD_TYPE, STATEMENT_TYPE};
use ssf_evidence::{
    Action, Code, Emission, EvidencePolicy, EvidenceRef, EvidenceTrust, MapResolver,
    MemoryJtiLedger, Principal, RISK_LEVEL_CHANGE, ReceiverConfig, RiskLevel, Signal, SigningKey,
    Stream, Subject, SubjectId, Transmitter, subject_descriptor, verify_set,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "https://receiver.example.test";
const URI: &str = "https://issuer.example.test/evidence/42";
const PREDICATE: &str = "https://issuer.example.test/risk/v1";

fn seed() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| "randomness unavailable")?;
    Ok(bytes)
}

fn issue(key: SigningKey, witness: &Ed25519Signer) -> Result<(String, Vec<u8>)> {
    let subject = Subject {
        agent: Some(SubjectId::Opaque {
            id: "agent-42".into(),
        }),
        ..Subject::default()
    };
    let statement = serde_json::to_vec(&json!({
        "_type": STATEMENT_TYPE,
        "subject": [subject_descriptor(&subject.to_sub_id()?)?],
        "predicateType": PREDICATE,
        "predicate": { "reason": "unusual location" }
    }))?;
    let envelope = dsse::sign_with(IN_TOTO_PAYLOAD_TYPE, &statement, &[witness])?.to_json()?;
    let signal = Signal {
        subject,
        action: Action::ChangeRisk {
            principal: Principal::Agent,
            current: RiskLevel::High,
            previous: None,
            reason: None,
        },
        evidence: EvidenceRef::for_envelope(&envelope, URI),
        txn: None,
        event_timestamp: None,
    };
    let stream = Stream {
        stream_id: "demo".into(),
        audience: AUDIENCE.into(),
        events_delivered: vec![RISK_LEVEL_CHANGE.into()],
    };
    let mut issuer = Transmitter::new(ISSUER, key, stream);
    let Emission::Monitored(record) = issuer.emit(&signal, 1_800_000_000)? else {
        return Err("expected a monitored event".into());
    };
    Ok((record.token.ok_or("no signed token")?, envelope))
}

fn main() -> Result<()> {
    let key = SigningKey::ed25519_from_seed(&seed()?)?.with_kid("issuer");
    let witness = Ed25519Signer::from_bytes(&seed()?)?.with_key_id("witness");
    // A real receiver configures these trust anchors independently of the event.
    let receiver = ReceiverConfig {
        issuer: ISSUER.into(),
        audience: AUDIENCE.into(),
        keys: vec![key.ed25519_verifying_key().ok_or("missing issuer key")?],
        evidence: EvidenceTrust {
            keys: vec![Box::new(witness.verifier())],
            threshold: 1,
            predicate_types: Some(vec![PREDICATE.into()]),
        },
        evidence_policy: EvidencePolicy::Required,
    };
    let (token, envelope) = issue(key, &witness)?;
    let mut resolver = MapResolver::new();
    let ledger = MemoryJtiLedger::new();

    let missing = verify_set(&token, &receiver, &resolver, &ledger)
        .err()
        .ok_or("accepted without evidence")?;
    assert_eq!(missing.code, Code::EvidenceUnresolved);
    println!("Hold for evidence ({})", missing.code);

    // The failed lookup did not consume the token. Retry the very same bytes.
    resolver.insert(URI, envelope);
    let event = verify_set(&token, &receiver, &resolver, &ledger)?;
    assert_eq!(event.event_type, RISK_LEVEL_CHANGE);
    assert_eq!(event.event["current_level"], "HIGH");
    assert!(event.evidence.is_some() && event.revocation.is_none());
    println!("Review the agent's HIGH risk signal once");

    let replay = verify_set(&token, &receiver, &resolver, &ledger)
        .err()
        .ok_or("accepted a replay")?;
    assert_eq!(replay.code, Code::SetJtiReplayed);
    println!("Take no further action ({})", replay.code);
    Ok(())
}
