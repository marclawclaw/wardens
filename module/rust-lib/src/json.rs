//! The program's records as JSON, and what callers send. Bytes are hex, and amounts are decimal strings.
use serde::Deserialize;
use serde_json::{json, Value};
use wardens_core::bond::Registration;
use wardens_core::cohort::{Cohort, Phase, Standing};
use wardens_core::message::{Instruction, Outcome};
use wardens_core::program::{Action, Caller, EventType, Extension, Head, Request, Secret, State};
use wardens_core::release::{Event, Gift};
use wardens_core::tokens::Asset;
use wardens_core::AccountId;
use wardens_node::audit::{action, shown};

use crate::bytes32;

fn caller(caller: &Caller) -> Value {
    match caller {
        Caller::Account(account) => json!({ "account": hex::encode(account) }),
        Caller::Program(program) => json!({ "program": hex::encode(program) }),
    }
}

pub fn secret(secret: &Secret) -> Value {
    let state = match &secret.state {
        State::Pending { since, .. } => json!({ "state": "pending", "since": since }),
        State::Assigned { cohort, since, .. } => json!({ "state": "assigned", "cohort": cohort, "since": since }),
        State::Active { cohort, run, item, key } => {
            json!({ "state": "active", "cohort": cohort, "run": run, "item": item, "key": hex::encode(key) })
        }
        State::Over { cohort, run, item, key } => {
            json!({ "state": "over", "cohort": cohort, "run": run, "item": item, "key": hex::encode(key) })
        }
    };
    json!({
        "requester": caller(&secret.requester),
        "extension": hex::encode(secret.extension),
        "events": secret.events,
        "recipient": shown(&secret.recipient),
        "value": secret.value.to_string(),
        "context": hex::encode(secret.context),
        "state": state,
        "lastEvent": secret.last,
    })
}

pub fn warden(registration: &Registration) -> Value {
    json!({
        "bond": registration.bond.to_string(),
        "unbonding": registration.unbonding.map(|unbonding| {
            json!({ "amount": unbonding.amount.to_string(), "ready": unbonding.ready })
        }),
        "shareKey": hex::encode(registration.share_key),
        "away": registration.away,
        "inPool": registration.place.is_some(),
    })
}

pub fn cohort(cohort: &Cohort) -> Value {
    let seats = cohort.seats.iter().map(|warden| {
        let standing = match warden.standing {
            Standing::Seated => "seated",
            Standing::Lost => "lost",
            Standing::Excluded => "excluded",
        };
        json!({ "account": hex::encode(warden.account), "standing": standing })
    });
    json!({
        "phase": match cohort.phase {
            Phase::Gathering { .. } => "gathering",
            Phase::Open => "open",
            Phase::Closed => "closed",
            Phase::Void => "void",
        },
        "seats": seats.collect::<Vec<_>>(),
        "held": cohort.held.to_string(),
        "runs": cohort.runs,
        "busy": cohort.busy,
    })
}

pub fn program(head: &Head) -> Value {
    let config = &head.config;
    json!({
        "n": config.params.n(),
        "t": config.params.t(),
        "quorum": config.quorum,
        "asset": match config.asset {
            Asset::Native => json!("native"),
            Asset::Token { definition, .. } => json!({ "token": hex::encode(definition) }),
        },
        "seatBond": config.seat_bond.to_string(),
        "leastBond": config.least_stake().to_string(),
        "fine": config.fine.to_string(),
        "wardenSlots": head.slots,
        "cohorts": head.cohorts,
        "secrets": head.requests,
        "events": head.events,
        "beacons": head.beacons,
    })
}

pub fn outcome(outcome: &Outcome) -> Value {
    match outcome {
        Outcome::Id(id) => json!({ "id": hex::encode(id) }),
        Outcome::Number(number) => json!({ "number": number }),
        _ => Value::Null,
    }
}

pub fn amount(text: &str) -> Result<u128, String> {
    text.trim().parse().map_err(|_| format!("{text:?} is not an amount"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum CallerJson {
    Account(String),
    Program(String),
}

impl CallerJson {
    fn read(self) -> Result<Caller, String> {
        Ok(match self {
            Self::Account(account) => Caller::Account(bytes32(&account)?),
            Self::Program(program) => Caller::Program(bytes32(&program)?),
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExtensionJson {
    requesters: Vec<CallerJson>,
    events: Vec<EventJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct EventJson {
    action: String,
    raiser: CallerJson,
}

/// `{ "requesters": [caller], "events": [{ "action": "release" | "releaseToNamed" | "derive" | "retire", "raiser": caller }] }`,
/// where a caller is `{ "account": hex }` or `{ "program": hex }`.
pub fn extension(text: &str) -> Result<Extension, String> {
    let read: ExtensionJson = serde_json::from_str(text).map_err(|error| format!("not an extension: {error}"))?;
    let event = |event: EventJson| {
        let action = match event.action.as_str() {
            "release" => Action::Release,
            "releaseToNamed" => Action::ReleaseToNamed,
            "derive" => Action::Derive,
            "retire" => Action::Retire,
            other => return Err(format!("there is no action {other:?}")),
        };
        Ok(EventType { action, raiser: event.raiser.read()? })
    };
    Ok(Extension {
        requesters: read.requesters.into_iter().map(CallerJson::read).collect::<Result<_, _>>()?,
        events: read.events.into_iter().map(event).collect::<Result<_, _>>()?,
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestJson {
    extension: String,
    events: Vec<u8>,
    recipient: String,
    value: String,
    context: String,
}

/// `{ "extension": hex, "events": [position], "recipient": hex, "value": decimal, "context": hex }`.
pub fn request(text: &str, payer: AccountId) -> Result<Request, String> {
    let read: RequestJson = serde_json::from_str(text).map_err(|error| format!("not a request: {error}"))?;
    Ok(Request {
        extension: bytes32(&read.extension)?,
        events: read.events,
        recipient: bytes32(&read.recipient)?,
        value: amount(&read.value)?,
        context: bytes32(&read.context)?,
        payer,
        // The module names the latest when it sends the request.
        capacities: [0; 32],
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RaiseJson {
    secret: String,
    event: u8,
    #[serde(default)]
    point: Option<String>,
}

/// `{ "secret": hex, "event": position, "point"?: hex }`.
pub fn raise(text: &str, payer: AccountId) -> Result<Instruction, String> {
    let read: RaiseJson = serde_json::from_str(text).map_err(|error| format!("not an event: {error}"))?;
    let point = read.point.as_deref().map(bytes32).transpose()?;
    Ok(Instruction::RaiseEvent { secret: bytes32(&read.secret)?, kind: read.event, point, payer })
}

/// An event and the parts given for it.
pub fn event(event: &Event, gifts: &[Gift]) -> Value {
    let parts =
        gifts.iter().map(|gift| json!({ "seat": gift.given.seat(), "at": gift.at, "wrong": gift.bad.is_some() }));
    json!({
        "secret": hex::encode(event.secret),
        "event": event.kind,
        "action": action(event.action),
        "point": shown(&event.point),
        "since": event.since,
        "due": event.due,
        "previous": event.previous,
        "cohort": event.cohort,
        "parts": parts.collect::<Vec<_>>(),
        "done": event.done.is_some(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_callers_send_is_read() {
        let (one, two) = ("01".repeat(32), "02".repeat(32));
        let text = format!(
            r#"{{ "requesters": [{{ "account": "{one}" }}], "events": [{{ "action": "release", "raiser": {{ "program": "{two}" }} }}] }}"#
        );
        let expected = Extension {
            requesters: vec![Caller::Account([1; 32])],
            events: vec![EventType { action: Action::Release, raiser: Caller::Program([2; 32]) }],
        };
        assert_eq!(extension(&text), Ok(expected));
        assert!(extension(&text.replace("release", "burn")).is_err());
        let text = format!(
            r#"{{ "extension": "{one}", "events": [0], "recipient": "{two}", "value": "340282366920938463463374607431768211455", "context": "{one}" }}"#
        );
        let read = request(&text, [3; 32]).unwrap();
        assert_eq!((read.value, read.payer, read.recipient), (u128::MAX, [3; 32], [2; 32]));
        assert!(request(&text.replace("3402", "-402"), [3; 32]).is_err());
        let text = format!(r#"{{ "secret": "{one}", "event": 2 }}"#);
        assert_eq!(
            raise(&text, [3; 32]),
            Ok(Instruction::RaiseEvent { secret: [1; 32], kind: 2, point: None, payer: [3; 32] })
        );
        let text = format!(r#"{{ "secret": "{one}", "event": 2, "point": "{two}" }}"#);
        assert_eq!(
            raise(&text, [3; 32]),
            Ok(Instruction::RaiseEvent { secret: [1; 32], kind: 2, point: Some([2; 32]), payer: [3; 32] })
        );
        assert!(raise(&text.replace("point", "key"), [3; 32]).is_err());
    }
}
