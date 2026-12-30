//! The program's records as JSON, and what callers send. Bytes are hex, and amounts are decimal strings.
use serde::Deserialize;
use serde_json::{json, Value};
use wardens_core::bond::Registration;
use wardens_core::cohort::{Cohort, Phase, Standing};
use wardens_core::message::{Instruction, Outcome};
use wardens_core::program::{Action, Actions, Caller, Head, Request, Secret, State};
use wardens_core::release::{Event, Gift, Given};
use wardens_core::tokens::Asset;
use wardens_core::AccountId;
use wardens_node::audit::{action, shown};
use wardens_threshold::derive;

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
        "raiser": caller(&secret.raiser),
        "actions": secret.actions.list().map(action).collect::<Vec<_>>(),
        "payer": hex::encode(secret.payer),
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

fn read_action(name: &str) -> Result<Action, String> {
    Action::ALL.into_iter().find(|known| action(*known) == name).ok_or_else(|| format!("there is no action {name:?}"))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RequestJson {
    actions: Vec<String>,
    #[serde(default)]
    raiser: Option<CallerJson>,
    recipient: String,
    value: String,
    context: String,
}

/// `{ "actions": ["release" | "releaseToNamed" | "derive" | "retire"], "raiser"?: caller, "recipient": hex,
/// "value": decimal, "context": hex }`, where a caller is `{ "account": hex }` or `{ "program": hex }`. Without a raiser,
/// whoever requests raises the secret's events.
pub fn request(text: &str, payer: AccountId) -> Result<Request, String> {
    let read: RequestJson = serde_json::from_str(text).map_err(|error| format!("not a request: {error}"))?;
    let actions: Vec<Action> = read.actions.iter().map(|name| read_action(name)).collect::<Result<_, _>>()?;
    Ok(Request {
        actions: Actions::of(&actions),
        raiser: read.raiser.map(CallerJson::read).transpose()?,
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
    action: String,
    #[serde(default)]
    point: Option<String>,
}

/// `{ "secret": hex, "action": "release" | "releaseToNamed" | "derive" | "retire", "point"?: hex }`.
pub fn raise(text: &str, payer: AccountId) -> Result<Instruction, String> {
    let read: RaiseJson = serde_json::from_str(text).map_err(|error| format!("not an event: {error}"))?;
    let point = read.point.as_deref().map(bytes32).transpose()?;
    let action = read_action(&read.action)?;
    Ok(Instruction::RaiseEvent { secret: bytes32(&read.secret)?, action, point, payer })
}

/// The secret times the event's point, once the parts that count are there. LEZ checked each when it was given.
fn derived(event: &Event, gifts: &[Gift]) -> Option<String> {
    let seats = event.done.as_ref().filter(|seats| event.action == Action::Derive && !seats.is_empty())?;
    let part = |seat: &_| {
        gifts.iter().find_map(|gift| match gift.given {
            Given::Part(part) if part.seat == *seat => Some(part),
            _ => None,
        })
    };
    let parts = seats.iter().map(part).collect::<Option<Vec<_>>>()?;
    Some(shown(derive::join(&parts).ok()?.as_bytes()))
}

/// An event and the parts given for it. `derived` is the value of a derivation that is done: the secret times `point`.
pub fn event(event: &Event, gifts: &[Gift]) -> Value {
    let parts =
        gifts.iter().map(|gift| json!({ "seat": gift.given.seat(), "at": gift.at, "wrong": gift.bad.is_some() }));
    json!({
        "secret": hex::encode(event.secret),
        "action": action(event.action),
        "point": shown(&event.point),
        "since": event.since,
        "due": event.due,
        "previous": event.previous,
        "cohort": event.cohort,
        "parts": parts.collect::<Vec<_>>(),
        "done": event.done.is_some(),
        "derived": derived(event, gifts),
    })
}

#[cfg(test)]
mod tests {
    use wardens_threshold::derive::Part;
    use wardens_threshold::Point;

    use super::*;

    #[test]
    fn a_derivation_that_is_over_has_its_value() {
        let mut encoded = [0x66; 32];
        encoded[0] = 0x58;
        let value = Point::from_bytes(encoded).unwrap();
        let part = Part { seat: 3, value, proof: borsh::from_slice(&[0; 64]).unwrap() };
        let gifts = [Gift { at: 1, bad: None, given: Given::Part(part) }];
        let mut raised = Event {
            secret: [1; 32],
            action: Action::Derive,
            point: encoded,
            since: 0,
            previous: None,
            cohort: 0,
            run: 0,
            item: 0,
            payer: [3; 32],
            due: 9,
            done: None,
        };
        assert_eq!(event(&raised, &gifts)["derived"], Value::Null);
        raised.done = Some(vec![3]);
        // One share of one is the secret, so its part is the value.
        assert_eq!(event(&raised, &gifts)["derived"], hex::encode(value.eighth()));
        raised.done = Some(vec![4]);
        assert_eq!(event(&raised, &gifts)["derived"], Value::Null);
        raised.done = Some(Vec::new());
        assert_eq!(event(&raised, &gifts)["derived"], Value::Null);
    }

    #[test]
    fn what_callers_send_is_read() {
        let (one, two) = ("01".repeat(32), "02".repeat(32));
        let text = format!(
            r#"{{ "actions": ["release", "retire"], "recipient": "{two}", "value": "340282366920938463463374607431768211455", "context": "{one}" }}"#
        );
        let read = request(&text, [3; 32]).unwrap();
        assert_eq!((read.value, read.payer, read.recipient), (u128::MAX, [3; 32], [2; 32]));
        assert_eq!((read.actions, read.raiser), (Actions::of(&[Action::Release, Action::Retire]), None));
        assert!(request(&text.replace("retire", "burn"), [3; 32]).is_err());
        let named = text.replace(r#""recipient""#, &format!(r#""raiser": {{ "program": "{two}" }}, "recipient""#));
        assert_eq!(request(&named, [3; 32]).unwrap().raiser, Some(Caller::Program([2; 32])));
        assert!(request(&text.replace("3402", "-402"), [3; 32]).is_err());
        let text = format!(r#"{{ "secret": "{one}", "action": "retire" }}"#);
        let retire = Instruction::RaiseEvent { secret: [1; 32], action: Action::Retire, point: None, payer: [3; 32] };
        assert_eq!(raise(&text, [3; 32]), Ok(retire));
        let text = format!(r#"{{ "secret": "{one}", "action": "derive", "point": "{two}" }}"#);
        let derive =
            Instruction::RaiseEvent { secret: [1; 32], action: Action::Derive, point: Some([2; 32]), payer: [3; 32] };
        assert_eq!(raise(&text, [3; 32]), Ok(derive));
        assert!(raise(&text.replace("point", "key"), [3; 32]).is_err());
    }
}
