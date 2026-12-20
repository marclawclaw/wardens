//! Checking a secret from outside: how its cohort was drawn, how its key was made, and what was done with it.
//!
//! An audit trusts LEZ for what its records say, and nobody for anything else. What it can compute again it does, rather
//! than rely on the program having done it. What is too large for LEZ comes in a [`Dossier`], from any warden of the
//! cohort, and is checked against LEZ.
use std::collections::BTreeSet;

use borsh::{BorshDeserialize, BorshSerialize};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::Serialize;
use serde_json::{json, Value};
use wardens_core::anchor::{self, Proposal, Run, Stage, MAX_BATCH};
use wardens_core::cohort::{Cohort, Standing};
use wardens_core::message::Instruction;
use wardens_core::pool::Proof;
use wardens_core::program::{order, Action, Beacon, Caller, Config, Extension, Head, Secret, Snapshot, State};
use wardens_core::release::{scope, Event, Gift, Given};
use wardens_core::transcript::{Anchor, Leaf, SignedDeal, Transcript};
use wardens_core::{draw, formation};
use wardens_threshold::derive::Derivation;
use wardens_threshold::release::{open_right_shares, Contribution, Opened, Release};
use wardens_threshold::{dkg, interpolate_public, EncryptionSecret, Point, PublicKeyPackage, Seat, SecretId};
use zeroize::Zeroizing;

use crate::ledger::{Ledger, Reader};
use crate::run::{batch_file, round};
use crate::{Node, Result};

/// What a secret's wardens keep about it, and LEZ has only digests of. None of it is secret: shares are encrypted.
#[derive(Clone, Debug, BorshSerialize, BorshDeserialize)]
pub struct Dossier {
    /// The places of the cohort's wardens in the pool that it was drawn from. `None` if whoever made this did not see the
    /// draw.
    pub draw: Option<Vec<Proof>>,
    /// The deals that the secret came from, with those of the others of its run.
    pub deals: Vec<SignedDeal>,
}

impl Dossier {
    /// More bytes than any dossier has. Who reads a file that others made refuses one that is larger: each point in it
    /// takes time to check.
    pub fn most(config: &Config) -> u64 {
        let (n, t) = (config.params.n() as u64, config.params.t() as u64);
        let dealt = 32 * (n + t) + 256;
        n * (4096 + MAX_BATCH as u64 * dealt)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Finding {
    Passed,
    Failed,
    /// Nothing says that it is wrong, and something is missing to say that it is right.
    Unknown,
}

#[derive(Clone, Debug, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub question: &'static str,
    pub finding: Finding,
    /// Why it failed, or what is missing.
    pub reason: Option<String>,
    pub evidence: Value,
}

#[derive(Clone, Debug, Serialize)]
pub struct Audit {
    pub secret: String,
    /// `P`, once there is one.
    pub key: Option<String>,
    /// Failed if any check did, and passed if all others did than the one that only the recipient can make.
    pub finding: Finding,
    pub checks: Vec<Check>,
}

/// Why a check did not pass.
enum Stop {
    Wrong(String),
    Missing(String),
    /// LEZ could not be read, so the audit says nothing.
    Unread(String),
}

impl From<String> for Stop {
    fn from(error: String) -> Self {
        Self::Unread(error)
    }
}

type Checked<T = Value> = std::result::Result<T, Stop>;

fn wrong<T>(reason: impl Into<String>) -> Checked<T> {
    Err(Stop::Wrong(reason.into()))
}

fn missing<T>(reason: impl Into<String>) -> Checked<T> {
    Err(Stop::Missing(reason.into()))
}

/// Where a secret's shares are.
#[derive(Clone, Copy)]
struct Place {
    cohort: u64,
    run: u64,
    item: u16,
    key: [u8; 32],
}

fn place(secret: &Secret) -> Option<Place> {
    match secret.state {
        State::Active { cohort, run, item, key } | State::Over { cohort, run, item, key } => {
            Some(Place { cohort, run, item, key })
        }
        State::Pending { .. } | State::Assigned { .. } => None,
    }
}

/// The batch that a secret is from, as a dossier has it and LEZ confirms it.
pub struct Origin {
    pub transcript: Transcript,
    pub publics: Vec<PublicKeyPackage>,
}

struct Auditor<'a> {
    reader: Reader<'a>,
    head: Head,
    id: SecretId,
    secret: Secret,
    dossier: Option<&'a Dossier>,
}

impl Auditor<'_> {
    fn place(&self) -> Checked<Place> {
        place(&self.secret).map_or_else(|| missing("no cohort has made the secret yet"), Ok)
    }

    /// Whether `number` is the beacon value that had to decide what began to wait at `since`.
    fn beacon(&self, number: u64, since: u64) -> Checked<[u8; 32]> {
        match self.reader.beacon_for(&self.head, since)? {
            Some((due, beacon)) if due == number => Ok(beacon.value),
            Some((due, _)) => wrong(format!("beacon value {number} was used, and {due} was due")),
            None => wrong(format!("beacon value {number} was used before one was due")),
        }
    }

    fn assignment(&self) -> Checked {
        let (State::Assigned { cohort, .. } | State::Active { cohort, .. } | State::Over { cohort, .. }) =
            self.secret.state
        else {
            return missing("the secret waits for a cohort");
        };
        let Some(drawn) = self.secret.drawn else { return wrong("LEZ does not say what the assignment went by") };
        let beacon = self.beacon(drawn.beacon, drawn.since)?;
        let Snapshot { capacities, .. } = self.reader.get(&drawn.capacities)?;
        if capacities.digest() != drawn.capacities {
            return wrong("the list of cohorts is not the one that the assignment went by");
        }
        let listed = capacities.0.len();
        let value = self.reader.get(&drawn.beacon)?;
        let order: Vec<_> = order(&self.id, &value, capacities).collect();
        let Some(position) = order.iter().position(|other| *other == cohort) else {
            return wrong(format!("cohort {cohort} was not among those drawn"));
        };
        Ok(json!({
            "cohort": cohort,
            "cohortsListed": listed,
            "beacon": drawn.beacon,
            "beaconValue": hex::encode(beacon),
            // LEZ passes over a cohort only if it has closed, or has no room left.
            "passedOver": order[..position],
        }))
    }

    fn cohort(&self) -> Checked {
        let (State::Assigned { cohort: number, .. }
        | State::Active { cohort: number, .. }
        | State::Over { cohort: number, .. }) = self.secret.state
        else {
            return missing("the secret waits for a cohort");
        };
        let cohort: Cohort = self.reader.get(&number)?;
        let beacon = self.beacon(cohort.beacon, cohort.started)?;
        let Some(proofs) = self.dossier.and_then(|dossier| dossier.draw.as_ref()) else {
            return missing("the wardens' places in the pool are not there to draw them again");
        };
        let seed = formation::seed(number, &beacon);
        let drawn = match draw::verify(&cohort.pool, &seed, self.head.config.params.n(), proofs) {
            Ok(drawn) => drawn,
            // The proofs are the dossier's, and LEZ had right ones.
            Err(error) => return missing(format!("the dossier's draw is not the cohort's: {error:?}")),
        };
        if !drawn.iter().eq(cohort.seats.iter().map(|warden| &warden.account)) {
            return wrong("the cohort has other wardens than those drawn");
        }
        Ok(json!({
            "cohort": number,
            "beacon": cohort.beacon,
            "beaconValue": hex::encode(beacon),
            "poolStake": cohort.pool.stake.to_string(),
            "wardens": drawn.iter().map(hex::encode).collect::<Vec<_>>(),
        }))
    }

    /// The anchor on LEZ, which has to have this secret where it says.
    fn anchor(&self, place: &Place) -> Checked<(Run, Anchor)> {
        let run: Run = self.reader.get(&(place.cohort, place.run))?;
        let item = usize::from(place.item);
        let Stage::Active { anchor } = &run.stage else { return wrong("the run that made the secret is not complete") };
        if run.secrets.get(item) != Some(&self.id) || anchor.keys.get(item) != Some(&place.key) {
            return wrong("the run on LEZ did not make this secret with this key");
        }
        let anchor = anchor.clone();
        Ok((run, anchor))
    }

    fn origin(&self) -> Checked<Origin> {
        let place = self.place()?;
        let (run, anchor) = self.anchor(&place)?;
        let Some(dossier) = self.dossier else { return missing("there is no dossier to check it with") };
        let cohort: Cohort = self.reader.get(&place.cohort)?;
        let (scope, round) = round(&self.head.config, place.cohort, place.run, &cohort, &run.secrets)?;
        // A dossier that is not the anchored transcript says nothing about the secret.
        let other = |reason: String| Stop::Missing(format!("the dossier is not the anchored transcript: {reason}"));
        let dealers: BTreeSet<_> = dossier.deals.iter().map(|signed| signed.deal.dealer).collect();
        if dealers.len() != dossier.deals.len() {
            return Err(other("a seat has several deals in it".into()));
        }
        for signed in &dossier.deals {
            let warden = cohort.warden(signed.deal.dealer).map_err(|error| other(format!("{error:?}")))?;
            let key =
                Point::from_bytes(warden.share_key).ok_or_else(|| Stop::Wrong("a share key is no point".into()))?;
            if !signed.holds(&scope, &run.secrets, &key) {
                return Err(other(format!("seat {} did not sign its deal", signed.deal.dealer)));
            }
        }
        let deals: Vec<_> = dossier.deals.iter().map(|signed| signed.deal.clone()).collect();
        let qualified = dkg::qualify(&round, &deals, &[]).map_err(|error| other(format!("{error:?}")))?;
        if qualified.dealers() != anchor.dealers {
            return Err(other("it has other dealers".into()));
        }
        let transcript = Transcript::new(self.head.config.params, run.secrets.len(), &qualified, &dossier.deals);
        let transcript = transcript.filter(|transcript| transcript.anchor() == anchor);
        let transcript = transcript.ok_or_else(|| other("its digest differs".into()))?;
        let publics = dkg::public_packages(&round, &qualified).map_err(|error| other(format!("{error:?}")))?;
        Ok(Origin { transcript, publics })
    }

    fn key(&self, origin: &Checked<Origin>) -> Checked {
        let place = self.place()?;
        let (_, anchor) = self.anchor(&place)?;
        known(origin)?;
        Ok(json!({
            "run": place.run,
            "dealers": anchor.dealers,
            "transcript": hex::encode(anchor.transcript),
            "key": hex::encode(place.key),
        }))
    }

    fn shares(&self, origin: &Checked<Origin>) -> Checked {
        let place = self.place()?;
        let (_, anchor) = self.anchor(&place)?;
        let digest = anchor::digest(&anchor);
        let proposal: Proposal = self.reader.get(&(place.cohort, place.run, digest))?;
        let accepted: BTreeSet<_> = proposal.accepted.iter().copied().collect();
        if proposal.anchor != anchor || accepted.len() < self.head.config.quorum.into() {
            return wrong("too few wardens accepted the transcript");
        }
        let public = &known(origin)?.publics[usize::from(place.item)];
        let seats: Vec<_> = self.head.config.params.seats().collect();
        let t = self.head.config.params.t();
        // With the first `t`, each other one takes a turn: so all are on the one polynomial.
        for last in &seats[t - 1..] {
            let some: Vec<_> = seats[..t - 1].iter().chain([last]).copied().collect();
            let key = interpolate_public(public, &some).map_err(|error| Stop::Wrong(format!("{error:?}")))?;
            if *key.as_bytes() != place.key {
                return wrong(format!("the share of seat {last} is not one of this key"));
            }
        }
        Ok(json!({ "shares": hex::encode(anchor.shares), "acceptedBy": accepted }))
    }

    fn encrypted(&self) -> Checked {
        self.anchor(&self.place()?)?;
        // LEZ activates nothing before the time to challenge is over, and nothing that was challenged with success.
        Ok(json!({ "challengeTime": self.head.config.challenge_time, "upheldChallenges": 0 }))
    }

    fn unchanged(&self) -> Checked {
        let (_, anchor) = self.anchor(&self.place()?)?;
        // Cohorts cannot pass on or renew shares yet, so these are the ones that the run made.
        Ok(json!({ "shares": hex::encode(anchor.shares), "changes": 0 }))
    }

    fn held(&self) -> Checked {
        let place = self.place()?;
        if matches!(self.secret.state, State::Over { .. }) {
            return Ok(json!({ "held": false }));
        }
        let cohort: Cohort = self.reader.get(&place.cohort)?;
        let standing = |wanted| (1u16..).zip(&cohort.seats).filter(move |(_, warden)| warden.standing == wanted);
        let seated: Vec<_> = standing(Standing::Seated).map(|(seat, _)| seat).collect();
        let t = self.head.config.params.t();
        if seated.len() < t {
            return wrong(format!("only {} of the {t} wardens that it takes have their seats", seated.len()));
        }
        Ok(json!({
            "held": true,
            "needed": t,
            "seated": seated,
            "lost": standing(Standing::Lost).map(|(seat, _)| seat).collect::<Vec<_>>(),
            "excluded": standing(Standing::Excluded).map(|(seat, _)| seat).collect::<Vec<_>>(),
        }))
    }

    /// Every event of the secret, the first first.
    fn events(&self) -> Checked<Vec<(u64, Event)>> {
        let mut events = Vec::new();
        let mut next = self.secret.last;
        while let Some(number) = next {
            let event: Event = self.reader.get(&number)?;
            if event.secret != self.id {
                return wrong(format!("event {number} is another secret's"));
            }
            if event.previous.is_some_and(|previous| previous >= number) {
                return wrong(format!("event {number} names a later one as the one before it"));
            }
            next = event.previous;
            events.push((number, event));
        }
        events.reverse();
        Ok(events)
    }

    fn gifts(&self, number: u64) -> Checked<Vec<Gift>> {
        let seats = self.head.config.params.seats();
        let gifts: Result<Vec<_>> = seats.map(|seat| self.reader.find::<Gift>(&(number, seat))).collect();
        Ok(gifts?.into_iter().flatten().collect())
    }

    fn used(&self, origin: &Checked<Origin>) -> Checked {
        let extension: Extension = self.reader.get(&self.secret.extension)?;
        if extension.id() != self.secret.extension {
            return wrong("the extension is not the one that the policy names");
        }
        let events = self.events()?;
        let place = match place(&self.secret) {
            Some(place) => place,
            None if events.is_empty() => return Ok(json!({ "events": [] })),
            None => return wrong("there are events of a secret that was never made"),
        };
        let mut told = Vec::new();
        let mut ended = false;
        for (number, event) in &events {
            let declared = extension.events.get(usize::from(event.kind));
            let allowed = declared.filter(|_| self.secret.events.contains(&event.kind));
            let Some(allowed) = allowed.filter(|allowed| allowed.action == event.action) else {
                return wrong(format!("the policy does not allow event {number}"));
            };
            if (event.cohort, event.run, event.item) != (place.cohort, place.run, place.item) {
                return wrong(format!("event {number} names shares that are not the secret's"));
            }
            if event.action == Action::Release && event.point != self.secret.recipient {
                return wrong(format!("event {number} releases the secret to another than the policy's recipient"));
            }
            if ended {
                return wrong(format!("event {number} came after the secret was released or retired"));
            }
            ended = event.action.releases() || event.action == Action::Retire;
            let gifts = self.gifts(*number)?;
            let done = event.done.as_deref();
            // One that had yet to get its parts when the secret was retired is closed without them.
            let retired = events.last().is_some_and(|(_, last)| last.action == Action::Retire);
            let dropped = retired && done.is_some_and(<[Seat]>::is_empty);
            if let Some(seats) = done.filter(|_| !dropped) {
                let good = |seat: &Seat| gifts.iter().any(|gift| gift.given.seat() == *seat && gift.bad.is_none());
                if seats.len() < self.head.config.params.t() || !seats.iter().all(good) {
                    return wrong(format!("event {number} was closed without enough parts"));
                }
            }
            for gift in &gifts {
                self.part(*number, event, gift, origin)?;
            }
            told.push(json!({
                "event": number,
                "kind": event.kind,
                "action": action(event.action),
                "raisedBy": match allowed.raiser {
                    Caller::Account(account) => json!({ "account": hex::encode(account) }),
                    Caller::Program(program) => json!({ "program": hex::encode(program) }),
                },
                "at": event.since,
                "point": shown(&event.point),
                "parts": gifts.iter().map(|gift| gift.given.seat()).collect::<Vec<_>>(),
                "wrongParts": gifts.iter().filter(|gift| gift.bad.is_some()).map(|gift| gift.given.seat()).collect::<Vec<_>>(),
                "done": done.is_some(),
            }));
        }
        let over = matches!(self.secret.state, State::Over { .. });
        if over != events.last().is_some_and(|(_, event)| ended && event.done.is_some()) {
            return wrong("the secret's state does not follow from its events");
        }
        Ok(json!({ "events": told }))
    }

    /// Whether a warden made this part for this event.
    fn part(&self, number: u64, event: &Event, gift: &Gift, origin: &Checked<Origin>) -> Checked<()> {
        let scope = scope(&self.head.config, number, event);
        let good = match (&gift.given, event.action) {
            (Given::Share(share), Action::Release | Action::ReleaseToNamed) => {
                wardens_threshold::release::proven(&scope, &self.id, share)
            }
            // LEZ took none that it did not check. With the transcript it can be checked again.
            (Given::Part(part), Action::Derive) => match origin {
                Ok(origin) => {
                    let Some(base) = Point::from_vetted(event.point) else {
                        return wrong(format!("event {number} names no point"));
                    };
                    let public = &origin.publics[usize::from(event.item)];
                    let derivation = Derivation::new(scope, self.id, public, base);
                    derivation.is_ok_and(|derivation| derivation.check(part).is_ok())
                }
                Err(_) => true,
            },
            _ => false,
        };
        if good {
            Ok(())
        } else {
            wrong(format!("seat {} gave a part that is not for event {number}", gift.given.seat()))
        }
    }

    fn opened(&self, origin: &Checked<Origin>, recipient: Option<&EncryptionSecret>) -> Checked {
        let Some((number, event)) = self.release()? else { return missing("it was not released") };
        let Some(recipient) = recipient.filter(|key| *key.public().as_bytes() == event.point) else {
            return missing("only the recipient can tell");
        };
        let opened = self.open(number, &event, known(origin)?, recipient)?;
        if opened.secret.is_some() {
            return Ok(json!({ "event": number }));
        }
        let seats: Vec<_> = opened.complaints.iter().map(|(seat, _)| *seat).collect();
        if seats.is_empty() {
            return missing("too few wardens have given their shares");
        }
        wrong(format!("seats {seats:?} gave wrong shares, and too few others gave theirs"))
    }

    /// The event that released the secret, if one did.
    fn release(&self) -> Checked<Option<(u64, Event)>> {
        Ok(self.events()?.pop().filter(|(_, event)| event.action.releases()))
    }

    fn open(&self, number: u64, event: &Event, origin: &Origin, key: &EncryptionSecret) -> Result<Opened> {
        let public = &origin.publics[usize::from(event.item)];
        let scope = scope(&self.head.config, number, event);
        let release = Release::new(scope, self.id, public, key.public()).map_err(failed)?;
        release.open_bundle(&self.shares_given(number)?, key, &mut ChaCha20Rng::from_entropy()).map_err(failed)
    }

    fn shares_given(&self, number: u64) -> Result<Vec<Contribution>> {
        let seats = self.head.config.params.seats();
        let gifts: Result<Vec<_>> = seats.map(|seat| self.reader.find::<Gift>(&(number, seat))).collect();
        let good = gifts?.into_iter().flatten().filter(|gift| gift.bad.is_none());
        Ok(good.filter_map(|gift| if let Given::Share(share) = gift.given { Some(share) } else { None }).collect())
    }
}

fn failed(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

/// What was found about the dossier, for a check that needs it.
fn known(origin: &Checked<Origin>) -> Checked<&Origin> {
    match origin {
        Ok(origin) => Ok(origin),
        Err(Stop::Wrong(reason)) => wrong(reason.clone()),
        Err(Stop::Missing(reason)) => missing(reason.clone()),
        Err(Stop::Unread(reason)) => Err(Stop::Unread(reason.clone())),
    }
}

pub fn action(action: Action) -> &'static str {
    match action {
        Action::Release => "release",
        Action::ReleaseToNamed => "releaseToNamed",
        Action::Derive => "derive",
        Action::Retire => "retire",
    }
}

const OPENED: &str = "opened";
const ATTEMPTS: usize = 3;

/// A key or a point as a request or an event names it. The program keeps eight times that.
pub fn shown(point: &[u8; 32]) -> String {
    hex::encode(Point::from_vetted(*point).map_or(*point, |point| point.eighth()))
}

/// Audits a secret. With the key of its recipient, it also checks that a release gave the recipient the secret.
pub fn audit(
    ledger: &dyn Ledger,
    id: &SecretId,
    dossier: Option<&Dossier>,
    recipient: Option<&EncryptionSecret>,
) -> Result<Audit> {
    // LEZ goes on while its records are read, and those of different moments need not fit together.
    for _ in 0..ATTEMPTS {
        ledger.refresh();
        let secret: Secret = Reader(ledger).get(id)?;
        let audit = audit_at(ledger, id, secret.clone(), dossier, recipient)?;
        ledger.refresh();
        if Reader(ledger).get::<Secret>(id)? == secret {
            return Ok(audit);
        }
    }
    Err("the secret changes too often to be audited now".into())
}

fn audit_at(
    ledger: &dyn Ledger,
    id: &SecretId,
    secret: Secret,
    dossier: Option<&Dossier>,
    recipient: Option<&EncryptionSecret>,
) -> Result<Audit> {
    let reader = Reader(ledger);
    let auditor = Auditor { head: reader.get(&())?, secret, id: *id, reader, dossier };
    let key = place(&auditor.secret).map(|place| hex::encode(place.key));
    let origin = auditor.origin();
    let results = [
        ("cohort", "Were the cohort's wardens drawn at random?", auditor.cohort()),
        ("assignment", "Was the secret's cohort drawn at random?", auditor.assignment()),
        ("key", "Did the cohort make the key together, so that nobody chose or knew it?", auditor.key(&origin)),
        ("shares", "Does every seat hold a share of it?", auditor.shares(&origin)),
        ("encryptedShares", "Did the wardens get the shares that they were meant to?", auditor.encrypted()),
        ("unchanged", "Is it still the same secret?", auditor.unchanged()),
        ("held", "Do enough wardens still hold it?", auditor.held()),
        ("events", "Was it used only as its policy allows?", auditor.used(&origin)),
        (OPENED, "Did the recipient get the secret?", auditor.opened(&origin, recipient)),
    ];
    let mut checks = Vec::new();
    for (name, question, result) in results {
        let (finding, reason, evidence) = match result {
            Ok(evidence) => (Finding::Passed, None, evidence),
            Err(Stop::Wrong(reason)) => (Finding::Failed, Some(reason), Value::Null),
            Err(Stop::Missing(reason)) => (Finding::Unknown, Some(reason), Value::Null),
            Err(Stop::Unread(error)) => return Err(error),
        };
        checks.push(Check { name, question, finding, reason, evidence });
    }
    let finding = if checks.iter().any(|check| check.finding == Finding::Failed) {
        Finding::Failed
    } else if checks.iter().any(|check| check.finding == Finding::Unknown && check.name != OPENED) {
        Finding::Unknown
    } else {
        Finding::Passed
    };
    Ok(Audit { secret: hex::encode(id), key, finding, checks })
}

/// What a recipient finds in a release.
pub struct Found {
    /// The secret, in the 32 bytes of a scalar, once enough wardens gave right shares.
    pub secret: Option<Zeroizing<[u8; 32]>>,
    /// The event, and for each seat that gave a wrong share what shows it on LEZ.
    pub event: u64,
    pub wrong: Vec<(Seat, Instruction)>,
}

/// Opens a release. Without a dossier it only works while no share is wrong, and cannot tell whose is.
pub fn open_release(
    ledger: &dyn Ledger,
    id: &SecretId,
    dossier: Option<&Dossier>,
    key: &EncryptionSecret,
) -> Result<Found> {
    let reader = Reader(ledger);
    let auditor = Auditor { head: reader.get(&())?, secret: reader.get(id)?, id: *id, reader, dossier };
    let told = |stop| match stop {
        Stop::Wrong(reason) | Stop::Missing(reason) | Stop::Unread(reason) => reason,
    };
    let (number, event) = auditor.release().map_err(told)?.ok_or("the secret was not released")?;
    if *key.public().as_bytes() != event.point {
        return Err("it was released to another key".into());
    }
    if dossier.is_none() {
        let place = auditor.place().map_err(told)?;
        let public = Point::from_vetted(place.key).ok_or("the secret's key is no point")?;
        let scope = scope(&auditor.head.config, number, &event);
        let needed = auditor.head.config.params.t();
        let shares = auditor.shares_given(number)?;
        if shares.len() < needed {
            return Ok(Found { secret: None, event: number, wrong: Vec::new() });
        }
        let secret = open_right_shares(&scope, id, &public, needed, &shares, key).map_err(failed)?;
        let secret = secret.ok_or("a share is wrong, and it takes a dossier to tell whose")?;
        return Ok(Found { secret: Some(Zeroizing::new(secret.to_bytes())), event: number, wrong: Vec::new() });
    }
    let origin = auditor.origin().map_err(told)?;
    let opened = auditor.open(number, &event, &origin, key)?;
    let complaint = |(seat, opening)| {
        let share = origin.transcript.piece(Leaf::Share(event.item, seat)).ok_or("the transcript has no such share")?;
        Ok((seat, Instruction::Complain { event: number, seat, share, opening }))
    };
    Ok(Found {
        secret: opened.secret.map(|secret| Zeroizing::new(secret.to_bytes())),
        event: number,
        wrong: opened.complaints.into_iter().map(complaint).collect::<Result<_>>()?,
    })
}

fn draw_file(cohort: u64) -> String {
    format!("draw-{cohort}")
}

impl Node {
    /// Keeps how a cohort was drawn, which LEZ has no room for.
    pub(crate) fn keep_draw(&self, reader: &Reader, cohort: u64, record: &Cohort) -> Result<()> {
        let Some((_, pool)) = self.pools.iter().find(|(root, _)| *root == record.pool) else { return Ok(()) };
        let beacon: Beacon = reader.get(&record.beacon)?;
        let proofs = draw::prove(pool, &formation::seed(cohort, &beacon.value), record.seats.len()).map_err(failed)?;
        self.vault.save(&draw_file(cohort), &borsh::to_vec(&proofs).map_err(failed)?)
    }

    /// What this warden keeps about a secret of one of its cohorts, for whoever wants to audit it.
    pub fn dossier(&self, ledger: &dyn Ledger, id: &SecretId) -> Result<Dossier> {
        let reader = Reader(ledger);
        let place = place(&reader.get(id)?).ok_or("no cohort has made the secret yet")?;
        let Stage::Active { anchor } = reader.get::<Run>(&(place.cohort, place.run))?.stage else {
            return Err("the run that made the secret is not complete".into());
        };
        let deals = self.vault.load(&batch_file(place.cohort, place.run, &anchor::digest(&anchor)))?;
        let deals = deals.ok_or("this warden has no transcript of the secret")?;
        let draw = self.vault.load(&draw_file(place.cohort))?;
        Ok(Dossier {
            draw: draw.map(|draw| borsh::from_slice(&draw)).transpose().map_err(failed)?,
            deals: borsh::from_slice(&deals).map_err(failed)?,
        })
    }

    /// Audits a secret, as its recipient if it is this node.
    pub fn audit(&self, ledger: &dyn Ledger, id: &SecretId, dossier: Option<&Dossier>) -> Result<Audit> {
        audit(ledger, id, dossier, Some(&self.recipient))
    }

    /// Opens a release to this node.
    pub fn open_release(&self, ledger: &dyn Ledger, id: &SecretId, dossier: Option<&Dossier>) -> Result<Found> {
        open_release(ledger, id, dossier, &self.recipient)
    }
}
