//! Generating a batch of secrets: a cohort starts a run, its wardens accept an anchor for it, anyone may show the
//! anchor wrong for a while, and then the secrets are active.
//!
//! The anchor is taken on trust and checked only if someone complains. [`Challenge`] lists what can be wrong. Every
//! check a warden makes in a DKG has a challenge, so a warden that checks the transcript before it accepts, as it must,
//! is never at fault. [`find_fault`] makes those checks and writes the challenge.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{evidence, share_key, Ephemeral, Opening, Operation, Params, Point, Scope, Seat, SecretId};

use crate::cohort::{Cohort, Phase};
use crate::hash::hash;
use crate::program::{part, Caller, Config, Error, Head, Secret, State};
use crate::store::{Payment, Record, Store};
use crate::transcript::{signed, Anchor, Bytes32, Dealt, Header, Layout, Leaf, Piece, Transcript};

/// Secrets per run.
pub const MAX_BATCH: usize = 64;

/// A cohort's run over a batch of secrets.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Run {
    pub starter: Seat,
    pub secrets: Vec<SecretId>,
    pub stage: Stage,
}

impl Record for Run {
    const TAG: u8 = 6;
    /// The cohort and the run's number in it.
    type Id = (u64, u64);
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Stage {
    /// The wardens are dealing, or collecting acceptances.
    Dealing {
        since: u64,
    },
    /// Enough wardens accepted this anchor. It can be challenged from `since`.
    Anchored {
        since: u64,
        anchor: Anchor,
        accepted: Vec<Seat>,
    },
    Active {
        anchor: Anchor,
    },
    /// Given up, or shown wrong. These seats were at fault.
    Failed {
        guilty: Vec<Seat>,
    },
}

/// An anchor some wardens accept. Each seat may put its own forward, so a bad one is not in the way of a good one.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Proposal {
    pub anchor: Anchor,
    pub accepted: Vec<Seat>,
}

impl Record for Proposal {
    const TAG: u8 = 7;
    /// The cohort, the run, and the anchor's digest.
    type Id = (u64, u64, Bytes32);
}

pub fn digest(anchor: &Anchor) -> Bytes32 {
    hash("anchor", &[&borsh::to_vec(anchor).expect("writing to memory")])
}

/// What a run's messages are bound to.
pub fn scope(config: &Config, cohort: u64, run: u64) -> Scope {
    let cohort = hash("cohort", &[&config.program, &cohort.to_le_bytes()]);
    Scope { operation: Operation::Dkg, cohort, run }
}

/// A warden starts a run over secrets assigned to its cohort, in time to make them. One run at a time.
pub fn start_run(store: &mut Store, caller: Caller, now: u64, cohort: u64, secrets: &[SecretId]) -> Result<u64, Error> {
    let mut record: Cohort = store.get(&cohort)?;
    let config = store.get::<Head>(&())?.config;
    let starter = record.seat(&caller.account()?)?;
    if record.phase != Phase::Open || record.busy || record.warden(starter)?.stalled {
        return Err(Error::WrongState);
    }
    let repeated = secrets.iter().enumerate().any(|(i, secret)| secrets[..i].contains(secret));
    if !(1..=MAX_BATCH).contains(&secrets.len()) || repeated {
        return Err(Error::Invalid);
    }
    let run = record.runs;
    for id in secrets {
        let mut secret: Secret = store.get(id)?;
        match &mut secret.state {
            State::Assigned { cohort: holder, since, run: last }
                if *holder == cohort && now < since.saturating_add(config.generation_time) =>
            {
                *last = Some(run);
            }
            _ => return Err(Error::WrongState),
        }
        store.put(id, &secret)?;
    }
    record.runs += 1;
    record.busy = true;
    store.put(&cohort, &record)?;
    store.create(&(cohort, run), &Run { starter, secrets: secrets.to_vec(), stage: Stage::Dealing { since: now } })?;
    Ok(run)
}

/// A warden accepts an anchor, and puts it forward if it is the first. With [`Config::quorum`] acceptances it is the
/// run's.
pub fn accept(
    store: &mut Store,
    caller: Caller,
    now: u64,
    cohort: u64,
    run: u64,
    anchor: &Anchor,
) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    let seat = store.get::<Cohort>(&cohort)?.seat(&caller.account()?)?;
    let mut record: Run = store.get(&(cohort, run))?;
    if !matches!(record.stage, Stage::Dealing { .. }) {
        return Err(Error::WrongState);
    }
    let ordered = anchor.dealers.windows(2).all(|pair| pair[0] < pair[1]);
    let seated = anchor.dealers.iter().all(|dealer| config.params.seats().contains(dealer));
    let shaped = anchor.keys.len() == record.secrets.len() && anchor.dealers.len() >= config.params.t();
    if !ordered || !seated || !shaped {
        return Err(Error::Invalid);
    }
    let id = (cohort, run, digest(anchor));
    let mut proposal = store.find(&id)?.unwrap_or_else(|| Proposal { anchor: anchor.clone(), accepted: Vec::new() });
    if proposal.accepted.contains(&seat) {
        return Err(Error::Exists);
    }
    proposal.accepted.push(seat);
    store.put(&id, &proposal)?;
    if proposal.accepted.len() >= config.quorum.into() {
        record.stage = Stage::Anchored { since: now, anchor: proposal.anchor, accepted: proposal.accepted };
        store.put(&(cohort, run), &record)?;
    }
    Ok(())
}

/// Ends a run. `holder` is the cohort's record.
fn finish(
    store: &mut Store,
    cohort: u64,
    run: u64,
    mut holder: Cohort,
    mut record: Run,
    stage: Stage,
) -> Result<(), Error> {
    record.stage = stage;
    store.put(&(cohort, run), &record)?;
    holder.busy = false;
    store.put(&cohort, &holder)
}

/// Gives up on a run that has no anchor in time. Its secrets stay with the cohort, for another run.
pub fn expire(store: &mut Store, now: u64, cohort: u64, run: u64) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    let record: Run = store.get(&(cohort, run))?;
    match record.stage {
        Stage::Dealing { since } if now >= since.saturating_add(config.run_time) => {
            let mut holder: Cohort = store.get(&cohort)?;
            holder.warden_mut(record.starter)?.stalled = true;
            finish(store, cohort, run, holder, record, Stage::Failed { guilty: Vec::new() })
        }
        _ => Err(Error::WrongState),
    }
}

/// Makes the secrets active once the time to challenge has passed.
pub fn activate(store: &mut Store, now: u64, cohort: u64, run: u64) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    let record: Run = store.get(&(cohort, run))?;
    let Stage::Anchored { since, anchor, .. } = record.stage.clone() else { return Err(Error::WrongState) };
    if now < since.saturating_add(config.challenge_time) {
        return Err(Error::WrongState);
    }
    let mut holder: Cohort = store.get(&cohort)?;
    for (item, (id, key)) in record.secrets.iter().zip(&anchor.keys).enumerate() {
        let mut secret: Secret = store.get(id)?;
        secret.state = State::Active { cohort, run, item: item as u16, key: *key };
        holder.held = holder.held.checked_add(secret.reservation).ok_or(Error::Corrupt)?;
        store.put(id, &secret)?;
    }
    holder.seats.iter_mut().for_each(|warden| warden.stalled = false);
    holder.made = now;
    finish(store, cohort, run, holder, record, Stage::Active { anchor })
}

/// Something wrong in an anchored transcript, with the pieces that show it. Secrets and dealers go by their position in
/// the anchor.
#[allow(clippy::large_enum_variant)] // A message holds one.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Challenge {
    /// A leaf does not decode to what belongs there, or does not have as many parts as it should.
    Malformed { leaf: Leaf, piece: Piece },
    /// A leaf's point, by its place in the leaf, is not a point of the prime-order subgroup.
    Point { leaf: Leaf, piece: Piece, place: u16 },
    /// A dealer did not prove that it made its ephemeral key.
    Ephemeral { dealer: u16, header: Piece },
    /// A dealer did not sign this, so it may not be what it dealt.
    Signature { secret: u16, dealer: u16, header: Piece, dealt: Piece },
    /// A dealer did not prove that it knows its constant term.
    Constant { secret: u16, dealer: u16, dealt: Piece },
    /// The sum of the dealers' `k`-th commitments is another.
    Sum { secret: u16, k: u16, dealt: Vec<Piece>, sums: Piece },
    /// `P` is not the sum of the constant terms.
    Key { secret: u16, sums: Piece },
    /// A seat's public share does not follow from the sums.
    PublicShare { secret: u16, seat: Seat, sums: Piece, share: Piece },
    /// A dealer encrypted a wrong share to a seat. Only that seat can open it.
    Share { secret: u16, dealer: u16, seat: Seat, header: Piece, dealt: Piece, opening: Opening },
}

/// A transcript's parts, decoded far enough for evidence about them.
struct Parts<'a> {
    anchor: &'a Anchor,
    layout: Layout,
    scope: &'a Scope,
    secrets: &'a [SecretId],
    /// By seat.
    share_keys: &'a [Bytes32],
}

impl Parts<'_> {
    fn share_key(&self, seat: Seat) -> Result<Point, Error> {
        let key = usize::from(seat).checked_sub(1).and_then(|position| self.share_keys.get(position));
        vetted(*key.ok_or(Error::Unfounded)?)
    }

    /// A dealer's header and what it dealt for a secret, and whether it signed that.
    fn signed(
        &self,
        secret: u16,
        dealer: u16,
        header: &Piece,
        dealt: &Piece,
    ) -> Result<(Header, Point, Dealt, bool), Error> {
        let (header, key) = self.header(dealer, header)?;
        let dealt = self.dealt(secret, dealer, dealt)?;
        let message = signed(self.scope, header.dealer, &self.secrets[usize::from(secret)], &header.key, &dealt);
        let holds = share_key::signature_holds(&message, &self.share_key(header.dealer)?, &dealt.signature);
        Ok((header, key, dealt, holds))
    }

    fn piece<'p>(&self, leaf: Leaf, piece: &'p Piece) -> Result<&'p [u8], Error> {
        self.layout.holds(self.anchor, leaf, piece).then_some(&piece.contents[..]).ok_or(Error::Unfounded)
    }

    fn decode_header(&self, dealer: u16, contents: &[u8]) -> Option<Header> {
        let header = Header::try_from_slice(contents).ok()?;
        (self.anchor.dealers.get(usize::from(dealer)) == Some(&header.dealer)).then_some(header)
    }

    fn decode_dealt(&self, contents: &[u8]) -> Option<Dealt> {
        let (dealt, params) = (Dealt::try_from_slice(contents).ok()?, &self.layout.params);
        (dealt.commitments.len() == params.t() && dealt.shares.len() == params.n()).then_some(dealt)
    }

    /// The leaf's points, or `None` if it is malformed.
    fn points(&self, leaf: Leaf, contents: &[u8]) -> Option<Vec<Bytes32>> {
        match leaf {
            Leaf::Header(dealer) => Some(alloc::vec![self.decode_header(dealer, contents)?.key]),
            Leaf::Dealt(..) => Some(self.decode_dealt(contents)?.commitments),
            Leaf::Sums(_) => {
                Vec::try_from_slice(contents).ok().filter(|sums: &Vec<_>| sums.len() == self.layout.params.t())
            }
            Leaf::Share(..) => Some(alloc::vec![Bytes32::try_from_slice(contents).ok()?]),
        }
    }

    fn header(&self, dealer: u16, piece: &Piece) -> Result<(Header, Point), Error> {
        let contents = self.piece(Leaf::Header(dealer), piece)?;
        let header = self.decode_header(dealer, contents).ok_or(Error::Unfounded)?;
        let key = vetted(header.key)?;
        Ok((header, key))
    }

    fn dealt(&self, secret: u16, dealer: u16, piece: &Piece) -> Result<Dealt, Error> {
        self.decode_dealt(self.piece(Leaf::Dealt(secret, dealer), piece)?).ok_or(Error::Unfounded)
    }

    fn sums(&self, secret: u16, piece: &Piece) -> Result<Vec<Bytes32>, Error> {
        let leaf = Leaf::Sums(secret);
        self.points(leaf, self.piece(leaf, piece)?).ok_or(Error::Unfounded)
    }
}

/// A transcript's point. One that does not decode, or lies outside the subgroup, is a [`Challenge::Point`], and no
/// other challenge needs to settle it.
fn vetted(bytes: Bytes32) -> Result<Point, Error> {
    Point::from_vetted(bytes).ok_or(Error::Unfounded)
}

/// Who is at fault if the challenge is right: one dealer, or everyone that accepted the anchor.
enum Guilty {
    Dealer(Seat),
    Accepted,
}

fn judge(
    scope: &Scope,
    params: Params,
    secrets: &[SecretId],
    share_keys: &[Bytes32],
    anchor: &Anchor,
    challenge: &Challenge,
) -> Result<Guilty, Error> {
    let parts = Parts { anchor, layout: Layout::new(anchor, params), scope, secrets, share_keys };
    let wrong = match challenge {
        Challenge::Malformed { leaf, piece } => parts.points(*leaf, parts.piece(*leaf, piece)?).is_none(),
        Challenge::Point { leaf, piece, place } => {
            let points = parts.points(*leaf, parts.piece(*leaf, piece)?).ok_or(Error::Unfounded)?;
            Point::from_bytes(*points.get(usize::from(*place)).ok_or(Error::Unfounded)?).is_none()
        }
        Challenge::Ephemeral { dealer, header } => {
            let (header, key) = parts.header(*dealer, header)?;
            !evidence::ephemeral_holds(scope, header.dealer, &Ephemeral { key, proof: header.proof })
        }
        Challenge::Signature { secret, dealer, header, dealt } => !parts.signed(*secret, *dealer, header, dealt)?.3,
        Challenge::Constant { secret, dealer, dealt } => {
            let dealt = parts.dealt(*secret, *dealer, dealt)?;
            let seat = anchor.dealers[usize::from(*dealer)];
            let constant = vetted(dealt.commitments[0])?;
            !evidence::constant_holds(scope, seat, &secrets[usize::from(*secret)], &constant, &dealt.proof)
        }
        Challenge::Sum { secret, k, dealt, sums } => {
            if dealt.len() != anchor.dealers.len() {
                return Err(Error::Unfounded);
            }
            let k = usize::from(*k);
            let claimed = *parts.sums(*secret, sums)?.get(k).ok_or(Error::Unfounded)?;
            let terms = dealt
                .iter()
                .enumerate()
                .map(|(dealer, piece)| vetted(parts.dealt(*secret, dealer as u16, piece)?.commitments[k]))
                .collect::<Result<Vec<_>, _>>()?;
            *evidence::sum(terms.iter()).as_bytes() != claimed
        }
        Challenge::Key { secret, sums } => {
            let sums = parts.sums(*secret, sums)?;
            anchor.keys[usize::from(*secret)] != sums[0]
        }
        Challenge::PublicShare { secret, seat, sums, share } => {
            let sums = parts.sums(*secret, sums)?.into_iter().map(vetted).collect::<Result<Vec<_>, _>>()?;
            let leaf = Leaf::Share(*secret, *seat);
            let claimed = parts.points(leaf, parts.piece(leaf, share)?).ok_or(Error::Unfounded)?[0];
            *evidence::evaluate_at(&sums, *seat).as_bytes() != claimed
        }
        Challenge::Share { secret, dealer, seat, header, dealt, opening } => {
            let (header, key, dealt, signed) = parts.signed(*secret, *dealer, header, dealt)?;
            // Whoever accepted it answers for that: see [`Challenge::Signature`].
            if !signed {
                return Err(Error::Unfounded);
            }
            let receiver = parts.share_key(*seat)?;
            let commitments = dealt.commitments.into_iter().map(vetted).collect::<Result<Vec<_>, _>>()?;
            let expected = evidence::evaluate_at(&commitments, *seat);
            let (secret, share) = (&secrets[usize::from(*secret)], &dealt.shares[usize::from(*seat) - 1]);
            let matches =
                evidence::share_matches(scope, header.dealer, key, *seat, receiver, secret, share, &expected, opening);
            // The others could not know, so the dealer alone answers for it.
            return match matches {
                Some(false) => Ok(Guilty::Dealer(header.dealer)),
                _ => Err(Error::Unfounded),
            };
        }
    };
    wrong.then_some(Guilty::Accepted).ok_or(Error::Unfounded)
}

/// Anyone shows an anchor wrong before its secrets are active. Returns the seats at fault. They lose their bond, part of it
/// to the caller, and the cohort closes, so its secrets can go to another: see [`crate::program::reassign`].
///
/// This needs no record that others keep changing, since a challenge that is not in time is worth nothing.
pub fn challenge(
    store: &mut Store,
    caller: Caller,
    now: u64,
    cohort: u64,
    run: u64,
    challenge: &Challenge,
) -> Result<Vec<Seat>, Error> {
    let to = caller.account()?;
    let mut head: Head = store.get(&())?;
    let config = &head.config;
    let mut holder: Cohort = store.get(&cohort)?;
    let record: Run = store.get(&(cohort, run))?;
    let Stage::Anchored { since, anchor, accepted } = record.stage.clone() else { return Err(Error::WrongState) };
    if now >= since.saturating_add(config.challenge_time) {
        return Err(Error::WrongState);
    }
    let share_keys: Vec<_> = holder.seats.iter().map(|warden| warden.share_key).collect();
    let scope = scope(config, cohort, run);
    let guilty = match judge(&scope, config.params, &record.secrets, &share_keys, &anchor, challenge)? {
        Guilty::Dealer(seat) => alloc::vec![seat],
        Guilty::Accepted => accepted,
    };
    let mut taken = 0u128;
    let covers = holder.held;
    for &seat in &guilty {
        taken = taken.checked_add(holder.exclude(seat, covers)?).ok_or(Error::Corrupt)?;
    }
    let reward = part(taken, config.reward);
    store.pay(Payment::Out { to, amount: reward });
    head.keep(taken - reward);
    store.put(&(), &head)?;
    finish(store, cohort, run, holder, record, Stage::Failed { guilty: guilty.clone() })?;
    Ok(guilty)
}

/// Everything anyone can check about a transcript whose anchor is `anchor`: the first fault, as the challenge that
/// shows it, or `None` if it is sound. What is left is each seat's own shares, which only it can check. `share_keys` are
/// the cohort's, by seat. The error is [`Error::Invalid`] if this is not the anchor's transcript.
pub fn find_fault(
    scope: &Scope,
    secrets: &[SecretId],
    share_keys: &[Bytes32],
    anchor: &Anchor,
    transcript: &Transcript,
) -> Result<Option<Challenge>, Error> {
    let layout = transcript.layout();
    let complete = transcript.pieces.len() + transcript.shares.len() == layout.leaves().len();
    if transcript.anchor() != *anchor || !complete || secrets.len() != anchor.keys.len() {
        return Err(Error::Invalid);
    }
    let parts = Parts { anchor, layout, scope, secrets, share_keys };
    let piece = |leaf| transcript.piece(leaf).ok_or(Error::Invalid);
    for leaf in layout.leaves() {
        let contents = piece(leaf)?;
        let Some(points) = parts.points(leaf, &contents.contents) else {
            return Ok(Some(Challenge::Malformed { leaf, piece: contents }));
        };
        if let Some(place) = points.iter().position(|bytes| Point::from_bytes(*bytes).is_none()) {
            return Ok(Some(Challenge::Point { leaf, piece: contents, place: place as u16 }));
        }
    }
    let mut challenges = Vec::new();
    for dealer in 0..layout.dealers as u16 {
        challenges.push(Challenge::Ephemeral { dealer, header: piece(Leaf::Header(dealer))? });
    }
    for secret in 0..layout.secrets as u16 {
        let sums = piece(Leaf::Sums(secret))?;
        let dealt = (0..layout.dealers as u16)
            .map(|dealer| piece(Leaf::Dealt(secret, dealer)))
            .collect::<Result<Vec<_>, _>>()?;
        for (dealer, dealt) in dealt.iter().enumerate() {
            let (dealer, header) = (dealer as u16, piece(Leaf::Header(dealer as u16))?);
            challenges.push(Challenge::Signature { secret, dealer, header, dealt: dealt.clone() });
            challenges.push(Challenge::Constant { secret, dealer, dealt: dealt.clone() });
        }
        for k in 0..layout.params.t() as u16 {
            challenges.push(Challenge::Sum { secret, k, dealt: dealt.clone(), sums: sums.clone() });
        }
        challenges.push(Challenge::Key { secret, sums: sums.clone() });
        for seat in layout.params.seats() {
            let share = piece(Leaf::Share(secret, seat))?;
            challenges.push(Challenge::PublicShare { secret, seat, sums: sums.clone(), share });
        }
    }
    let upheld = |challenge: &Challenge| judge(scope, layout.params, secrets, share_keys, anchor, challenge).is_ok();
    Ok(challenges.into_iter().find(upheld))
}

#[cfg(test)]
mod tests;
