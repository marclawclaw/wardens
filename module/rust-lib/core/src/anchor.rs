//! Generating a batch of secrets: a cohort starts a run, its wardens accept an anchor for it, anyone may show the
//! anchor wrong for a while, and then the secrets are active.
//!
//! The anchor is taken on trust and checked only if someone complains. [`Challenge`] lists what can be wrong. Every
//! check a warden makes in a DKG has a challenge, so a warden that checks the transcript before it accepts, as it must,
//! is never at fault. [`find_fault`] makes those checks and writes the challenge.
//!
//! A run either generates secrets, or moves active ones: their cohort, or at least `t` of it, deals them to the cohort that
//! starts the run, which may be itself. Each dealer deals its own share, times a factor that depends on who deals. So
//! the secrets stay the same, all shares are new, and old ones are of no use with them.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{evidence, share_key, Ephemeral, Opening, Operation, Point, Scope, Seat, SecretId, WireScalar};

use crate::cohort::{Batch, Cohort, Phase, Standing, MAX_BATCHES};
use crate::hash::hash;
use crate::program::{part, Caller, Config, Error, Head, Secret, State};
use crate::store::{Payment, Record, Store};
use crate::transcript::{sealed, signed, Anchor, Bytes32, Dealt, Header, Layout, Leaf, Piece, Transcript};

/// Secrets per run.
pub const MAX_BATCH: usize = 64;

/// A cohort's run over a batch of secrets.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Run {
    /// In the cohort that deals.
    pub starter: Seat,
    pub secrets: Vec<SecretId>,
    pub stage: Stage,
    /// Where the secrets were before. `None` if the run generates them.
    pub source: Option<Source>,
}

/// Where a run has its secrets from.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Source {
    pub cohort: u64,
    /// The seats that deal, all of them, in order.
    pub dealers: Vec<Seat>,
    /// For each secret, the run that it is from, its position there, and its public key.
    pub places: Vec<(u64, u16, Bytes32)>,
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
pub fn scope(config: &Config, cohort: u64, run: u64, source: Option<&Source>) -> Scope {
    let operation = if source.is_some() { Operation::Reshare } else { Operation::Dkg };
    let cohort = hash("cohort", &[&config.program, &cohort.to_le_bytes()]);
    Scope { operation, cohort, run }
}

/// Whose keys a run's messages go by, by seat: those of the dealers, and those of the receivers. `source` is the dealers'
/// cohort, if that is another.
pub fn share_keys(run: u64, holder: &Cohort, source: Option<&Cohort>) -> Result<(Vec<Bytes32>, Vec<Bytes32>), Error> {
    let receivers = holder.share_keys(run)?;
    let dealers = match source {
        // It is closed, so its seats stay as they are.
        Some(source) => source.seats.iter().map(|warden| warden.share_key).collect(),
        None => receivers.clone(),
    };
    Ok((dealers, receivers))
}

fn check_batch(secrets: &[SecretId]) -> Result<(), Error> {
    let repeated = secrets.iter().enumerate().any(|(i, secret)| secrets[..i].contains(secret));
    if !(1..=MAX_BATCH).contains(&secrets.len()) || repeated {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// A warden starts a run over secrets assigned to its cohort, in time to make them. One run at a time.
pub fn start_run(store: &mut Store, caller: Caller, now: u64, cohort: u64, secrets: &[SecretId]) -> Result<u64, Error> {
    let mut record: Cohort = store.get(&cohort)?;
    let config = store.get::<Head>(&())?.config;
    let starter = record.seat(&caller.account()?)?;
    let full = record.batches.len() + 1 >= MAX_BATCHES;
    if record.phase != Phase::Open || record.busy || full || record.warden(starter)?.stalled {
        return Err(Error::WrongState);
    }
    check_batch(secrets)?;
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
    let stage = Stage::Dealing { since: now };
    store.create(&(cohort, run), &Run { starter, secrets: secrets.to_vec(), stage, source: None })?;
    Ok(run)
}

/// A warden of cohort `source` starts a run that moves active secrets from it to `cohort`: to itself, so that all its
/// wardens have shares and what old ones there are is worth nothing, or to its heir. `dealers` are the seats that will
/// deal. The run comes to nothing if one does not, so whoever starts it names those that it hears.
pub fn start_move(
    store: &mut Store,
    caller: Caller,
    now: u64,
    cohort: u64,
    source: u64,
    secrets: &[SecretId],
    dealers: &[Seat],
) -> Result<u64, Error> {
    let mut record: Cohort = store.get(&cohort)?;
    let config = store.get::<Head>(&())?.config;
    let mut other = (source != cohort).then(|| store.get::<Cohort>(&source)).transpose()?;
    let from = other.as_ref().unwrap_or(&record);
    let starter = from.seat(&caller.account()?)?;
    let heir = other.is_none() || from.heirs.last().is_some_and(|heir| heir.cohort == cohort);
    let warden = from.warden(starter)?;
    let stalled = warden.stalled || warden.standing != Standing::Seated;
    // A move within the cohort is also how it gets to fewer batches.
    let full = other.is_some() && record.batches.len() >= MAX_BATCHES;
    // One move of a cohort's secrets at a time, and none while a run of its own could still add some.
    let lent = other.as_ref().is_some_and(|other| other.busy);
    if record.phase != Phase::Open || record.busy || lent || full || !heir || stalled {
        return Err(Error::WrongState);
    }
    check_batch(secrets)?;
    let mut places = Vec::with_capacity(secrets.len());
    for id in secrets {
        match store.get::<Secret>(id)?.state {
            State::Active { cohort, run, item, key } if cohort == source => places.push((run, item, key)),
            _ => return Err(Error::WrongState),
        }
    }
    if other.is_none() && !needed(&record, &places) {
        return Err(Error::Invalid);
    }
    let first = places.iter().map(|(run, ..)| *run).min().unwrap_or(0);
    if dealers.len() < config.params.t() || !dealers.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(Error::Invalid);
    }
    for &dealer in dealers {
        // Whatever has become of its seat: what it deals is checked against its public share.
        if from.warden(dealer)?.from > first {
            return Err(Error::WrongState);
        }
    }
    let run = record.runs;
    record.runs += 1;
    record.busy = true;
    store.put(&cohort, &record)?;
    if let Some(other) = &mut other {
        other.busy = true;
        store.put(&source, other)?;
    }
    let source = Some(Source { cohort: source, dealers: dealers.to_vec(), places });
    let stage = Stage::Dealing { since: now };
    store.create(&(cohort, run), &Run { starter, secrets: secrets.to_vec(), stage, source })?;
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
    let same = record.source.as_ref().is_none_or(|source| {
        anchor.dealers == source.dealers && anchor.keys.iter().eq(source.places.iter().map(|(.., key)| key))
    });
    if !same {
        return Err(Error::Invalid);
    }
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
    store.put(&cohort, &holder)?;
    // A cohort that hands over is busy with the move too.
    if let Some(source) = record.source.as_ref().filter(|source| source.cohort != cohort) {
        let mut other: Cohort = store.get(&source.cohort)?;
        other.busy = false;
        store.put(&source.cohort, &other)?;
    }
    Ok(())
}

/// Gives up on a run that has no anchor in time. Its secrets stay with the cohort, for another run.
pub fn expire(store: &mut Store, now: u64, cohort: u64, run: u64) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    let record: Run = store.get(&(cohort, run))?;
    match record.stage {
        Stage::Dealing { since } if now >= since.saturating_add(config.run_time) => {
            let mut holder: Cohort = store.get(&cohort)?;
            match &record.source {
                Some(source) if source.cohort != cohort => {
                    let mut other: Cohort = store.get(&source.cohort)?;
                    stall(&mut other, record.starter, true)?;
                    store.put(&source.cohort, &other)?;
                }
                source => stall(&mut holder, record.starter, source.is_some())?,
            }
            finish(store, cohort, run, holder, record, Stage::Failed { guilty: Vec::new() })
        }
        _ => Err(Error::WrongState),
    }
}

/// Whether a move within a cohort does what such a move is for: it takes whole batches, and either one of them is from
/// before a seat was filled again, or there are at least two, which it merges. Any warden can start one, and the cohort
/// does nothing else meanwhile, so it must leave the cohort with fewer batches or fewer old ones.
fn needed(cohort: &Cohort, places: &[(u64, u16, Bytes32)]) -> bool {
    let last = cohort.seats.iter().map(|warden| warden.from).max().unwrap_or(0);
    let mut runs: Vec<u64> = places.iter().map(|(run, ..)| *run).collect();
    runs.sort_unstable();
    runs.dedup();
    let whole = runs.iter().all(|&run| {
        let taken = places.iter().filter(|(from, ..)| *from == run).count();
        cohort.batches.iter().any(|batch| batch.run == run && usize::from(batch.secrets) == taken)
    });
    whole && (runs.first().is_some_and(|&run| run < last) || runs.len() >= 2)
}

/// The run that this seat started came to nothing. If that has happened to all wardens, those who move secrets begin
/// again: unlike new secrets, these cannot go to another cohort without them.
fn stall(cohort: &mut Cohort, starter: Seat, moves: bool) -> Result<(), Error> {
    cohort.warden_mut(starter)?.stalled = true;
    let mut seated = cohort.seats.iter().filter(|warden| warden.standing == Standing::Seated);
    if moves && seated.all(|warden| warden.stalled) {
        cohort.seats.iter_mut().for_each(|warden| warden.stalled = false);
    }
    Ok(())
}

/// Makes the secrets active, or moves those that still are, once the time to challenge has passed.
///
/// If a seat was excluded since the run began, the run comes to nothing: that seat has shares of the secrets, and no bond
/// to cover them. New ones can go to another cohort, and those that were to move stay where they are.
pub fn activate(store: &mut Store, now: u64, cohort: u64, run: u64) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    let record: Run = store.get(&(cohort, run))?;
    let Stage::Anchored { since, anchor, .. } = record.stage.clone() else { return Err(Error::WrongState) };
    if now < since.saturating_add(config.challenge_time) {
        return Err(Error::WrongState);
    }
    let mut holder: Cohort = store.get(&cohort)?;
    if holder.seats.iter().any(|warden| warden.standing == Standing::Excluded) {
        return finish(store, cohort, run, holder, record, Stage::Failed { guilty: Vec::new() });
    }
    let mut other = match &record.source {
        Some(source) if source.cohort != cohort => Some(store.get::<Cohort>(&source.cohort)?),
        _ => None,
    };
    let mut batch = Batch { run, secrets: 0, events: 0 };
    let mut moved = 0u128;
    for (item, (id, key)) in record.secrets.iter().zip(&anchor.keys).enumerate() {
        let mut secret: Secret = store.get(id)?;
        if let Some(source) = &record.source {
            let (from, position, key) = source.places[item];
            // One that was released or retired since stays where it was.
            if secret.state != (State::Active { cohort: source.cohort, run: from, item: position, key }) {
                continue;
            }
            other.as_mut().unwrap_or(&mut holder).batch(from)?.secrets -= 1;
        }
        secret.state = State::Active { cohort, run, item: item as u16, key: *key };
        moved = moved.checked_add(secret.reservation).ok_or(Error::Corrupt)?;
        batch.secrets += 1;
        store.put(id, &secret)?;
    }
    if record.source.is_none() || other.is_some() {
        holder.held = holder.held.checked_add(moved).ok_or(Error::Corrupt)?;
    }
    if batch.secrets > 0 {
        holder.batches.push(batch);
    }
    holder.tidy();
    if let (Some(mut dealer), Some(source)) = (other, &record.source) {
        let taken = dealer.uncover(moved)?;
        if taken > 0 {
            let mut head: Head = store.get(&())?;
            head.keep(taken);
            store.put(&(), &head)?;
        }
        dealer.tidy();
        dealer.seats.iter_mut().for_each(|warden| warden.stalled = false);
        store.put(&source.cohort, &dealer)?;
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
    /// A dealer dealt something else than its share of a secret that moves. `share` is its public share, a piece of the
    /// transcript of the run that the secret is from.
    Moved { secret: u16, dealer: u16, dealt: Piece, share: Piece },
    /// The sum of the dealers' `k`-th commitments is another.
    Sum { secret: u16, k: u16, dealt: Vec<Piece>, sums: Piece },
    /// `P` is not the sum of the constant terms.
    Key { secret: u16, sums: Piece },
    /// A seat's public share does not follow from the sums.
    PublicShare { secret: u16, seat: Seat, sums: Piece, share: Piece },
    /// A dealer encrypted a wrong share to a seat. Only that seat can open it.
    /// `shares` are all that it encrypted for this secret.
    Share {
        secret: u16,
        dealer: u16,
        seat: Seat,
        header: Piece,
        dealt: Piece,
        shares: Vec<WireScalar>,
        opening: Opening,
    },
}

/// A transcript's parts, decoded far enough for evidence about them.
struct Parts<'a> {
    anchor: &'a Anchor,
    layout: Layout,
    scope: &'a Scope,
    secrets: &'a [SecretId],
    /// By seat: the dealers', and the receivers'.
    share_keys: &'a (Vec<Bytes32>, Vec<Bytes32>),
    /// If the secrets are not new.
    source: Option<(&'a Source, &'a Anchors)>,
}

/// The anchors of the runs that a run's secrets are from, by run.
pub type Anchors = BTreeMap<u64, Anchor>;

fn key_of(keys: &[Bytes32], seat: Seat) -> Result<Point, Error> {
    let key = usize::from(seat).checked_sub(1).and_then(|position| keys.get(position));
    vetted(*key.ok_or(Error::Unfounded)?)
}

impl Parts<'_> {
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
        let holds = share_key::signature_holds(&message, &key_of(&self.share_keys.0, header.dealer)?, &dealt.signature);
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
        let proven = dealt.proof.is_some() == self.source.is_none();
        (proven && dealt.commitments.len() == params.t()).then_some(dealt)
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

fn judge(parts: &Parts, challenge: &Challenge) -> Result<Guilty, Error> {
    let Parts { anchor, scope, secrets, .. } = *parts;
    let params = parts.layout.params;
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
            // Without one it is another transcript.
            let proof = dealt.proof.ok_or(Error::Unfounded)?;
            !evidence::constant_holds(scope, seat, &secrets[usize::from(*secret)], &constant, &proof)
        }
        Challenge::Moved { secret, dealer, dealt, share } => {
            let (source, anchors) = parts.source.ok_or(Error::Unfounded)?;
            let dealt = parts.dealt(*secret, *dealer, dealt)?;
            let seat = anchor.dealers[usize::from(*dealer)];
            let (run, item, _) = source.places[usize::from(*secret)];
            let before = anchors.get(&run).ok_or(Error::Corrupt)?;
            if !Layout::new(before, params).holds(before, Leaf::Share(item, seat), share) {
                return Err(Error::Unfounded);
            }
            let share = share.contents[..].try_into().ok().and_then(Point::from_vetted).ok_or(Error::Corrupt)?;
            !evidence::moved_holds(&anchor.dealers, seat, &share, &vetted(dealt.commitments[0])?)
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
        Challenge::Share { secret, dealer, seat, header, dealt, shares, opening } => {
            let (header, key, dealt, signed) = parts.signed(*secret, *dealer, header, dealt)?;
            // Whoever accepted it answers for that: see [`Challenge::Signature`].
            if !signed || sealed(shares) != dealt.sealed {
                return Err(Error::Unfounded);
            }
            // Nor should anyone accept a deal that does not have one for each seat.
            if shares.len() != params.n() {
                return Ok(Guilty::Accepted);
            }
            let receiver = key_of(&parts.share_keys.1, *seat)?;
            let commitments = dealt.commitments.into_iter().map(vetted).collect::<Result<Vec<_>, _>>()?;
            let expected = evidence::evaluate_at(&commitments, *seat);
            let (secret, share) = (&secrets[usize::from(*secret)], &shares[usize::from(*seat) - 1]);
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
    let mut other = match &record.source {
        Some(source) if source.cohort != cohort => Some(store.get::<Cohort>(&source.cohort)?),
        _ => None,
    };
    let share_keys = share_keys(run, &holder, other.as_ref())?;
    let scope = scope(config, cohort, run, record.source.as_ref());
    let mut anchors = Anchors::new();
    if let (Some(source), Challenge::Moved { secret, .. }) = (&record.source, challenge) {
        let (from, ..) = *source.places.get(usize::from(*secret)).ok_or(Error::Unfounded)?;
        anchors.insert(from, active_anchor(store, source.cohort, from)?);
    }
    let parts = Parts {
        anchor: &anchor,
        layout: Layout::new(&anchor, config.params),
        scope: &scope,
        secrets: &record.secrets,
        share_keys: &share_keys,
        source: record.source.as_ref().map(|source| (source, &anchors)),
    };
    let (guilty, dealer) = match judge(&parts, challenge)? {
        Guilty::Dealer(seat) => (alloc::vec![seat], true),
        Guilty::Accepted => (accepted, false),
    };
    let mut taken = 0u128;
    let at_fault = if dealer { other.as_mut().unwrap_or(&mut holder) } else { &mut holder };
    let (covers, last) = (at_fault.held, at_fault.runs);
    for &seat in &guilty {
        taken = taken.checked_add(at_fault.exclude(seat, last, covers)?).ok_or(Error::Corrupt)?;
    }
    if let (Some(other), Some(source), true) = (&other, &record.source, dealer) {
        store.put(&source.cohort, other)?;
    }
    let reward = part(taken, config.reward);
    store.pay(Payment::Out { to, amount: reward });
    head.keep(taken - reward);
    store.put(&(), &head)?;
    finish(store, cohort, run, holder, record, Stage::Failed { guilty: guilty.clone() })?;
    Ok(guilty)
}

/// The anchor of a run whose secrets are, or were, active.
pub(crate) fn active_anchor(store: &Store, cohort: u64, run: u64) -> Result<Anchor, Error> {
    match store.get::<Run>(&(cohort, run))?.stage {
        Stage::Active { anchor } => Ok(anchor),
        _ => Err(Error::Corrupt),
    }
}

/// For [`find_fault`]: where a run's secrets are from, with the transcripts of those runs.
pub struct Past<'a> {
    pub source: &'a Source,
    pub transcripts: &'a BTreeMap<u64, &'a Transcript>,
}

/// Everything anyone can check about a transcript whose anchor is `anchor`: the first fault, as the challenge that
/// shows it, or `None` if it is sound. What is left is each seat's own shares, which only it can check. `share_keys` come
/// from [`share_keys`], and `past` is for a run that moves secrets. With `only`, it looks at no other secret than the one at
/// that position. The error is [`Error::Invalid`] if this is not the anchor's transcript.
pub fn find_fault(
    scope: &Scope,
    secrets: &[SecretId],
    share_keys: &(Vec<Bytes32>, Vec<Bytes32>),
    anchor: &Anchor,
    transcript: &Transcript,
    past: Option<&Past>,
    only: Option<u16>,
) -> Result<Option<Challenge>, Error> {
    let layout = transcript.layout();
    let complete = transcript.pieces.len() + transcript.shares.len() == layout.leaves().len();
    if transcript.anchor() != *anchor || !complete || secrets.len() != anchor.keys.len() {
        return Err(Error::Invalid);
    }
    let anchors: Anchors = past
        .map(|past| past.transcripts.iter().map(|(run, transcript)| (*run, transcript.anchor())).collect())
        .unwrap_or_default();
    let source = past.map(|past| (past.source, &anchors));
    let parts = Parts { anchor, layout, scope, secrets, share_keys, source };
    let piece = |leaf| transcript.piece(leaf).ok_or(Error::Invalid);
    let wanted = |secret: u16| only.is_none_or(|only| only == secret);
    let concerned = |leaf: &Leaf| match leaf {
        Leaf::Header(_) => true,
        Leaf::Dealt(secret, _) | Leaf::Sums(secret) | Leaf::Share(secret, _) => wanted(*secret),
    };
    for leaf in layout.leaves().into_iter().filter(concerned) {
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
    for secret in (0..layout.secrets as u16).filter(|secret| wanted(*secret)) {
        let sums = piece(Leaf::Sums(secret))?;
        let dealt = (0..layout.dealers as u16)
            .map(|dealer| piece(Leaf::Dealt(secret, dealer)))
            .collect::<Result<Vec<_>, _>>()?;
        for (dealer, dealt) in dealt.iter().enumerate() {
            let (dealer, header) = (dealer as u16, piece(Leaf::Header(dealer as u16))?);
            challenges.push(Challenge::Signature { secret, dealer, header, dealt: dealt.clone() });
            challenges.push(match past {
                None => Challenge::Constant { secret, dealer, dealt: dealt.clone() },
                Some(past) => {
                    let (run, item, _) = past.source.places[usize::from(secret)];
                    let share = Leaf::Share(item, anchor.dealers[usize::from(dealer)]);
                    let share = past.transcripts.get(&run).and_then(|before| before.piece(share));
                    Challenge::Moved { secret, dealer, dealt: dealt.clone(), share: share.ok_or(Error::Invalid)? }
                }
            });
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
    let upheld = |challenge: &Challenge| judge(&parts, challenge).is_ok();
    Ok(challenges.into_iter().find(upheld))
}

#[cfg(test)]
mod tests;
