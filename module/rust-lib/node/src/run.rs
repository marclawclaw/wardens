//! Making a batch of secrets together.
//!
//! LEZ has the run, its secrets and, in the end, the anchor. Everything between goes over the chat: each warden deals,
//! checks the others' deals and says what it found. Then one proposes which deals count, and each warden that has them
//! and finds its shares in order accepts the anchor that they make. A run that fails costs time and nothing else: LEZ
//! ends it, and another warden starts the next.
use std::collections::{btree_map::Entry, BTreeMap, BTreeSet};

use rand_chacha::ChaCha20Rng;
use wardens_core::anchor::{self, Challenge, Proposal, Run, Stage, MAX_BATCH};
use wardens_core::cohort::{Cohort, Phase, Standing};
use wardens_core::message::Instruction;
use wardens_core::program::{Config, Head, State};
use wardens_core::transcript::{Anchor, Bytes32, Leaf, SignedDeal, Transcript};
use wardens_threshold::reshare::Reshare;
use wardens_threshold::{
    dkg, Complaint, Deal, EncryptionSecret, KeyPackage, Point, PublicKeyPackage, Qualified, Recipients, Round, Scope,
    Seat, SecretId,
};

use crate::cohorts::Membership;
use crate::ledger::{in_time, Reader};
use crate::talk::{deal_id, tell, About, DealId, Said};
use crate::{rank, Chat, Node, Result, RunStatus};

/// A batch this warden has its shares of.
pub(crate) struct Batch {
    pub transcript: Transcript,
    /// Its share of each secret, and what is public about all shares.
    pub keys: Vec<KeyPackage>,
    pub publics: Vec<PublicKeyPackage>,
}

/// An offer that this warden has checked and accepts.
struct Built {
    anchor: Anchor,
    from: Seat,
    at: u64,
}

/// Deals of a batch that another warden is asked for.
pub(crate) struct Fetch {
    from: Seat,
    dealers: Vec<Seat>,
    deals: BTreeMap<Seat, SignedDeal>,
}

impl Fetch {
    pub fn hear(&mut self, seat: Seat, deal: SignedDeal) {
        if seat == self.from && self.dealers.contains(&deal.deal.dealer) {
            self.deals.insert(deal.deal.dealer, deal);
        }
    }
}

/// Offers looked at from each seat in a run, and deals kept of each dealer. One is enough unless someone plays tricks.
const MAX_OFFERS: usize = 4;
const MAX_DEALS: usize = 4;

/// What a run's deals are checked by: those of a DKG, or of a move, with the secrets' public data where they are.
pub(crate) struct Making<'a> {
    pub round: &'a Round,
    /// For a move: by secret, its public data in the run it is from, and the seats that deal.
    pub past: Option<(&'a [PublicKeyPackage], &'a [Seat])>,
}

impl Making<'_> {
    fn reshare(&self) -> Result<Option<Reshare<'_>>> {
        let Some((old, dealers)) = self.past else { return Ok(None) };
        Reshare::new(self.round, old, dealers.to_vec()).map(Some).map_err(failed)
    }

    /// The deals that count so far. In a move, the run needs all of its dealers.
    fn sound(&self, deals: &[Deal], complaints: &[Complaint]) -> Result<Qualified> {
        match self.reshare()? {
            Some(reshare) => Ok(reshare.sound(deals, complaints)),
            None => dkg::qualify(self.round, deals, complaints).map_err(failed),
        }
    }

    /// The deals that make the batch, or why they do not.
    fn qualify(&self, deals: &[Deal], complaints: &[Complaint]) -> Result<Qualified> {
        match self.reshare()? {
            Some(reshare) => reshare.qualify(deals, complaints).map_err(failed),
            None => dkg::qualify(self.round, deals, complaints).map_err(failed),
        }
    }

    fn publics(&self, qualified: &Qualified) -> Result<Vec<PublicKeyPackage>> {
        match self.reshare()? {
            Some(reshare) => reshare.public_packages(qualified).map_err(failed),
            None => dkg::public_packages(self.round, qualified).map_err(failed),
        }
    }

    fn key_packages(
        &self,
        qualified: &Qualified,
        publics: &[PublicKeyPackage],
        seat: Seat,
        key: &EncryptionSecret,
        rng: &mut ChaCha20Rng,
    ) -> Result<Result<Vec<KeyPackage>, Complaint>> {
        match self.reshare()? {
            Some(reshare) => reshare.key_packages(qualified, publics, seat, key, rng).map_err(failed),
            None => dkg::key_packages(self.round, qualified, publics, seat, key, rng).map_err(failed),
        }
    }

    /// `old` are the dealer's shares of the secrets that move, and nothing in a DKG.
    fn deal(&self, seat: Seat, old: &[KeyPackage], rng: &mut ChaCha20Rng) -> Result<Deal> {
        match self.reshare()? {
            Some(reshare) => reshare.deal(old, rng).map_err(failed),
            None => dkg::deal(self.round, seat, rng).map_err(failed),
        }
    }
}

/// A run under way.
pub(crate) struct Work {
    pub run: u64,
    pub record: Run,
    scope: Scope,
    round: Round,
    /// By seat: the share keys of those who deal, and of those who receive.
    keys: (Vec<Bytes32>, Vec<Bytes32>),
    /// For a move: by secret, its public data where it is now, once this warden has the transcripts that show it.
    pub past: Option<Vec<PublicKeyPackage>>,
    own: Option<DealId>,
    deals: BTreeMap<DealId, SignedDeal>,
    verdicts: BTreeSet<Seat>,
    complaints: Vec<Complaint>,
    /// Which deals should count, by who says so.
    offers: BTreeMap<Seat, Vec<Vec<DealId>>>,
    /// Offers that were checked with the complaints there are.
    checked: BTreeSet<Vec<DealId>>,
    /// The anchors they make, by digest, and those that this warden has a file of.
    built: BTreeMap<[u8; 32], Built>,
    files: BTreeSet<[u8; 32]>,
    /// What others lack, since when.
    wanted: BTreeMap<DealId, u64>,
}

fn failed(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

/// `receivers` are the share keys of the seats that the run deals to.
pub(crate) fn round(
    config: &Config,
    cohort: u64,
    run: u64,
    receivers: &[Bytes32],
    record: &Run,
) -> Result<(Scope, Round)> {
    let keys = receivers.iter().map(|key| Point::from_bytes(*key));
    let keys = keys.collect::<Option<Vec<_>>>().ok_or("a share key is no point")?;
    let scope = anchor::scope(config, cohort, run, record.source.as_ref());
    let recipients = Recipients::new(config.params, keys).map_err(failed)?;
    Ok((scope, Round::new(scope, record.secrets.clone(), recipients).map_err(failed)?))
}

/// What a run's deals are checked by. `past` is as in [`Work::past`], and must be there for a move.
pub(crate) fn making<'a>(
    round: &'a Round,
    record: &'a Run,
    past: Option<&'a [PublicKeyPackage]>,
) -> Result<Making<'a>> {
    let past = match &record.source {
        Some(source) => {
            Some((past.ok_or("the secrets' public data where they are is not known yet")?, &source.dealers[..]))
        }
        None => None,
    };
    Ok(Making { round, past })
}

enum Opened {
    Sound(Batch),
    /// One of the deals gives this warden a wrong share.
    Wrong(Complaint),
}

/// Checks that these deals, and all of them, make a batch, and opens `seat`'s shares.
fn open(
    making: &Making,
    deals: &[SignedDeal],
    complaints: &[Complaint],
    seat: Seat,
    key: &EncryptionSecret,
    rng: &mut ChaCha20Rng,
) -> Result<Opened> {
    let plain: Vec<_> = deals.iter().map(|signed| signed.deal.clone()).collect();
    let qualified = making.qualify(&plain, complaints)?;
    if qualified.dealers().len() != deals.len() {
        return Err(format!("deals that are at fault: {:?}", qualified.faults));
    }
    let publics = making.publics(&qualified)?;
    let keys = match making.key_packages(&qualified, &publics, seat, key, rng)? {
        Ok(keys) => keys,
        Err(complaint) => return Ok(Opened::Wrong(complaint)),
    };
    let round = making.round;
    let params = *round.recipients().params();
    let transcript = Transcript::new(params, round.secrets().len(), &qualified, deals).ok_or("not the run's deals")?;
    Ok(Opened::Sound(Batch { transcript, keys, publics }))
}

impl Work {
    pub fn status(&self) -> RunStatus {
        RunStatus {
            run: self.run,
            secrets: self.record.secrets.len(),
            deals: self.deals.keys().map(|(dealer, _)| dealer).collect::<BTreeSet<_>>().len(),
            verdicts: self.verdicts.len(),
            stage: match self.record.stage {
                Stage::Dealing { .. } => "dealing",
                Stage::Anchored { .. } => "anchored",
                Stage::Active { .. } => "active",
                Stage::Failed { .. } => "failed",
            }
            .into(),
        }
    }

    pub fn making(&self) -> Result<Making<'_>> {
        making(&self.round, &self.record, self.past.as_deref())
    }

    /// The seats that are to deal.
    pub fn dealers(&self, cohort: &Cohort) -> Vec<Seat> {
        match &self.record.source {
            Some(source) => source.dealers.clone(),
            None => (1..).zip(&cohort.seats).filter(|(_, w)| w.standing == Standing::Seated).map(|(s, _)| s).collect(),
        }
    }

    /// Takes in what another warden says about the run.
    pub fn hear(&mut self, cohort: &Cohort, seat: Seat, said: Said, now: u64) {
        match said {
            // Whoever passes it on: the dealer signed it.
            Said::Deal(deal) => self.take_deal(cohort, deal),
            Said::Verdict(complaints) => {
                self.verdicts.insert(seat);
                // Each seat may have one about each other.
                for complaint in complaints.into_iter().filter(|complaint| complaint.seat == seat) {
                    if cohort.warden(complaint.accused).is_err() {
                        continue;
                    }
                    let known = |known: &Complaint| (known.seat, known.accused) == (seat, complaint.accused);
                    if !self.complaints.iter().any(known) {
                        self.complain(complaint);
                    }
                }
            }
            Said::Accept(deals) => {
                let offers = self.offers.entry(seat).or_default();
                let in_order = deals.windows(2).all(|pair| pair[0].0 < pair[1].0);
                if in_order
                    && deals.len() <= cohort.seats.len()
                    && offers.len() < MAX_OFFERS
                    && !offers.contains(&deals)
                {
                    offers.push(deals);
                }
            }
            Said::Want(deals) => {
                for id in deals.into_iter().filter(|id| self.deals.contains_key(id)) {
                    self.wanted.entry(id).or_insert(now);
                }
            }
        }
    }

    fn complain(&mut self, complaint: Complaint) {
        self.complaints.push(complaint);
        // What was fine may not be.
        self.checked.clear();
    }

    /// Every offer, with who made it.
    fn offers(&self) -> Vec<(Seat, Vec<DealId>)> {
        let offers = self.offers.iter();
        offers.flat_map(|(seat, offers)| offers.iter().map(|offer| (*seat, offer.clone()))).collect()
    }

    /// An offer's deals, or else those that are missing.
    fn find(&self, offer: &[DealId]) -> Result<Vec<SignedDeal>, Vec<DealId>> {
        let missing: Vec<_> = offer.iter().filter(|id| !self.deals.contains_key(id)).copied().collect();
        if missing.is_empty() {
            Ok(offer.iter().map(|id| self.deals[id].clone()).collect())
        } else {
            Err(missing)
        }
    }

    pub fn take_deal(&mut self, cohort: &Cohort, deal: SignedDeal) {
        let id = deal_id(&deal);
        self.wanted.remove(&id);
        if self.deals.contains_key(&id) || !self.dealers(cohort).contains(&id.0) {
            return;
        }
        let key = usize::from(id.0).checked_sub(1).and_then(|position| self.keys.0.get(position));
        let Some(key) = key.and_then(|key| Point::from_bytes(*key)) else { return };
        // A dealer makes one. A second shows that it plays tricks, and more are kept only if someone says that they count.
        let known = self.deals.keys().filter(|(known, _)| *known == id.0).count();
        let offered = self.offers.values().flatten().flatten().any(|offered| *offered == id);
        if (known < 2 || offered && known < MAX_DEALS) && deal.holds(&self.scope, &self.record.secrets, &key) {
            self.deals.insert(id, deal);
        }
    }

    /// The deals of those who made one. Who signed several may have given each warden another, so that no two wardens
    /// would agree on which counts.
    fn chosen(&self) -> Vec<SignedDeal> {
        let several = |dealer: Seat| self.deals.keys().filter(|(other, _)| *other == dealer).count() > 1;
        self.deals.iter().filter(|((dealer, _), _)| !several(*dealer)).map(|(_, deal)| deal.clone()).collect()
    }
}

fn deal_file(cohort: u64, run: u64) -> String {
    format!("deal-{cohort}-{run}")
}

/// Named by the anchor: a warden may accept several in a run, and only one counts.
pub(crate) fn batch_file(cohort: u64, run: u64, digest: &[u8; 32]) -> String {
    format!("batch-{cohort}-{run}-{}", hex::encode(&digest[..8]))
}

impl Node {
    /// Keeps up with the cohort's last run.
    pub(crate) fn follow_run(
        &mut self,
        reader: &Reader,
        head: &Head,
        number: u64,
        member: &mut Membership,
    ) -> Result<()> {
        let last = member.record.runs.checked_sub(1);
        let Some(run) = last.filter(|_| member.record.busy) else {
            if let Some(work) = member.work.take() {
                self.vault.remove(&deal_file(number, work.run))?;
                let stage = reader.get::<Run>(&(number, work.run))?.stage;
                let active = if let Stage::Active { anchor } = &stage { Some(anchor::digest(anchor)) } else { None };
                for digest in work.files.iter().filter(|digest| active != Some(**digest)) {
                    self.vault.remove(&batch_file(number, work.run, digest))?;
                }
                if let Some(source) = &work.record.source {
                    match stage {
                        // The secrets are somewhere else now.
                        Stage::Active { .. } => self.changed.extend(work.record.secrets.iter().copied()),
                        Stage::Failed { .. } => {
                            self.count_failure(source, |seat| work.deals.keys().any(|(dealer, _)| *dealer == seat))
                        }
                        _ => {}
                    }
                }
            }
            member.partners.clear();
            return Ok(());
        };
        let record: Run = reader.get(&(number, run))?;
        let other = record.source.as_ref().map(|source| source.cohort).filter(|source| *source != number);
        let other: Option<Cohort> = other.map(|source| reader.get(&source)).transpose()?;
        if let (Some(source), Some(record)) = (&record.source, &other) {
            member.partners = self.chats(reader, source.cohort, record)?.into_iter().flatten().collect();
        }
        match &mut member.work {
            Some(work) if work.run == run => work.record = record,
            _ => {
                let keys = anchor::share_keys(run, &member.record, other.as_ref()).map_err(failed)?;
                let (scope, round) = round(&head.config, number, run, &keys.1, &record)?;
                member.work = Some(Work {
                    run,
                    record,
                    scope,
                    round,
                    keys,
                    past: None,
                    own: None,
                    deals: BTreeMap::new(),
                    verdicts: BTreeSet::new(),
                    complaints: Vec::new(),
                    offers: BTreeMap::new(),
                    checked: BTreeSet::new(),
                    built: BTreeMap::new(),
                    files: BTreeSet::new(),
                    wanted: BTreeMap::new(),
                });
            }
        }
        Ok(())
    }

    /// This warden's shares of a batch that its cohort holds, from the file it keeps.
    pub(crate) fn load_batch(
        &mut self,
        reader: &Reader,
        head: &Head,
        number: u64,
        member: &mut Membership,
        run: u64,
    ) -> Result<()> {
        if member.batches.contains_key(&run) {
            return Ok(());
        }
        let record: Run = reader.get(&(number, run))?;
        let (Stage::Active { anchor } | Stage::Anchored { anchor, .. }) = &record.stage else {
            return Err(format!("run {run} made no secrets"));
        };
        let batch = self.read_batch(reader, head, number, member, run, &record, anchor)?;
        member.batches.insert(run, batch.ok_or_else(|| format!("this warden has no shares of run {run}"))?);
        Ok(())
    }

    /// The round of one of the cohort's runs, and the public data that a move's deals are checked by.
    fn past_round(
        &mut self,
        reader: &Reader,
        head: &Head,
        number: u64,
        member: &Membership,
        run: u64,
        record: &Run,
    ) -> Result<(Round, Option<Vec<PublicKeyPackage>>)> {
        let receivers = anchor::share_keys(run, &member.record, None).map_err(failed)?.1;
        let (_, round) = round(&head.config, number, run, &receivers, record)?;
        let past = match &record.source {
            Some(source) => {
                let past = self.past(reader, head, source)?;
                Some(past.ok_or_else(|| format!("waiting for the transcripts that run {run} moved secrets from"))?)
            }
            None => None,
        };
        Ok((round, past))
    }

    #[allow(clippy::too_many_arguments)]
    fn read_batch(
        &mut self,
        reader: &Reader,
        head: &Head,
        number: u64,
        member: &Membership,
        run: u64,
        record: &Run,
        anchor: &Anchor,
    ) -> Result<Option<Batch>> {
        let Some(file) = self.vault.load(&batch_file(number, run, &anchor::digest(anchor)))? else {
            return Ok(None);
        };
        let deals: Vec<SignedDeal> = borsh::from_slice(&file).map_err(failed)?;
        let (round, past) = self.past_round(reader, head, number, member, run, record)?;
        let making = making(&round, record, past.as_deref())?;
        match open(&making, &deals, &[], member.seat, &self.key, &mut self.rng)? {
            Opened::Sound(batch) if batch.transcript.anchor() == *anchor => Ok(Some(batch)),
            _ => Err(format!("the file of run {run} is not the anchored batch")),
        }
    }

    /// Deletes a batch's deals.
    /// Deletes a batch's deals, and with them this warden's shares. Its rows stay, for audits.
    pub(crate) fn drop_batch(&self, reader: &Reader, cohort: u64, number: u64, run: &Run) -> Result<()> {
        let (Stage::Active { anchor } | Stage::Anchored { anchor, .. }) = &run.stage else { return Ok(()) };
        self.keep_rows(reader, cohort, number)?;
        self.vault.remove(&batch_file(cohort, number, &anchor::digest(anchor)))
    }

    /// Saves a batch's deals.
    fn keep_batch(&self, cohort: u64, run: u64, digest: &[u8; 32], deals: &[SignedDeal]) -> Result<()> {
        self.vault.save(&batch_file(cohort, run, digest), &borsh::to_vec(deals).map_err(failed)?)
    }

    /// Gets the deals that make an anchor from another warden. They hold this warden's shares, encrypted to it.
    #[allow(clippy::too_many_arguments)]
    fn fetch(
        &mut self,
        chat: &dyn Chat,
        cohort: u64,
        member: &mut Membership,
        run: u64,
        anchor: &Anchor,
        now: u64,
    ) -> Result<Option<Vec<SignedDeal>>> {
        if let Entry::Occupied(fetch) = member.fetches.entry(run) {
            let deals = &fetch.get().deals;
            if anchor.dealers.iter().all(|dealer| deals.contains_key(dealer)) {
                let mut deals = fetch.remove().deals;
                deals.retain(|dealer, _| anchor.dealers.contains(dealer));
                return Ok(Some(deals.into_values().collect()));
            }
        }
        if self.try_again(&format!("fetch run {run} of cohort {cohort}"), 5 * self.timing.again, now) {
            let Some((from, address)) = self.any_other(member) else { return Ok(None) };
            member.fetches.insert(run, Fetch { from, dealers: anchor.dealers.clone(), deals: BTreeMap::new() });
            tell(chat, &address, cohort, About::Lost { run })?;
        }
        Ok(None)
    }

    /// Gives others the deals they lost.
    pub(crate) fn give_back(
        &mut self,
        reader: &Reader,
        chat: &dyn Chat,
        cohort: u64,
        member: &mut Membership,
        now: u64,
    ) -> Result<()> {
        while let Some((seat, run)) = member.lost.pop_first() {
            let Some(address) = member.chat_of(seat) else { continue };
            if !self.try_again(&format!("give seat {seat} run {run} of cohort {cohort}"), 4 * self.timing.again, now) {
                continue;
            }
            let record: Run = reader.get(&(cohort, run))?;
            let (Stage::Active { anchor } | Stage::Anchored { anchor, .. }) = &record.stage else { continue };
            let file = self.vault.load(&batch_file(cohort, run, &anchor::digest(anchor)))?;
            let Some(file) = file else { continue };
            for deal in borsh::from_slice::<Vec<SignedDeal>>(&file).map_err(failed)? {
                tell(chat, &address, cohort, About::Kept { run, deal })?;
            }
            self.note(now, format!("gave seat {seat} the deals of run {run} of cohort {cohort}"));
            // A few bytes ask for a lot. The next one waits for the next look.
            return Ok(());
        }
        Ok(())
    }

    /// Sees to it that this warden has its shares of every secret that the cohort holds.
    pub(crate) fn recover(
        &mut self,
        reader: &Reader,
        chat: &dyn Chat,
        head: &Head,
        cohort: u64,
        member: &mut Membership,
        now: u64,
    ) -> Result<()> {
        // A warden that came later has no shares of what was there before.
        let from = member.record.warden(member.seat).map_err(failed)?.from;
        let runs = self.secrets.values().filter_map(|(_, secret)| match secret.state {
            State::Active { cohort: own, run, .. } if own == cohort && run >= from && !member.kept.contains(&run) => {
                Some(run)
            }
            _ => None,
        });
        for run in runs.collect::<BTreeSet<_>>() {
            let record: Run = reader.get(&(cohort, run))?;
            let Stage::Active { anchor } = &record.stage else { continue };
            let digest = anchor::digest(anchor);
            if self.vault.load(&batch_file(cohort, run, &digest))?.is_none() {
                let Some(deals) = self.fetch(chat, cohort, member, run, anchor, now)? else { continue };
                let (round, past) = self.past_round(reader, head, cohort, member, run, &record)?;
                let making = making(&round, &record, past.as_deref())?;
                match open(&making, &deals, &[], member.seat, &self.key, &mut self.rng)? {
                    Opened::Sound(batch) if batch.transcript.anchor() == *anchor => {
                        self.keep_batch(cohort, run, &digest, &deals)?;
                        self.note(now, format!("got the shares of run {run} of cohort {cohort}"));
                    }
                    Opened::Sound(_) => return Err(format!("was given other deals for run {run}")),
                    // It had a time to say so, and the anchor stands. Such a seat cannot help with these secrets.
                    Opened::Wrong(complaint) => {
                        return Err(format!("seat {} dealt it a wrong share in run {run}", complaint.accused));
                    }
                }
            }
            member.kept.insert(run);
        }
        Ok(())
    }

    /// Starts runs, and does this warden's part in them.
    pub(crate) fn work(
        &mut self,
        reader: &Reader,
        chat: &dyn Chat,
        head: &Head,
        number: u64,
        member: &mut Membership,
        now: u64,
    ) -> Result<()> {
        let Some(mut work) = member.work.take() else { return self.start(reader, head, number, member, now) };
        if let (Some(source), None) = (&work.record.source, &work.past) {
            match self.past(reader, head, source) {
                Ok(past) => work.past = past,
                Err(error) => self.note(now, format!("cohort {number}: {error}")),
            }
        }
        let result = match work.record.stage.clone() {
            Stage::Dealing { since } if now >= since.saturating_add(head.config.run_time) => {
                let what = format!("give up on run {} of cohort {number}", work.run);
                self.close_run(reader, number, member, &work, &what, now)
            }
            Stage::Dealing { since } => self.deal(reader, chat, head, number, member, &mut work, since, now),
            Stage::Anchored { since, anchor, .. } => {
                let checked = self.contest(reader, chat, number, member, &mut work, &anchor, now);
                if now >= since.saturating_add(head.config.challenge_time) {
                    let what = format!("activate the secrets of run {} of cohort {number}", work.run);
                    checked.and(self.close_run(reader, number, member, &work, &what, now))
                } else {
                    checked
                }
            }
            Stage::Active { .. } | Stage::Failed { .. } => Ok(()),
        };
        member.work = Some(work);
        result
    }

    fn start(&mut self, reader: &Reader, head: &Head, number: u64, member: &mut Membership, now: u64) -> Result<()> {
        let stalled = member.record.warden(member.seat).map_err(failed)?.stalled;
        // Without a quorum to talk to, it would come to nothing.
        if member.record.phase != Phase::Open || stalled || member.present < head.config.quorum.into() {
            return Ok(());
        }
        // First every seat has shares of what the cohort holds. New secrets wait.
        if self.start_repair(reader, head, number, member, now)? {
            return Ok(());
        }
        let mut oldest = u64::MAX;
        let mut secrets = Vec::new();
        for (id, secret) in self.secrets.values() {
            match secret.state {
                State::Assigned { cohort, since, .. }
                    if cohort == number && in_time(&head.config, since, now.saturating_add(self.timing.turn)) =>
                {
                    oldest = oldest.min(since);
                    secrets.push(*id);
                }
                _ => {}
            }
        }
        secrets.truncate(MAX_BATCH);
        if secrets.is_empty() || secrets.len() < MAX_BATCH && now < oldest.saturating_add(self.timing.gather) {
            return Ok(());
        }
        let what = format!("start run {} of cohort {number}", member.record.runs);
        if !self.my_turn(&what, usize::from(member.seat) - 1, member.seats(), self.timing.turn, now) {
            return Ok(());
        }
        self.act(reader.0, now, &what, Instruction::StartRun { cohort: number, secrets }).map(drop)
    }

    fn close_run(
        &mut self,
        reader: &Reader,
        cohort: u64,
        member: &Membership,
        work: &Work,
        what: &str,
        now: u64,
    ) -> Result<()> {
        if !self.my_turn(what, usize::from(member.seat) - 1, member.seats(), self.timing.turn, now) {
            return Ok(());
        }
        let run = work.run;
        let instruction = match work.record.stage {
            Stage::Dealing { .. } => Instruction::Expire { cohort, run },
            _ => Instruction::Activate { cohort, run },
        };
        self.act(reader.0, now, what, instruction).map(drop)
    }

    #[allow(clippy::too_many_arguments)]
    fn deal(
        &mut self,
        reader: &Reader,
        chat: &dyn Chat,
        head: &Head,
        number: u64,
        member: &mut Membership,
        work: &mut Work,
        since: u64,
        now: u64,
    ) -> Result<()> {
        // A move's deals cannot be checked without the public data of the secrets that move.
        if member.group.is_none() || work.making().is_err() {
            return Ok(());
        }
        let run = work.run;
        let dealers = work.dealers(&member.record);
        // A closed cohort's wardens deal to its heir from outside.
        let deals = dealers.contains(&member.seat) && work.record.source.as_ref().is_none_or(|s| s.cohort == number);
        if deals && work.own.is_none() {
            let old = match &work.record.source {
                Some(source) => self.old_keys(reader, head, number, member, source)?,
                None => Vec::new(),
            };
            let deal =
                self.own_deal(number, run, &work.making()?, &work.scope, &work.record.secrets, member.seat, &old)?;
            let id = deal_id(&deal);
            self.say(chat, number, member, About::Run { run, said: Said::Deal(deal.clone()) }, now)?;
            work.deals.insert(id, deal);
            work.own = Some(id);
        }
        self.give(chat, number, member, work, now)?;

        let seated: BTreeSet<_> = member.seated().collect();
        let dealt = dealers.iter().all(|seat| work.deals.keys().any(|(dealer, _)| dealer == seat));
        let deadline = since.saturating_add(self.timing.deal);
        if !work.verdicts.contains(&member.seat) && (dealt || now >= deadline) {
            self.judge(chat, number, member, work, now)?;
        }

        let order = rank(&format!("lead run {run} of cohort {number}"), usize::from(member.seat) - 1, member.seats());
        let judged = work.verdicts.is_superset(&seated);
        let deadline = deadline.saturating_add(self.timing.verify);
        let lead =
            if judged && order == 0 { 0 } else { deadline.saturating_add(order.saturating_mul(self.timing.turn)) };
        let offered = work.offers.contains_key(&member.seat);
        if work.built.is_empty() && !offered && now >= lead {
            self.offer(chat, number, member, work, now)?;
        }
        self.check_offers(chat, number, member, work, now)?;
        self.accept(reader, number, member, work, now)
    }

    /// This warden's deal, made once. It is in a file before anyone sees it, since a dealer that makes two in a run is at
    /// fault.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn own_deal(
        &mut self,
        cohort: u64,
        run: u64,
        making: &Making,
        scope: &Scope,
        secrets: &[SecretId],
        seat: Seat,
        old: &[KeyPackage],
    ) -> Result<SignedDeal> {
        let file = deal_file(cohort, run);
        if let Some(saved) = self.vault.load(&file)? {
            return borsh::from_slice(&saved).map_err(failed);
        }
        let deal = making.deal(seat, old, &mut self.rng)?;
        let signed = SignedDeal::new(scope, secrets, deal, &self.key, &mut self.rng);
        let signed = signed.ok_or("this deal cannot be signed")?;
        self.vault.save(&file, &borsh::to_vec(&signed).map_err(failed)?)?;
        Ok(signed)
    }

    /// Passes on deals that others lack: first the dealer, then whoever says that the deal counts, then the others.
    fn give(&mut self, chat: &dyn Chat, number: u64, member: &mut Membership, work: &mut Work, now: u64) -> Result<()> {
        let mut due = Vec::new();
        for (id, asked) in &work.wanted {
            let offered = work.offers.get(&member.seat).is_some_and(|own| own.iter().flatten().any(|own| own == id));
            let order = match (id.0 == member.seat, offered) {
                (true, _) => 0,
                (_, true) => 1,
                _ => 2 + rank(&hex::encode(id.1), usize::from(member.seat) - 1, member.seats()),
            };
            if now >= asked.saturating_add(order.saturating_mul(self.timing.again)) {
                due.push(*id);
            }
        }
        for id in due {
            if !self.try_again(&format!("give {}", hex::encode(id.1)), 2 * self.timing.again, now) {
                continue;
            }
            work.wanted.remove(&id);
            if let Some(deal) = work.deals.get(&id).cloned() {
                self.say(chat, number, member, About::Run { run: work.run, said: Said::Deal(deal) }, now)?;
            }
        }
        Ok(())
    }

    /// Checks the deals there are, and tells the others.
    fn judge(
        &mut self,
        chat: &dyn Chat,
        number: u64,
        member: &mut Membership,
        work: &mut Work,
        now: u64,
    ) -> Result<()> {
        let chosen = work.chosen();
        let plain: Vec<_> = chosen.iter().map(|signed| signed.deal.clone()).collect();
        let qualified = work.making()?.sound(&plain, &work.complaints)?;
        let found = work.round.complaints(&qualified, member.seat, &self.key, &mut self.rng).map_err(failed)?;
        for complaint in &found {
            self.note(now, format!("cohort {number}: seat {} dealt this warden a wrong share", complaint.accused));
        }
        let said = Said::Verdict(found.clone());
        self.say(chat, number, member, About::Run { run: work.run, said }, now)?;
        found.into_iter().for_each(|complaint| work.complain(complaint));
        work.verdicts.insert(member.seat);
        Ok(())
    }

    /// Says which deals should count: one of each dealer that nobody showed at fault.
    fn offer(
        &mut self,
        chat: &dyn Chat,
        number: u64,
        member: &mut Membership,
        work: &mut Work,
        now: u64,
    ) -> Result<()> {
        let chosen = work.chosen();
        let plain: Vec<_> = chosen.iter().map(|signed| signed.deal.clone()).collect();
        let qualified = work.making()?.sound(&plain, &work.complaints)?;
        let dealers: BTreeSet<_> = qualified.dealers().into_iter().collect();
        let offer: Vec<_> = chosen.iter().map(deal_id).filter(|(dealer, _)| dealers.contains(dealer)).collect();
        self.say(chat, number, member, About::Run { run: work.run, said: Said::Accept(offer.clone()) }, now)?;
        self.note(now, format!("cohort {number}: offered an anchor of {} deals for run {}", offer.len(), work.run));
        work.offers.insert(member.seat, vec![offer]);
        Ok(())
    }

    /// Makes the anchors that others accept, where this warden has the deals and finds its shares in order.
    fn check_offers(
        &mut self,
        chat: &dyn Chat,
        number: u64,
        member: &mut Membership,
        work: &mut Work,
        now: u64,
    ) -> Result<()> {
        let run = work.run;
        let before = if work.checked.is_empty() { std::mem::take(&mut work.built) } else { BTreeMap::new() };
        for (from, offer) in work.offers() {
            if work.checked.contains(&offer) {
                continue;
            }
            let deals = match work.find(&offer) {
                Ok(deals) => deals,
                Err(missing) => {
                    self.want(chat, number, member, run, from, missing, now)?;
                    continue;
                }
            };
            let opened = open(&work.making()?, &deals, &work.complaints, member.seat, &self.key, &mut self.rng);
            match opened {
                Ok(Opened::Sound(batch)) => {
                    let anchor = batch.transcript.anchor();
                    let digest = anchor::digest(&anchor);
                    // Before LEZ hears that this warden has its shares.
                    self.keep_batch(number, run, &digest, &deals)?;
                    work.files.insert(digest);
                    let at = before.get(&digest).map_or(now, |before| before.at);
                    work.built.entry(digest).or_insert(Built { anchor, from, at });
                }
                Ok(Opened::Wrong(complaint)) => {
                    let said = Said::Verdict(vec![complaint]);
                    self.say(chat, number, member, About::Run { run, said }, now)?;
                    work.complain(complaint);
                }
                Err(error) => self.note(now, format!("cohort {number}: seat {from}'s offer for run {run}: {error}")),
            }
            work.checked.insert(offer);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn want(
        &mut self,
        chat: &dyn Chat,
        number: u64,
        member: &mut Membership,
        run: u64,
        from: Seat,
        missing: Vec<DealId>,
        now: u64,
    ) -> Result<()> {
        if self.try_again(&format!("want {number} {run} {from}"), 2 * self.timing.again, now) {
            self.say(chat, number, member, About::Run { run, said: Said::Want(missing) }, now)?;
        }
        Ok(())
    }

    /// Accepts on LEZ, one warden after another: they all write to one record, and only one can in a block.
    fn accept(&mut self, reader: &Reader, cohort: u64, member: &Membership, work: &Work, now: u64) -> Result<()> {
        let run = work.run;
        let mut offers = Vec::new();
        for (digest, built) in &work.built {
            let accepted = reader.find::<Proposal>(&(cohort, run, *digest))?.map_or(vec![], |known| known.accepted);
            if !accepted.contains(&member.seat) {
                offers.push((accepted, built));
            }
        }
        // First what is closest to enough.
        offers.sort_by_key(|(accepted, _)| std::cmp::Reverse(accepted.len()));
        let Some((accepted, built)) = offers.first() else { return Ok(()) };
        let what = format!("accept the anchor of run {run} of cohort {cohort}");
        let order = |seat: Seat| (seat != built.from, rank(&what, usize::from(seat) - 1, member.seats()));
        let before = member.seated().filter(|seat| !accepted.contains(seat) && order(*seat) < order(member.seat));
        let turn = built.at.saturating_add((before.count() as u64).saturating_mul(self.timing.next));
        if now < turn {
            return Ok(());
        }
        self.act(reader.0, now, &what, Instruction::Accept { cohort, run, anchor: built.anchor.clone() }).map(drop)
    }

    /// Looks at an anchor that others accepted and this warden did not. If it gives this warden a wrong share, LEZ hears
    /// of it.
    #[allow(clippy::too_many_arguments)]
    fn contest(
        &mut self,
        reader: &Reader,
        chat: &dyn Chat,
        cohort: u64,
        member: &mut Membership,
        work: &mut Work,
        anchor: &Anchor,
        now: u64,
    ) -> Result<()> {
        let (run, digest) = (work.run, anchor::digest(anchor));
        self.give(chat, cohort, member, work, now)?;
        if work.built.contains_key(&digest) {
            return Ok(());
        }
        let built = Built { anchor: anchor.clone(), from: member.seat, at: now };
        // A node that has just started may have a file.
        if self.vault.load(&batch_file(cohort, run, &digest))?.is_some() {
            work.built.insert(digest, built);
            return Ok(());
        }
        let offers = work.offers().into_iter().map(|(_, offer)| offer);
        let offers = offers.filter(|offer| offer.iter().map(|(dealer, _)| dealer).eq(&anchor.dealers));
        let mut found: Vec<_> = offers.filter_map(|offer| work.find(&offer).ok()).collect();
        if found.is_empty() {
            found.extend(self.fetch(chat, cohort, member, run, anchor, now)?);
        }
        for deals in found {
            let opened = open(&work.making()?, &deals, &[], member.seat, &self.key, &mut self.rng)?;
            match opened {
                Opened::Sound(batch) if batch.transcript.anchor() == *anchor => {
                    self.keep_batch(cohort, run, &digest, &deals)?;
                    work.files.insert(digest);
                    work.built.insert(digest, built);
                    return Ok(());
                }
                Opened::Sound(_) => {}
                Opened::Wrong(complaint) => {
                    let challenge = share_challenge(&work.making()?, &deals, anchor, &complaint)?;
                    let Some(challenge) = challenge else { continue };
                    let what = format!("challenge seat {}'s share in run {run} of cohort {cohort}", complaint.accused);
                    return self.act(reader.0, now, &what, Instruction::Challenge { cohort, run, challenge }).map(drop);
                }
            }
        }
        Ok(())
    }
}

/// A complaint as LEZ takes it, about a transcript that only its receiver knows to be wrong. `None` if the anchor is of
/// other deals.
fn share_challenge(
    making: &Making,
    deals: &[SignedDeal],
    anchor: &Anchor,
    complaint: &Complaint,
) -> Result<Option<Challenge>> {
    let plain: Vec<_> = deals.iter().map(|signed| signed.deal.clone()).collect();
    let qualified = making.sound(&plain, &[])?;
    let round = making.round;
    let params = *round.recipients().params();
    let transcript = Transcript::new(params, round.secrets().len(), &qualified, deals).ok_or("not the run's deals")?;
    if transcript.anchor() != *anchor {
        return Ok(None);
    }
    let dealer = anchor.dealers.iter().position(|dealer| *dealer == complaint.accused).ok_or("no such dealer")? as u16;
    let secret = complaint.item as u16;
    let piece = |leaf| transcript.piece(leaf).ok_or("the transcript has no such leaf");
    let deal = deals.iter().find(|signed| signed.deal.dealer == complaint.accused).ok_or("no such deal")?;
    let shares = deal.deal.secrets.get(complaint.item as usize).ok_or("no such secret")?.shares.clone();
    Ok(Some(Challenge::Share {
        secret,
        dealer,
        seat: complaint.seat,
        header: piece(Leaf::Header(dealer))?,
        dealt: piece(Leaf::Dealt(secret, dealer))?,
        shares,
        opening: complaint.opening,
    }))
}
