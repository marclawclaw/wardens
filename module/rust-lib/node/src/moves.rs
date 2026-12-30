//! A cohort's life after it formed: seats filled again, secrets dealt anew, and handed over once the cohort closes.
//!
//! A move deals secrets again from the shares of the seats that had them. Its deals are checked against the public shares
//! of the run each secret is from, which a warden that was not there gets from the others as that run's rows: they
//! make its transcript, whose anchor is on LEZ.
use std::collections::BTreeMap;

use rand_core::RngCore;
use wardens_core::anchor::{self, Run, Source, Stage, MAX_BATCH};
use wardens_core::bond::Registration;
use wardens_core::cohort::{Cohort, Phase, Standing, MAX_BATCHES, MAX_FORMER};
use wardens_core::draw;
use wardens_core::formation::{self, Formation, Ready};
use wardens_core::message::Instruction;
use wardens_core::program::{Head, State};
use wardens_core::transcript::{Row, SignedDeal, Transcript};
use wardens_threshold::{KeyPackage, PublicKeyPackage, Seat, SecretId};

use crate::cohorts::Membership;
use crate::ledger::Reader;
use crate::run::{batch_file, making, round};
use crate::talk::{tell, About, Said};
use crate::{rank, Address, Chat, Node, Result};

/// Transcripts of past runs kept at hand, requests for rows kept, and rows kept of each run that this warden waits for.
const MAX_TRANSCRIPTS: usize = 64;
const MAX_ASKS: usize = 64;
const MAX_ROWS: usize = 256;

fn failed(error: impl std::fmt::Debug) -> String {
    format!("{error:?}")
}

/// The file of a run's rows, from another warden and checked against its anchor.
fn rows_file(cohort: u64, run: u64) -> String {
    format!("rows-{cohort}-{run}")
}

/// Who can be asked about a cohort, by seat: their addresses in Logos Chat and the accounts that gave them.
pub(crate) type Chats = Vec<Option<(wardens_core::AccountId, Address)>>;

/// What the node keeps about cohorts other than those it has a seat in, and about runs it did not take part in.
#[derive(Default)]
pub(crate) struct Lineage {
    /// Where each cohort's wardens are in Logos Chat, by seat, from the Ready records of those who have the seats.
    chats: BTreeMap<u64, Chats>,
    /// Transcripts of runs, checked against their anchors.
    transcripts: BTreeMap<(u64, u64), Transcript>,
    /// Runs whose rows this warden waits for, since when, and those that came.
    wanted: BTreeMap<(u64, u64), u64>,
    rows: BTreeMap<(u64, u64), BTreeMap<Seat, Row>>,
    /// Who asked for which run's rows.
    asks: std::collections::BTreeSet<(Address, u64, u64)>,
    /// How often runs that a seat was to deal in came to nothing.
    failures: BTreeMap<(u64, Seat), u32>,
    /// Cohorts that a draw is filling a seat of, in which this warden may have one.
    pub watch: std::collections::BTreeSet<u64>,
}

impl Node {
    /// Where a cohort's wardens are in Logos Chat, by seat. Only a Ready record of the seat's warden counts.
    pub(crate) fn chats(&mut self, reader: &Reader, cohort: u64, record: &Cohort) -> Result<Vec<Option<Address>>> {
        let known = self.lineage.chats.entry(cohort).or_default();
        known.resize(record.seats.len(), None);
        for (seat, warden) in (1..).zip(&record.seats) {
            let place = &mut known[usize::from(seat) - 1];
            if place.is_some_and(|(by, _)| by == warden.account) {
                continue;
            }
            *place = reader
                .find::<Ready>(&(cohort, seat))?
                .filter(|ready| ready.by == warden.account)
                .map(|r| (r.by, r.chat));
        }
        Ok(known.iter().map(|place| place.map(|(_, chat)| chat)).collect())
    }

    /// Whether a message from this address is from a warden of a cohort this warden deals with.
    pub(crate) fn knows(&self, from: &Address) -> bool {
        self.cohorts.values().any(|member| member.has_seat(from) || member.partners.contains(from))
    }

    /// A run's rows, if this warden has them: from its own file of the batch, or from others.
    pub(crate) fn rows(&self, reader: &Reader, cohort: u64, run: u64) -> Result<Option<Vec<Row>>> {
        if let Some(file) = self.vault.load(&rows_file(cohort, run))? {
            return borsh::from_slice(&file).map(Some).map_err(failed);
        }
        let Some(record) = reader.find::<Run>(&(cohort, run))? else { return Ok(None) };
        let (Stage::Active { anchor } | Stage::Anchored { anchor, .. }) = &record.stage else { return Ok(None) };
        let Some(file) = self.vault.load(&batch_file(cohort, run, &anchor::digest(anchor)))? else { return Ok(None) };
        let mut deals: Vec<SignedDeal> = borsh::from_slice(&file).map_err(failed)?;
        deals.sort_by_key(|deal| deal.deal.dealer);
        let rows = deals.iter().filter(|deal| anchor.dealers.contains(&deal.deal.dealer)).map(SignedDeal::row);
        Ok(rows.collect())
    }

    /// Keeps a run's rows in a file of their own.
    pub(crate) fn keep_rows(&self, reader: &Reader, cohort: u64, run: u64) -> Result<()> {
        if self.vault.load(&rows_file(cohort, run))?.is_some() {
            return Ok(());
        }
        let Some(rows) = self.rows(reader, cohort, run)? else { return Ok(()) };
        self.vault.save(&rows_file(cohort, run), &borsh::to_vec(&rows).map_err(failed)?)
    }

    /// Deletes this warden's shares of batches that the cohort no longer has: all their secrets moved, or are over. As
    /// long as a block could be replaced after it was taken for final, they stay.
    pub(crate) fn tidy_batches(
        &mut self,
        reader: &Reader,
        number: u64,
        member: &mut Membership,
        now: u64,
    ) -> Result<()> {
        let mut runs: Vec<_> = member.kept.iter().copied().collect();
        runs.extend(member.batches.keys().copied());
        for run in runs {
            if member.record.batches.iter().any(|batch| batch.run == run) {
                member.gone.remove(&run);
                continue;
            }
            let since = *member.gone.entry(run).or_insert(now);
            if now < since.saturating_add(self.timing.keep) {
                continue;
            }
            let record: Run = reader.get(&(number, run))?;
            self.drop_batch(reader, number, run, &record)?;
            member.kept.remove(&run);
            member.batches.remove(&run);
            member.gone.remove(&run);
            self.note(now, format!("deleted the shares of run {run} of cohort {number}"));
        }
        Ok(())
    }

    /// The transcript of an active run, if this warden has its rows. Otherwise it asks for them.
    fn transcript(&mut self, reader: &Reader, head: &Head, cohort: u64, run: u64) -> Result<Option<&Transcript>> {
        if !self.lineage.transcripts.contains_key(&(cohort, run)) {
            let record: Run = reader.get(&(cohort, run))?;
            let Stage::Active { anchor } = &record.stage else {
                return Err(format!("run {run} of {cohort} is not active"));
            };
            let Some(rows) = self.rows(reader, cohort, run)? else {
                self.lineage.wanted.entry((cohort, run)).or_insert(0);
                return Ok(None);
            };
            let transcript = Transcript::from_rows(head.config.params, record.secrets.len(), &rows);
            let transcript = transcript.filter(|transcript| transcript.anchor() == *anchor);
            let transcript = transcript.ok_or_else(|| format!("the rows of run {run} of cohort {cohort} are wrong"))?;
            if self.lineage.transcripts.len() >= MAX_TRANSCRIPTS {
                self.lineage.transcripts.pop_first();
            }
            self.lineage.transcripts.insert((cohort, run), transcript);
        }
        Ok(self.lineage.transcripts.get(&(cohort, run)))
    }

    /// By secret, its public data in the run that a move takes it from, once this warden has those runs' rows.
    pub(crate) fn past(
        &mut self,
        reader: &Reader,
        head: &Head,
        source: &Source,
    ) -> Result<Option<Vec<PublicKeyPackage>>> {
        let mut past = Vec::with_capacity(source.places.len());
        let mut missing = false;
        for (run, item, key) in &source.places {
            let Some(transcript) = self.transcript(reader, head, source.cohort, *run)? else {
                missing = true;
                continue;
            };
            if transcript.keys.get(usize::from(*item)) != Some(key) {
                return Err(format!("secret {item} of run {run} of cohort {} has another key", source.cohort));
            }
            past.push(transcript.publics(usize::from(*item)).ok_or("a transcript without public shares")?);
        }
        Ok((!missing).then_some(past))
    }

    /// This warden's shares of the secrets that a move takes from its cohort.
    pub(crate) fn old_keys(
        &mut self,
        reader: &Reader,
        head: &Head,
        number: u64,
        member: &mut Membership,
        source: &Source,
    ) -> Result<Vec<KeyPackage>> {
        let mut keys = Vec::with_capacity(source.places.len());
        for (run, item, _) in &source.places {
            self.load_batch(reader, head, number, member, *run)?;
            keys.push(member.batches[run].keys.get(usize::from(*item)).ok_or("no such secret")?.clone());
        }
        Ok(keys)
    }

    /// Takes in a run's row from another warden, if this one waits for it.
    pub(crate) fn take_row(&mut self, of: u64, run: u64, row: Row) {
        if !self.lineage.wanted.contains_key(&(of, run)) {
            return;
        }
        let rows = self.lineage.rows.entry((of, run)).or_default();
        if rows.len() < MAX_ROWS || rows.contains_key(&row.header.dealer) {
            rows.insert(row.header.dealer, row);
        }
    }

    pub(crate) fn take_ask(&mut self, from: Address, of: u64, run: u64) {
        if self.lineage.asks.len() < MAX_ASKS {
            self.lineage.asks.insert((from, of, run));
        }
    }

    /// Keeps the rows that came, where they make the transcript of the anchor on LEZ, and asks for those that did not.
    pub(crate) fn exchange_rows(&mut self, reader: &Reader, head: &Head, chat: &dyn Chat, now: u64) -> Result<()> {
        for ((of, run), rows) in std::mem::take(&mut self.lineage.rows) {
            let record: Run = reader.get(&(of, run))?;
            let Stage::Active { anchor } = &record.stage else { continue };
            if !anchor.dealers.iter().all(|dealer| rows.contains_key(dealer)) {
                self.lineage.rows.insert((of, run), rows);
                continue;
            }
            let rows: Vec<Row> = anchor.dealers.iter().map(|dealer| rows[dealer].clone()).collect();
            let transcript = Transcript::from_rows(head.config.params, record.secrets.len(), &rows);
            // Whoever sent a wrong one, the next answer may be right.
            if transcript.is_some_and(|transcript| transcript.anchor() == *anchor) {
                self.vault.save(&rows_file(of, run), &borsh::to_vec(&rows).map_err(failed)?)?;
                self.lineage.wanted.remove(&(of, run));
                self.note(now, format!("got the rows of run {run} of cohort {of}"));
            }
        }
        // One request at a time, to someone else each time.
        let wanted: Vec<_> = self.lineage.wanted.keys().copied().collect();
        for (of, run) in wanted {
            if !self.try_again(&format!("ask for the rows of run {run} of cohort {of}"), 5 * self.timing.again, now) {
                continue;
            }
            let record: Cohort = reader.get(&of)?;
            let chats: Vec<_> =
                self.chats(reader, of, &record)?.into_iter().flatten().filter(|a| *a != self.chat).collect();
            let Some(address) = chats.get(self.rng.next_u32() as usize % chats.len().max(1)) else { continue };
            tell(chat, address, of, About::Ask { of, run })?;
        }
        // And one answer at a time.
        while let Some((to, of, run)) = self.lineage.asks.pop_first() {
            let what = format!("give the rows of run {run} of cohort {of} to {}", hex::encode(&to[..4]));
            if !self.try_again(&what, 4 * self.timing.again, now) {
                continue;
            }
            let Some(rows) = self.rows(reader, of, run)? else { continue };
            for row in rows {
                tell(chat, &to, of, About::Row { of, run, row })?;
            }
            self.note(now, what);
            return Ok(());
        }
        Ok(())
    }

    /// `t` seats to deal in a move of secrets from `first` on: those that have shares of them, and that were heard of
    /// late, unless they failed before.
    fn choose_dealers(&self, head: &Head, number: u64, member: &Membership, first: u64, now: u64) -> Option<Vec<Seat>> {
        let t = head.config.params.t();
        let heard = |seat: Seat| {
            seat == member.seat
                || member.heard.get(&seat).is_some_and(|last| now < last.saturating_add(self.timing.silence))
        };
        let mut seats: Vec<_> = (1..)
            .zip(&member.record.seats)
            .filter(|(_, warden)| warden.from <= first && warden.standing != Standing::Excluded)
            .map(|(seat, warden)| {
                let failures = self.lineage.failures.get(&(number, seat)).copied().unwrap_or(0);
                let order = rank(&format!("deal from {number} {first}"), usize::from(seat) - 1, member.seats());
                ((warden.standing != Standing::Seated, !heard(seat), failures, order), seat)
            })
            .collect();
        seats.sort_unstable();
        if seats.len() < t {
            return None;
        }
        let mut dealers: Vec<_> = seats.into_iter().take(t).map(|(_, seat)| seat).collect();
        dealers.sort_unstable();
        Some(dealers)
    }

    /// Active secrets of a cohort that this node knows of, from the oldest batch on.
    fn held(&self, number: u64) -> Vec<(u64, u16, SecretId)> {
        let mut held: Vec<_> = self
            .secrets
            .values()
            .filter_map(|(id, secret)| match secret.state {
                State::Active { cohort, run, item, .. } if cohort == number => Some((run, item, *id)),
                _ => None,
            })
            .collect();
        held.sort_unstable();
        held
    }

    /// Starts a move within the cohort, of whole batches, if a seat has a new warden that has no shares of some batch, or if there are
    /// too many batches. Returns whether there is one to start.
    pub(crate) fn start_repair(
        &mut self,
        reader: &Reader,
        head: &Head,
        number: u64,
        member: &Membership,
        now: u64,
    ) -> Result<bool> {
        let record = &member.record;
        let merge = record.batches.len() >= MAX_BATCHES / 2;
        if record.settled() && !merge {
            return Ok(false);
        }
        let held = whole_batches(record, self.held(number));
        // Batches too full to merge two are left as they are; a repair waits for this warden to follow its batches.
        let Some(first) = held.first().map(|(run, ..)| *run) else { return Ok(!record.settled()) };
        let Some(dealers) = self.choose_dealers(head, number, member, first, now) else {
            return Err(format!("too few seats of cohort {number} have the shares of run {first}"));
        };
        let what = format!("deal the secrets of cohort {number} anew, from run {first}");
        if self.my_turn(&what, usize::from(member.seat) - 1, member.seats(), self.timing.turn, now) {
            let secrets = held.into_iter().map(|(.., id)| id).collect();
            let start = Instruction::StartMove { cohort: number, source: number, secrets, dealers };
            self.act(reader.0, now, &what, start)?;
        }
        Ok(true)
    }

    /// What a closed cohort's wardens do for the secrets it still has: find an heir, and deal them to it.
    pub(crate) fn hand_over(
        &mut self,
        reader: &Reader,
        chat: &dyn Chat,
        head: &Head,
        number: u64,
        member: &mut Membership,
        now: u64,
    ) -> Result<()> {
        let record = member.record.clone();
        let holds = record.batches.iter().any(|batch| batch.secrets > 0);
        if record.phase != Phase::Closed || !holds {
            return Ok(());
        }
        let (index, count) = (usize::from(member.seat) - 1, member.seats());
        if let Some(waiting) = &record.waiting {
            let Some((beacon, _)) = reader.beacon_for(head, waiting.since)? else { return Ok(()) };
            let what = format!("find an heir for cohort {number}, from {}", waiting.since);
            if self.my_turn(&what, index, count, self.timing.turn, now) {
                self.act(reader.0, now, &what, Instruction::FindHeir { cohort: number, beacon })?;
            }
            return Ok(());
        }
        let heir = record.heirs.last().map(|heir| heir.cohort);
        let heir_record: Option<Cohort> = heir.map(|heir| reader.get(&heir)).transpose()?;
        let (Some(heir), Some(heir_record)) = (heir, heir_record.filter(|heir| heir.phase != Phase::Closed)) else {
            // A run of its own, or a move to the last heir, is under way.
            if record.busy {
                return Ok(());
            }
            let what = format!("have cohort {number} wait for an heir");
            if self.my_turn(&what, index, count, self.timing.turn, now) {
                self.act(reader.0, now, &what, Instruction::Succeed { cohort: number })?;
            }
            return Ok(());
        };
        member.partners = self.chats(reader, heir, &heir_record)?.into_iter().flatten().collect();
        // What moved is not this cohort's any more.
        if member.heir_runs != Some((heir, heir_record.runs, heir_record.busy)) {
            member.heir_runs = Some((heir, heir_record.runs, heir_record.busy));
            let moved = self.held(number).into_iter().map(|(.., id)| id);
            self.changed.extend(moved);
        }
        if heir_record.busy {
            return self.deal_to_heir(reader, chat, head, number, member, heir, &heir_record, now);
        }
        let warden = record.warden(member.seat).map_err(failed)?;
        if heir_record.phase != Phase::Open || warden.standing != Standing::Seated || warden.stalled {
            return Ok(());
        }
        let mut held = self.held(number);
        held.truncate(MAX_BATCH);
        let Some(first) = held.first().map(|(run, ..)| *run) else { return Ok(()) };
        let dealers = self.choose_dealers(head, number, member, first, now);
        let dealers =
            dealers.ok_or_else(|| format!("too few seats of cohort {number} have the shares of run {first}"))?;
        let what = format!("hand the secrets of cohort {number} over to cohort {heir}, from run {first}");
        if self.my_turn(&what, index, count, self.timing.turn, now) {
            let secrets = held.into_iter().map(|(.., id)| id).collect();
            self.act(reader.0, now, &what, Instruction::StartMove { cohort: heir, source: number, secrets, dealers })?;
        }
        Ok(())
    }

    /// Deals this warden's part of a handover, to each of the heir's wardens in turn. They pass it on in their group.
    #[allow(clippy::too_many_arguments)]
    fn deal_to_heir(
        &mut self,
        reader: &Reader,
        chat: &dyn Chat,
        head: &Head,
        number: u64,
        member: &mut Membership,
        heir: u64,
        heir_record: &Cohort,
        now: u64,
    ) -> Result<()> {
        let run = heir_record.runs - 1;
        let record: Run = reader.get(&(heir, run))?;
        let Some(source) = record.source.clone().filter(|source| source.cohort == number) else { return Ok(()) };
        if !matches!(record.stage, Stage::Dealing { .. }) || !source.dealers.contains(&member.seat) {
            return Ok(());
        }
        let what = format!("deal run {run} of cohort {heir}");
        if !self.try_again(&what, 3 * self.timing.again, now) {
            return Ok(());
        }
        let Some(past) = self.past(reader, head, &source)? else { return Ok(()) };
        let old = self.old_keys(reader, head, number, member, &source)?;
        let keys = anchor::share_keys(run, heir_record, Some(&member.record)).map_err(failed)?;
        let (scope, round) = round(&head.config, heir, run, &keys.1, &record)?;
        let making = making(&round, &record, Some(&past))?;
        let deal = self.own_deal(heir, run, &making, &scope, &record.secrets, member.seat, &old)?;
        for address in member.partners.clone() {
            tell(chat, &address, heir, About::Run { run, said: Said::Deal(deal.clone()) })?;
        }
        self.note(now, what);
        Ok(())
    }

    /// Counts a failed move against the seats that were to deal in it.
    pub(crate) fn count_failure(&mut self, source: &Source, dealt: impl Fn(Seat) -> bool) {
        for dealer in source.dealers.iter().filter(|dealer| !dealt(**dealer)) {
            *self.lineage.failures.entry((source.cohort, *dealer)).or_default() += 1;
        }
    }

    /// Has a draw fill a seat whose warden is lost or wants to leave.
    pub(crate) fn fill_seats(
        &mut self,
        reader: &Reader,
        head: &Head,
        number: u64,
        member: &Membership,
        now: u64,
    ) -> Result<()> {
        let record = &member.record;
        let able = record.phase == Phase::Open && !record.busy && record.settled() && record.former.len() < MAX_FORMER;
        let vacant = (1..).zip(&record.seats).find(|(_, warden)| {
            warden.standing == Standing::Lost || warden.leaving && warden.standing == Standing::Seated
        });
        // Without anyone else in the pool, the draw would come to nothing, and keep the pool as it is meanwhile.
        let seated: Vec<_> = record.seats.iter().map(|warden| warden.account).collect();
        let others = self.pools.back().is_some_and(|(_, pool)| pool.has_other(&seated));
        let Some((seat, _)) = vacant.filter(|_| able && others) else { return Ok(()) };
        match reader.get::<Formation>(&())? {
            Formation::None => {}
            Formation::Waiting { since, .. } if now >= since.saturating_add(head.config.draw_time) => {}
            _ => return Ok(()),
        }
        let what = format!("draw a warden for seat {seat} of cohort {number}");
        if self.my_turn(&what, usize::from(member.seat) - 1, member.seats(), self.timing.turn, now) {
            self.act(reader.0, now, &what, Instruction::StartReplacement { cohort: number, seat })?;
        }
        Ok(())
    }

    /// Posts the draw for a seat, as anyone in the pool may.
    pub(crate) fn post_replacement(
        &mut self,
        reader: &Reader,
        head: &Head,
        own: Option<&Registration>,
        (since, pool, cohort, seat): (u64, wardens_core::pool::Node, u64, Seat),
        now: u64,
    ) -> Result<()> {
        self.lineage.watch.insert(cohort);
        let Some((beacon, value)) = reader.beacon_for(head, since)? else { return Ok(()) };
        let what = format!("post the draw for seat {seat} of cohort {cohort}");
        if !self.my_turn_in_pool(&what, head, own, now) {
            return Ok(());
        }
        let record: Cohort = reader.get(&cohort)?;
        let seated: Vec<_> = record.seats.iter().map(|warden| warden.account).collect();
        let known = self.pools.iter().find(|(root, _)| *root == pool);
        let (_, drawn_from) = known.ok_or("a draw goes by a pool that this node did not see")?;
        let seed = formation::seat_seed(cohort, seat, &value.value);
        let proofs = draw::prove_other(drawn_from, &seed, &seated).map_err(|error| format!("{what}: {error:?}"))?;
        let account =
            draw::verify_other(&pool, &seed, &seated, &proofs).map_err(|error| format!("{what}: {error:?}"))?;
        let mut registration: Registration = reader.get(&account)?;
        registration.bond =
            registration.bond.checked_sub(head.config.seat_bond).ok_or("the warden drawn has too little bond")?;
        let mut current = self.pool(reader)?;
        let place = registration.proof(&head.config, &account, &mut current).map_err(failed)?;
        self.act(reader.0, now, &what, Instruction::Replace { beacon, proofs, place }).map(drop)
    }

    /// Says where it is in Logos Chat, if it has a seat that it came to after the cohort formed.
    pub(crate) fn say_here(&mut self, reader: &Reader, number: u64, member: &Membership, now: u64) -> Result<()> {
        if member.chat_of(member.seat).is_some() {
            return Ok(());
        }
        let what = format!("say ready for seat {} of cohort {number}", member.seat);
        if self.try_again(&what, 5 * self.timing.again, now) {
            self.act(reader.0, now, &what, Instruction::Ready { cohort: number, chat: self.chat })?;
        }
        Ok(())
    }

    /// Takes back the bond of a seat that nothing needs any more: one it left, or one of a closed cohort with nothing left.
    pub(crate) fn take_bonds(
        &mut self,
        reader: &Reader,
        head: &Head,
        number: u64,
        member: &Membership,
        now: u64,
    ) -> Result<()> {
        let record = &member.record;
        let empty = record.phase == Phase::Closed && !record.busy && record.batches.is_empty();
        let former = record.former.iter().filter(|former| former.warden.account == self.account);
        let mut seats: Vec<_> = former
            .filter(|former| record.batches.iter().all(|batch| batch.run >= former.until))
            .map(|former| (former.seat, former.warden))
            .collect();
        match record.seat(&self.account) {
            Ok(seat) if empty => seats.push((seat, *record.warden(seat).map_err(failed)?)),
            _ => {}
        }
        for (seat, warden) in seats {
            if warden.bond == 0 || warden.standing == Standing::Excluded {
                continue;
            }
            let ready = warden.free.is_none_or(|free| now >= free.saturating_add(head.config.unbonding_time));
            let what = format!("take back the bond of seat {seat} of cohort {number}");
            if !ready || !self.try_again(&what, 5 * self.timing.again, now) {
                continue;
            }
            let mut registration: Registration = reader.get(&self.account)?;
            if warden.free.is_some() {
                registration.bond = registration.bond.checked_add(warden.bond).ok_or("too much bond")?;
            }
            let mut pool = self.pool(reader)?;
            let proof = registration.proof(&head.config, &self.account, &mut pool).map_err(failed)?;
            self.act(reader.0, now, &what, Instruction::TakeBond { cohort: number, seat, proof })?;
        }
        Ok(())
    }

    /// Asks for another warden to take this one's seat in a cohort. It keeps the seat's duties until then.
    pub fn leave(&mut self, ledger: &dyn crate::Ledger, now: u64, cohort: u64) -> Result<()> {
        self.act(ledger, now, &format!("leave cohort {cohort}"), Instruction::Leave { cohort }).map(drop)
    }
}

/// What a move within the cohort takes of the secrets it `held`: whole batches, as many as fit in one, the oldest first.
/// LEZ takes it only if a batch is from before a seat was filled again, or if it merges two or more.
fn whole_batches(record: &Cohort, held: Vec<(u64, u16, SecretId)>) -> Vec<(u64, u16, SecretId)> {
    let last = record.seats.iter().map(|warden| warden.from).max().unwrap_or(0);
    let mut taken = Vec::new();
    for batch in &record.batches {
        let secrets: Vec<_> = held.iter().filter(|(run, ..)| *run == batch.run).copied().collect();
        // One it has not followed whole yet waits.
        if secrets.is_empty() || secrets.len() != usize::from(batch.secrets) {
            continue;
        }
        if taken.len() + secrets.len() > MAX_BATCH {
            break;
        }
        taken.extend(secrets);
    }
    let runs = taken.iter().map(|(run, ..)| *run).collect::<std::collections::BTreeSet<_>>();
    let needed = runs.first().is_some_and(|&run| run < last) || runs.len() >= 2;
    if needed {
        taken
    } else {
        Vec::new()
    }
}
