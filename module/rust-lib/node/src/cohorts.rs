//! A warden's seats: being there when drawn, the cohort's chat, and who in it still answers.
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use rand_core::RngCore;
use wardens_core::bond::Registration;
use wardens_core::cohort::{Cohort, Phase, Standing};
use wardens_core::formation::{Formation, Ready};
use wardens_core::message::Instruction;
use wardens_core::program::{Head, Secret, State};
use wardens_core::summons::{inbox, question, Answer, Summons, SummonsId, MAX_ASKED};
use wardens_core::transcript::Leaf;
use wardens_threshold::{possession, Seat, SecretId};

use crate::ledger::Reader;
use crate::release::Duty;
use crate::run::{Batch, Fetch, Work};
use crate::talk::{pack, tell, About, Said, Talk};
use crate::{rank, Address, Chat, CohortStatus, Node, Result};
use wardens_core::AccountId;

/// Requests for lost deals kept at a time.
const MAX_LOST: usize = 64;
/// Groups looked at in which wardens were heard, and others.
const GROUPS_HEARD: usize = 4;
const GROUPS_SILENT: usize = 4;
/// Groups remembered for who was heard there.
const MAX_GROUPS: usize = 1024;
/// Summonses answered at a time. Each takes a transaction, and there is other work.
const ANSWERED_AT_ONCE: usize = 8;

/// What making a group is called, for whose turn it is.
fn make_group(cohort: u64) -> String {
    format!("make a group for cohort {cohort}")
}

/// This warden's seat in a cohort.
pub(crate) struct Membership {
    pub seat: Seat,
    pub record: Cohort,
    /// Where the cohort's wardens are in Logos Chat, by seat. Empty until the cohort has formed.
    pub chats: Vec<Option<Address>>,
    /// The group this warden writes to, and the seats in it. It reads all of them.
    pub group: Option<String>,
    pub in_group: BTreeSet<Seat>,
    /// When each seat was last heard in which group.
    voices: BTreeMap<String, BTreeMap<Seat, u64>>,
    /// Those of them in the group this warden writes to, with this one.
    pub present: usize,
    /// The group this warden made, since it started.
    made: Option<String>,
    /// When this warden first was in a group, since it started.
    grouped: Option<u64>,
    /// Who asked to be let in.
    asked: BTreeSet<Seat>,
    /// How often an invitation that had this seat in it failed.
    refused: BTreeMap<Seat, u32>,
    pub heard: BTreeMap<Seat, u64>,
    /// When this warden last wrote to which group, and the seats that it greeted there.
    spoke: BTreeMap<String, (u64, BTreeSet<Seat>)>,
    /// Since when each open summons of this warden's is there, by who made it.
    open: BTreeMap<AccountId, u64>,
    pub work: Option<Work>,
    /// Batches whose shares were needed.
    pub batches: BTreeMap<u64, Batch>,
    /// Runs whose shares this warden has, and deals it waits for where it has none.
    pub kept: BTreeSet<u64>,
    pub fetches: BTreeMap<u64, Fetch>,
    /// Who lacks the deals of which run.
    pub lost: BTreeSet<(Seat, u64)>,
    /// Events that are not over, by number.
    pub duties: BTreeMap<u64, Duty>,
    /// The wardens of the other cohort of a move under way, from which deals come, or to which they go.
    pub partners: Vec<Address>,
    /// The heir's runs as last seen, and whether one was under way.
    pub heir_runs: Option<(u64, u64, bool)>,
    /// Since when the cohort has had no more need of a batch that this warden has shares of.
    pub gone: BTreeMap<u64, u64>,
}

impl Membership {
    fn new(seat: Seat, record: Cohort) -> Self {
        Self {
            seat,
            record,
            chats: Vec::new(),
            group: None,
            in_group: BTreeSet::new(),
            voices: BTreeMap::new(),
            present: 0,
            made: None,
            grouped: None,
            asked: BTreeSet::new(),
            refused: BTreeMap::new(),
            heard: BTreeMap::new(),
            spoke: BTreeMap::new(),
            open: BTreeMap::new(),
            work: None,
            batches: BTreeMap::new(),
            kept: BTreeSet::new(),
            fetches: BTreeMap::new(),
            lost: BTreeSet::new(),
            duties: BTreeMap::new(),
            partners: Vec::new(),
            heir_runs: None,
            gone: BTreeMap::new(),
        }
    }

    pub fn seats(&self) -> usize {
        self.record.seats.len()
    }

    /// Seats that still have a warden.
    pub fn seated(&self) -> impl Iterator<Item = Seat> + '_ {
        let seats = (1..).zip(&self.record.seats);
        seats.filter(|(_, warden)| warden.standing == Standing::Seated).map(|(seat, _)| seat)
    }

    /// The seats that are reached at an address. LEZ does not check whose an address is, so a warden may have given
    /// another's. Then what comes from there counts for both, and nobody can take another's voice.
    fn seats_of(&self, chat: &Address) -> Vec<Seat> {
        self.seated().filter(|seat| self.chat_of(*seat).as_ref() == Some(chat)).collect()
    }

    pub fn has_seat(&self, chat: &Address) -> bool {
        !self.seats_of(chat).is_empty()
    }

    pub fn addresses(&self) -> Vec<Address> {
        self.seated().filter_map(|seat| self.chat_of(seat)).collect()
    }

    /// Remembers who was heard in which group.
    pub fn hear_in(&mut self, from: &Address, group: &str, now: u64) {
        let seats = self.seats_of(from);
        if self.voices.len() < MAX_GROUPS || self.voices.contains_key(group) {
            let voices = self.voices.entry(group.into()).or_default();
            voices.extend(seats.iter().map(|seat| (*seat, now)));
        }
        self.heard.extend(seats.into_iter().map(|seat| (seat, now)));
    }

    /// Takes in what a warden of the cohort says. Returns it if it is about a run that LEZ does not show to this node yet.
    pub fn hear(&mut self, from: &Address, talk: Talk, now: u64) -> Option<Talk> {
        if let About::Run { run, .. } = talk.about {
            let begun = run < self.record.runs && self.work.as_ref().is_some_and(|work| work.run == run);
            let last = self.record.busy && run + 1 == self.record.runs;
            if !begun && (last || run == self.record.runs) {
                return Some(talk);
            }
        }
        // A dealer of the closed cohort whose secrets come to this one.
        if let About::Run { said: Said::Deal(deal), .. } = &talk.about {
            if let Some(work) = self.work.as_mut().filter(|_| self.partners.contains(from)) {
                work.take_deal(&self.record, deal.clone());
            }
        }
        for seat in self.seats_of(from) {
            match talk.about.clone() {
                About::Here => {}
                About::LetMeIn => drop(self.asked.insert(seat)),
                About::Lost { run } if run < self.record.runs && self.lost.len() < MAX_LOST => {
                    self.lost.insert((seat, run));
                }
                About::Lost { .. } => {}
                About::Kept { run, deal } => {
                    if let Some(fetch) = self.fetches.get_mut(&run) {
                        fetch.hear(seat, deal);
                    }
                }
                About::Run { run, said } => {
                    if let Some(work) = self.work.as_mut().filter(|work| work.run == run) {
                        work.hear(&self.record, seat, said, now);
                    }
                }
                // The node takes these.
                About::Ask { .. } | About::Row { .. } => {}
            }
        }
        None
    }

    pub fn chat_of(&self, seat: Seat) -> Option<Address> {
        self.chats.get(usize::from(seat) - 1).copied().flatten()
    }

    pub fn status(&self, number: u64, account: AccountId, secrets: &BTreeMap<u64, (SecretId, Secret)>) -> CohortStatus {
        let count =
            |f: fn(&State, u64) -> bool| secrets.values().filter(|(_, secret)| f(&secret.state, number)).count();
        CohortStatus {
            cohort: number,
            seat: self.seat,
            phase: match self.record.phase {
                Phase::Gathering { .. } => "gathering",
                Phase::Open => "open",
                Phase::Closed => "closed",
                Phase::Void => "void",
            }
            .into(),
            seated: self.record.warden(self.seat).is_ok_and(|warden| warden.account == account),
            leaving: self.record.warden(self.seat).is_ok_and(|warden| warden.account == account && warden.leaving),
            group: self.group.clone(),
            in_group: self.in_group.len(),
            heard_in_group: self.present,
            heard: self.seated().map(|seat| (seat, self.heard.get(&seat).copied())).collect(),
            run: self.work.as_ref().map(Work::status),
            active: count(|state, own| matches!(state, State::Active { cohort, .. } if *cohort == own)),
            waiting: count(|state, own| matches!(state, State::Assigned { cohort, .. } if *cohort == own)),
        }
    }
}

impl Node {
    pub(crate) fn follow_cohorts(&mut self, reader: &Reader, head: &Head, now: u64) -> Result<()> {
        // Blocks that are not final can be replaced, and what they made with them.
        self.looked = self.looked.min(head.cohorts);
        self.cohorts.split_off(&head.cohorts);
        while self.looked < head.cohorts {
            let record: Cohort = reader.get(&self.looked)?;
            if let Some(position) = record.seats.iter().position(|warden| warden.account == self.account) {
                if let Err(error) = self.keep_draw(reader, self.looked, &record) {
                    self.note(now, format!("the draw of cohort {}: {error}", self.looked));
                }
                self.cohorts.insert(self.looked, Membership::new(position as Seat + 1, record));
            }
            self.looked += 1;
        }
        // A draw may give this warden the seat of another.
        let filling = match reader.get::<Formation>(&())? {
            Formation::Waiting { seat: Some((cohort, _)), .. } => Some(cohort),
            _ => None,
        };
        self.lineage.watch.extend(filling);
        for number in std::mem::take(&mut self.lineage.watch) {
            if self.cohorts.contains_key(&number) {
                continue;
            }
            let record: Cohort = reader.get(&number)?;
            if let Some(position) = record.seats.iter().position(|warden| warden.account == self.account) {
                self.note(now, format!("drawn for seat {} of cohort {number}", position + 1));
                self.cohorts.insert(number, Membership::new(position as Seat + 1, record));
            } else if filling == Some(number) {
                self.lineage.watch.insert(number);
            }
        }
        let numbers: Vec<_> = self.cohorts.keys().copied().collect();
        for number in numbers {
            let record: Cohort = match reader.get(&number) {
                Ok(record) => record,
                // It stays as it was, for the next look.
                Err(error) => {
                    self.note(now, error);
                    continue;
                }
            };
            let mut member = self.cohorts.remove(&number).expect("it is there");
            // A seat with another warden has not been heard from.
            for (seat, (before, after)) in (1..).zip(member.record.seats.iter().zip(&record.seats)) {
                if before.account != after.account {
                    member.heard.remove(&seat);
                    member.voices.values_mut().for_each(|voices| {
                        voices.remove(&seat);
                    });
                }
            }
            member.record = record;
            if member.record.phase == Phase::Void {
                continue;
            }
            let formed = matches!(member.record.phase, Phase::Open | Phase::Closed);
            if formed {
                let record = member.record.clone();
                match self.chats(reader, number, &record) {
                    Ok(chats) => member.chats = chats,
                    Err(error) => self.note(now, error),
                }
            }
            let followed = self.follow_run(reader, head, number, &mut member);
            self.cohorts.insert(number, member);
            if let Err(error) = followed {
                self.note(now, format!("cohort {number}: {error}"));
            }
        }
        Ok(())
    }

    /// Takes in what came before LEZ showed the run that it is about.
    pub(crate) fn listen(&mut self, now: u64) {
        for (from, talk) in std::mem::take(&mut self.early) {
            let Some(member) = self.cohorts.get_mut(&talk.cohort) else { continue };
            if let Some(talk) = member.hear(&from, talk, now) {
                self.early.push_back((from, talk));
            }
        }
    }

    /// Does the duties of a seat. Returns what went wrong.
    pub(crate) fn serve(
        &mut self,
        reader: &Reader,
        chat: &dyn Chat,
        head: &Head,
        number: u64,
        now: u64,
    ) -> Vec<String> {
        // Taken out, so that both it and the node can change.
        let Some(mut member) = self.cohorts.remove(&number) else { return Vec::new() };
        let seated = member.record.seat(&self.account).is_ok();
        let results = match member.record.phase {
            // Secrets may still depend on the shares of a warden that lost its seat.
            _ if !seated => vec![
                self.release(reader, head, number, &mut member, now),
                self.take_bonds(reader, head, number, &member, now),
                self.tidy_batches(reader, number, &mut member, now),
            ],
            Phase::Gathering { since } => vec![self.say_ready(reader, head, number, member.seat, since, now)],
            Phase::Void => vec![],
            Phase::Open | Phase::Closed => vec![
                self.say_here(reader, number, &member, now),
                self.answer(reader, head, number, &mut member, now),
                self.release(reader, head, number, &mut member, now),
                self.keep_group(chat, head, number, &mut member, now),
                self.work(reader, chat, head, number, &mut member, now),
                self.recover(reader, chat, head, number, &mut member, now),
                self.give_back(reader, chat, number, &mut member, now),
                self.watch(reader, head, number, &mut member, now),
                self.fill_seats(reader, head, number, &member, now),
                self.hand_over(reader, chat, head, number, &mut member, now),
                self.take_bonds(reader, head, number, &member, now),
                self.tidy_batches(reader, number, &mut member, now),
            ],
        };
        self.cohorts.insert(number, member);
        results.into_iter().filter_map(Result::err).map(|error| format!("cohort {number}: {error}")).collect()
    }

    fn say_ready(&mut self, reader: &Reader, head: &Head, cohort: u64, seat: Seat, since: u64, now: u64) -> Result<()> {
        if now >= since.saturating_add(head.config.ready_time) || reader.find::<Ready>(&(cohort, seat))?.is_some() {
            return Ok(());
        }
        let ready = Instruction::Ready { cohort, chat: self.chat };
        self.act(reader.0, now, &format!("say ready for cohort {cohort}"), ready).map(drop)
    }

    /// Writes to the cohort.
    pub(crate) fn say(
        &mut self,
        chat: &dyn Chat,
        cohort: u64,
        member: &mut Membership,
        about: About,
        now: u64,
    ) -> Result<()> {
        let group = member.group.clone().ok_or("there is no group to write to yet")?;
        for text in pack(&Talk { cohort, about }) {
            chat.send(&group, &text)?;
        }
        member.spoke.entry(group).or_default().0 = now;
        Ok(())
    }

    /// Sees to it that the cohort has a group with everyone in it.
    ///
    /// A group may have strangers in it: any member can invite them, so refusing such a group would let one warden leave
    /// the cohort without any. They learn nothing that is secret, and nobody listens to them.
    ///
    /// Strangers can make groups too, and say that all the wardens are in them. What they cannot do is speak for one. So
    /// each warden says in every group that it is there, and writes to the one in which it hears the most others. While
    /// that is less than a quorum, wardens make groups of their own, one after another.
    fn keep_group(
        &mut self,
        chat: &dyn Chat,
        head: &Head,
        number: u64,
        member: &mut Membership,
        now: u64,
    ) -> Result<()> {
        let name = format!("wardens-{}-{number}", hex::encode(&head.config.program[..8]));
        let groups: BTreeSet<_> =
            chat.groups()?.into_iter().filter(|(_, own)| *own == name).map(|(id, _)| id).collect();
        let silence = self.timing.silence;
        for voices in member.voices.values_mut() {
            voices.retain(|seat, last| *seat != member.seat && now < last.saturating_add(silence));
        }
        member.voices.retain(|id, voices| groups.contains(id) && !voices.is_empty());
        member.spoke.retain(|id, _| groups.contains(id));
        member.made = member.made.take().filter(|id| groups.contains(id));

        let present = |member: &Membership, id: &str| 1 + member.voices.get(id).map_or(0, BTreeMap::len);
        let mut candidates: Vec<_> = member.voices.keys().cloned().collect();
        candidates.sort_by_key(|id| Reverse(present(member, id)));
        candidates.truncate(GROUPS_HEARD);
        let mut silent: Vec<_> = groups.into_iter().filter(|id| !candidates.contains(id)).collect();
        while silent.len() > GROUPS_SILENT {
            silent.swap_remove(self.rng.next_u32() as usize % silent.len());
        }
        candidates.extend(silent);
        candidates.extend(member.made.clone().filter(|made| !candidates.contains(made)));

        let mut found = Vec::new();
        for id in candidates {
            // One that cannot be used says nothing about the others.
            let members = match chat.members(&id) {
                Ok(members) => members,
                Err(error) => {
                    self.note(now, error);
                    continue;
                }
            };
            let mut seats: BTreeSet<_> = members.iter().flat_map(|(address, _)| member.seats_of(address)).collect();
            seats.insert(member.seat);
            let there = members.iter().filter(|(_, pending)| !pending);
            let there: BTreeSet<_> = there.flat_map(|(address, _)| member.seats_of(address)).collect();
            let waits = members.iter().any(|(_, pending)| *pending);
            self.check_in(chat, number, member, &id, there, now);
            found.push((id, seats, waits));
        }
        // Everyone who hears the same writes to the same one.
        let best = found.iter().max_by_key(|(id, seats, _)| (present(member, id), seats.len(), Reverse(id.clone())));
        let Some((id, seats, _)) = best else {
            member.group = None;
            member.in_group.clear();
            member.present = 0;
            return self.find_group(chat, number, member, &name, head.config.params.t(), now);
        };
        member.group = Some(id.clone());
        member.in_group = seats.clone();
        member.present = present(member, id);
        member.grouped.get_or_insert(now);
        let works = member.present >= usize::from(head.config.quorum);
        if works {
            self.due.remove(&make_group(number));
        } else {
            self.find_group(chat, number, member, &name, head.config.params.t(), now)?;
        }
        // To one that does not work, others may have better reasons not to come than that they were not invited.
        let own = member.made.as_ref().filter(|_| !works);
        let target = found.iter().find(|(other, ..)| Some(other) == own.or(Some(id)));
        match target {
            // Only one invitation at a time can be under way.
            Some((id, seats, false)) => self.invite(chat, id, seats, number, member, now),
            _ => Ok(()),
        }
    }

    /// Makes a group for a cohort that has none that works, or asks to be let into one.
    fn find_group(
        &mut self,
        chat: &dyn Chat,
        number: u64,
        member: &mut Membership,
        name: &str,
        threshold: usize,
        now: u64,
    ) -> Result<()> {
        let (index, count) = (usize::from(member.seat) - 1, member.seats());
        let what = make_group(number);
        let first_seen = *self.due.entry(what.clone()).or_insert(now);
        let fresh = member.record.runs == 0 && now < member.record.made.saturating_add(self.timing.group);
        // Where there was time to make one, there is one, and this warden has lost it: Logos Chat does not take groups
        // along when it restarts. One that is there takes time to fill.
        let patience = if fresh && member.group.is_none() { 0 } else { self.timing.group };
        let turn = rank(&what, index, count).saturating_mul(self.timing.group);
        // One of its own is enough: if it can invite the others, that one works.
        if member.made.is_none() && now >= first_seen.saturating_add(patience).saturating_add(turn) {
            if self.try_again(&what, self.timing.group, now) {
                let id = chat.create(name)?;
                if member.group.is_none() {
                    member.group = Some(id.clone());
                    member.in_group = BTreeSet::from([member.seat]);
                    member.present = 1;
                }
                member.made = Some(id);
                self.note(now, what);
            }
            return Ok(());
        }
        // With several others there, it is they who are missing.
        let alone = member.present < threshold;
        if !fresh && alone && self.try_again(&format!("ask to be let in {number}"), 3 * self.timing.again, now) {
            let Some((_, address)) = self.any_other(member) else { return Ok(()) };
            tell(chat, &address, number, About::LetMeIn)?;
        }
        Ok(())
    }

    /// Another warden of the cohort, a different one each time.
    pub(crate) fn any_other(&mut self, member: &Membership) -> Option<(Seat, Address)> {
        let others: Vec<_> = member.seated().filter(|seat| *seat != member.seat).collect();
        let seat = *others.get(self.rng.next_u32() as usize % others.len().max(1))?;
        Some((seat, member.chat_of(seat)?))
    }

    fn invite(
        &mut self,
        chat: &dyn Chat,
        group: &str,
        there: &BTreeSet<Seat>,
        number: u64,
        member: &mut Membership,
        now: u64,
    ) -> Result<()> {
        // Those who asked are members by an installation they no longer have.
        while let Some(seat) = member.asked.pop_first() {
            let Some(address) = member.chat_of(seat) else { continue };
            if self.try_again(&format!("let seat {seat} in {number}"), 2 * self.timing.again, now) {
                chat.add(group, &[address])?;
                self.note(now, format!("let seat {seat} of cohort {number} back in"));
                return Ok(());
            }
        }
        let missing: Vec<_> = member.seated().filter(|seat| !there.contains(seat)).collect();
        if missing.is_empty() {
            return Ok(());
        }
        let index = there.iter().position(|seat| *seat == member.seat).unwrap_or(0);
        let what = format!("invite {missing:?} to a group of cohort {number}");
        // Nobody else may want to fill the group that this warden made.
        let own = member.made.as_deref() == Some(group);
        if !own && !self.my_turn(&what, index, there.len(), self.timing.group / 2, now)
            || !self.try_again(&format!("{what} {group}"), self.timing.again, now)
        {
            return Ok(());
        }
        // One that cannot be invited keeps the others out. After each failure, try half as many of those that failed least.
        let failures = |seat: &Seat| member.refused.get(seat).copied().unwrap_or(0);
        let mut chosen = missing.clone();
        chosen.sort_by_key(failures);
        let least = failures(&chosen[0]);
        chosen.truncate((missing.len() >> least.min(16)).max(1));
        let addresses: BTreeSet<_> = chosen.iter().filter_map(|seat| member.chat_of(*seat)).collect();
        let addresses: Vec<_> = addresses.into_iter().collect();
        match chat.add(group, &addresses) {
            Ok(()) => self.note(now, what),
            Err(error) => {
                chosen.into_iter().for_each(|seat| *member.refused.entry(seat).or_default() += 1);
                return Err(format!("{what}: {error}"));
            }
        }
        Ok(())
    }

    /// Says in a group that this warden is there: now and then, and when others came.
    fn check_in(
        &mut self,
        chat: &dyn Chat,
        cohort: u64,
        member: &mut Membership,
        group: &str,
        there: BTreeSet<Seat>,
        now: u64,
    ) {
        if let Some((last, greeted)) = member.spoke.get(group) {
            if now < last.saturating_add(self.timing.check_in) && there.is_subset(greeted) {
                return;
            }
        }
        // Whatever comes of it: a group that does not work must not be tried at every look.
        let (last, greeted) = member.spoke.entry(group.into()).or_default();
        *last = now;
        greeted.extend(there);
        for text in pack(&Talk { cohort, about: About::Here }) {
            if let Err(error) = chat.send(group, &text) {
                self.note(now, error);
            }
        }
    }

    /// Answers whoever summoned this warden, first the one that waits longest.
    fn answer(&mut self, reader: &Reader, head: &Head, number: u64, member: &mut Membership, now: u64) -> Result<()> {
        let inbox: BTreeSet<_> = reader.list(&inbox(number, member.seat))?.into_iter().collect();
        member.open.retain(|by, _| inbox.contains(by));
        for by in inbox {
            if !member.open.contains_key(&by) {
                let summons: Summons = reader.get(&SummonsId { cohort: number, seat: member.seat, by })?;
                member.open.insert(by, summons.since);
            }
        }
        let mut open: Vec<_> = member.open.iter().map(|(by, since)| (*since, *by)).collect();
        open.retain(|(since, _)| now < since.saturating_add(head.config.answer_time));
        open.sort_unstable();
        let mut failed = Ok(());
        for (_, by) in open.into_iter().take(ANSWERED_AT_ONCE) {
            let id = SummonsId { cohort: number, seat: member.seat, by };
            if let Err(error) = self.answer_one(reader, head, member, id, now) {
                failed = Err(error);
            }
        }
        failed
    }

    fn answer_one(
        &mut self,
        reader: &Reader,
        head: &Head,
        member: &mut Membership,
        id: SummonsId,
        now: u64,
    ) -> Result<()> {
        let number = id.cohort;
        let summons: Summons = reader.get(&id)?;
        // It may have been made anew since.
        member.open.insert(id.by, summons.since);
        if summons.over || now >= summons.since.saturating_add(head.config.answer_time) {
            return Ok(());
        }
        let from = member.record.warden(member.seat).map_err(|error| format!("{error:?}"))?.from;
        let mut held = Vec::new();
        for secret in &summons.secrets {
            match reader.get::<Secret>(secret)?.state {
                State::Active { cohort, run, item, .. } if cohort == number && run >= from => {
                    held.push((*secret, run, item))
                }
                _ => {}
            }
        }
        for (_, run, _) in &held {
            self.load_batch(reader, head, number, member, *run)?;
        }
        let answer = (!held.is_empty()).then(|| {
            let batch = |run: &u64| &member.batches[run];
            let shares: Option<Vec<_>> = held
                .iter()
                .map(|(_, run, item)| batch(run).transcript.piece(Leaf::Share(*item, member.seat)))
                .collect();
            let keys: Vec<_> =
                held.iter().map(|(secret, run, item)| (*secret, &batch(run).keys[usize::from(*item)])).collect();
            let proof = possession::prove(&question(&head.config, &id, summons.since), &keys, &mut self.rng);
            shares.map(|shares| Answer { shares, proof })
        });
        let by = hex::encode(&id.by[..8]);
        let what = format!("answer a summons of {} secrets in cohort {number}, by {by}", held.len());
        let answer = answer.map(|answer| answer.ok_or("the transcript has no such share")).transpose()?;
        self.act(reader.0, now, &what, Instruction::Answer { summons: id, answer }).map(drop)
    }

    /// Summons seats that went silent, and takes them from those that do not answer.
    fn watch(&mut self, reader: &Reader, head: &Head, number: u64, member: &mut Membership, now: u64) -> Result<()> {
        let Some(grouped) = member.grouped else { return Ok(()) };
        let silent = |member: &Membership, seat: Seat| {
            now >= member.heard.get(&seat).copied().unwrap_or(0).max(grouped).saturating_add(self.timing.silence)
        };
        let others: Vec<_> = member.seated().filter(|seat| *seat != member.seat).collect();
        let quiet: Vec<_> = others.iter().copied().filter(|seat| silent(member, *seat)).collect();
        // With so many quiet, it is this warden that hears nothing.
        if quiet.is_empty() || others.len() - quiet.len() + 1 < head.config.params.t() {
            return Ok(());
        }
        let (index, count) = (usize::from(member.seat) - 1, member.seats());
        for seat in quiet {
            let open = reader.list(&inbox(number, seat))?;
            if open.is_empty() {
                let last = member.heard.get(&seat).copied().unwrap_or(0);
                let what = format!("summon seat {seat} of cohort {number}, last heard at {last}");
                if self.my_turn(&what, index, count, self.timing.turn, now) {
                    // If it answered one of the cohort's wardens on LEZ, that counts as having been heard. Otherwise each
                    // would summon it, at every look, and it would keep their fees.
                    let mut answered = None;
                    for warden in &member.record.seats {
                        let id = SummonsId { cohort: number, seat, by: warden.account };
                        let summons = reader.find::<Summons>(&id)?.filter(|summons| summons.over);
                        answered = answered.max(summons.map(|summons| summons.since));
                    }
                    if let Some(since) = answered.filter(|since| *since > last) {
                        member.heard.insert(seat, since);
                        continue;
                    }
                    let from = member.record.warden(seat).map_err(|error| format!("{error:?}"))?.from;
                    let secrets = self.some_secrets(number, from);
                    self.act(reader.0, now, &what, Instruction::Summon { cohort: number, seat, secrets })?;
                }
                continue;
            }
            for by in open {
                let id = SummonsId { cohort: number, seat, by };
                let summons: Summons = reader.get(&id)?;
                let warden = member.record.warden(seat).map_err(|error| format!("{error:?}"))?.account;
                // One for the warden that had the seat before ends at once.
                let other = summons.warden != warden;
                let what = format!("take seat {seat} of cohort {number} from a warden that does not answer");
                if summons.over
                    || !other && now < summons.since.saturating_add(head.config.answer_time)
                    || !other && !self.my_turn(&what, index, count, self.timing.turn, now)
                {
                    continue;
                }
                let mut registration: Registration = reader.get(&warden)?;
                registration.away = true;
                let mut pool = self.pool(reader)?;
                let proof = registration.proof(&head.config, &warden, &mut pool).map_err(|e| format!("{e:?}"))?;
                self.act(reader.0, now, &what, Instruction::LoseSeat { summons: id, proof })?;
            }
        }
        Ok(())
    }

    /// Secrets to ask a silent warden about: different ones each time.
    fn some_secrets(&mut self, number: u64, from: u64) -> Vec<SecretId> {
        let held = self.secrets.values();
        let held = held.filter(
            |(_, secret)| matches!(secret.state, State::Active { cohort, run, .. } if cohort == number && run >= from),
        );
        let mut held: Vec<_> = held.map(|(id, _)| *id).collect();
        let mut chosen = Vec::new();
        while !held.is_empty() && chosen.len() < MAX_ASKED {
            chosen.push(held.swap_remove(self.rng.next_u32() as usize % held.len()));
        }
        chosen
    }
}
