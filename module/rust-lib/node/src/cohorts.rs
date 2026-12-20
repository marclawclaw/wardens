//! A warden's seats: being there when drawn, the cohort's chat, and who in it still answers.
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rand_core::RngCore;
use wardens_core::bond::Registration;
use wardens_core::cohort::{Cohort, Phase, Standing};
use wardens_core::formation::Ready;
use wardens_core::message::Instruction;
use wardens_core::program::{Head, Secret, State};
use wardens_core::summons::{inbox, question, Answer, Summons, SummonsId, MAX_ASKED};
use wardens_core::transcript::Leaf;
use wardens_threshold::{possession, Seat, SecretId};

use crate::ledger::Reader;
use crate::run::{Batch, Fetch, Work};
use crate::talk::{pack, tell, About, Talk};
use crate::{rank, Address, Chat, CohortStatus, Node, Result};

/// Requests for lost deals kept at a time.
const MAX_LOST: usize = 64;

/// This warden's seat in a cohort.
pub(crate) struct Membership {
    pub seat: Seat,
    pub record: Cohort,
    /// Where the cohort's wardens are in Logos Chat, by seat. Empty until the cohort has formed.
    pub chats: Vec<Option<Address>>,
    /// The group this warden writes to, and the seats in it. It reads all of them.
    pub group: Option<String>,
    pub in_group: BTreeSet<Seat>,
    /// When this warden first was in a group, since it started.
    grouped: Option<u64>,
    /// Who asked to be let in.
    asked: BTreeSet<Seat>,
    /// How often an invitation that had this seat in it failed.
    refused: BTreeMap<Seat, u32>,
    pub heard: BTreeMap<Seat, u64>,
    spoke: Option<u64>,
    /// Seats that had a summons open when last looked at.
    summoned: BTreeSet<Seat>,
    pub work: Option<Work>,
    /// Batches whose shares were needed.
    pub batches: BTreeMap<u64, Batch>,
    /// Runs whose shares this warden has, and deals it waits for where it has none.
    pub kept: BTreeSet<u64>,
    pub fetches: BTreeMap<u64, Fetch>,
    /// Who lacks the deals of which run.
    pub lost: BTreeSet<(Seat, u64)>,
}

impl Membership {
    fn new(seat: Seat, record: Cohort) -> Self {
        Self {
            seat,
            record,
            chats: Vec::new(),
            group: None,
            in_group: BTreeSet::new(),
            grouped: None,
            asked: BTreeSet::new(),
            refused: BTreeMap::new(),
            heard: BTreeMap::new(),
            spoke: None,
            summoned: BTreeSet::new(),
            work: None,
            batches: BTreeMap::new(),
            kept: BTreeSet::new(),
            fetches: BTreeMap::new(),
            lost: BTreeSet::new(),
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

    fn seat_of(&self, chat: &Address) -> Option<Seat> {
        self.chats.iter().position(|known| known.as_ref() == Some(chat)).map(|position| position as Seat + 1)
    }

    pub fn chat_of(&self, seat: Seat) -> Option<Address> {
        self.chats.get(usize::from(seat) - 1).copied().flatten()
    }

    pub fn status(&self, number: u64, secrets: &BTreeMap<u64, (SecretId, Secret)>) -> CohortStatus {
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
            group: self.group.clone(),
            in_group: self.in_group.len(),
            heard: self.seated().map(|seat| (seat, self.heard.get(&seat).copied())).collect(),
            run: self.work.as_ref().map(Work::status),
            active: count(|state, own| matches!(state, State::Active { cohort, .. } if *cohort == own)),
            waiting: count(|state, own| matches!(state, State::Assigned { cohort, .. } if *cohort == own)),
        }
    }
}

impl Node {
    pub(crate) fn follow_cohorts(&mut self, reader: &Reader, head: &Head, now: u64) -> Result<()> {
        while self.looked < head.cohorts {
            let record: Cohort = reader.get(&self.looked)?;
            if let Some(position) = record.seats.iter().position(|warden| warden.account == self.account) {
                self.cohorts.insert(self.looked, Membership::new(position as Seat + 1, record));
            }
            self.looked += 1;
        }
        let numbers: Vec<_> = self.cohorts.keys().copied().collect();
        for number in numbers {
            let mut member = self.cohorts.remove(&number).expect("it is there");
            member.record = reader.get(&number)?;
            if member.record.phase == Phase::Void {
                continue;
            }
            let formed = matches!(member.record.phase, Phase::Open | Phase::Closed);
            if formed && member.chats.is_empty() {
                let ready = (1..=member.seats() as Seat).map(|seat| reader.find::<Ready>(&(number, seat)));
                let found = ready.map(|ready| Ok(ready?.map(|ready| ready.chat))).collect::<Result<_>>();
                match found {
                    Ok(chats) => member.chats = chats,
                    Err(error) => self.note(now, error),
                }
            }
            let followed = self.follow_run(reader, head, number, &mut member);
            self.cohorts.insert(number, member);
            followed?;
        }
        Ok(())
    }

    /// Takes in what came over the chat.
    pub(crate) fn listen(&mut self, _chat: &dyn Chat, now: u64) {
        let mut later = VecDeque::new();
        while let Some((from, talk)) = self.heard.pop_front() {
            let Some(member) = self.cohorts.get_mut(&talk.cohort) else { continue };
            let Some(seat) = member.seat_of(&from) else { continue };
            member.heard.insert(seat, now);
            match talk.about {
                About::Here => {}
                About::LetMeIn => drop(member.asked.insert(seat)),
                About::Lost { run } if run < member.record.runs && member.lost.len() < MAX_LOST => {
                    member.lost.insert((seat, run));
                }
                About::Kept { run, deal } => {
                    if let Some(fetch) = member.fetches.get_mut(&run) {
                        fetch.hear(seat, deal);
                    }
                }
                About::Lost { .. } => {}
                About::Run { run, said } if run < member.record.runs => {
                    if let Some(work) = member.work.as_mut().filter(|work| work.run == run) {
                        work.hear(&member.record, seat, said, now);
                    }
                }
                // LEZ does not show it to this node yet.
                About::Run { run, .. } if run == member.record.runs => later.push_back((from, talk)),
                About::Run { .. } => {}
            }
        }
        self.heard = later;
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
            _ if !seated => vec![],
            Phase::Gathering { since } => vec![self.say_ready(reader, head, number, member.seat, since, now)],
            Phase::Void => vec![],
            Phase::Open | Phase::Closed => vec![
                self.answer(reader, head, number, &mut member, now),
                self.keep_group(chat, head, number, &mut member, now),
                self.check_in(chat, number, &mut member, now),
                self.work(reader, chat, head, number, &mut member, now),
                self.recover(reader, chat, head, number, &mut member, now),
                self.give_back(reader, chat, number, &mut member, now),
                self.watch(reader, head, number, &mut member, now),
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
        let group = member.group.as_ref().ok_or("there is no group to write to yet")?;
        for text in pack(&Talk { cohort, about }) {
            chat.send(group, &text)?;
        }
        member.spoke = Some(now);
        Ok(())
    }

    /// Sees to it that the cohort has a group with everyone in it.
    ///
    /// A group may have strangers in it: any member can invite them, so refusing such a group would let one warden leave
    /// the cohort without any. They learn nothing that is secret, and nobody listens to them.
    fn keep_group(
        &mut self,
        chat: &dyn Chat,
        head: &Head,
        number: u64,
        member: &mut Membership,
        now: u64,
    ) -> Result<()> {
        let name = format!("wardens-{}-{number}", hex::encode(&head.config.program[..8]));
        let mut best: Option<(BTreeSet<Seat>, String, bool)> = None;
        for (id, _) in chat.groups()?.into_iter().filter(|(_, own)| *own == name) {
            let members = chat.members(&id)?;
            let mut seats: BTreeSet<_> = members.iter().filter_map(|(address, _)| member.seat_of(address)).collect();
            seats.insert(member.seat);
            let waits = members.iter().any(|(_, pending)| *pending);
            // Everyone who sees the same groups writes to the same one.
            let weight = |seats: &BTreeSet<Seat>, id: &str| (seats.len(), Reverse(id.to_owned()));
            if best.as_ref().is_none_or(|(known, other, _)| weight(&seats, &id) > weight(known, other)) {
                best = Some((seats, id, waits));
            }
        }
        let Some((seats, id, waits)) = best else {
            member.group = None;
            member.in_group.clear();
            return self.find_group(chat, number, member, &name, now);
        };
        if member.group.as_ref() != Some(&id) {
            member.group = Some(id.clone());
            member.spoke = None;
        }
        member.in_group = seats;
        member.grouped.get_or_insert(now);
        // Only one invitation at a time can be under way.
        if waits {
            return Ok(());
        }
        self.invite(chat, &id, number, member, now)
    }

    /// Makes a group for a cohort that has none, or asks to be let into one.
    fn find_group(
        &mut self,
        chat: &dyn Chat,
        number: u64,
        member: &mut Membership,
        name: &str,
        now: u64,
    ) -> Result<()> {
        let (index, count) = (usize::from(member.seat) - 1, member.seats());
        let what = format!("make a group for cohort {number}");
        let first_seen = *self.due.entry(what.clone()).or_insert(now);
        let fresh = member.record.runs == 0 && now < member.record.made.saturating_add(self.timing.group);
        // Where there was time to make one, there is one, and this warden has lost it: Logos Chat does not take groups
        // along when it restarts.
        let patience = if fresh { 0 } else { self.timing.group };
        let turn = rank(&what, index, count).saturating_mul(self.timing.group);
        if now >= first_seen.saturating_add(patience).saturating_add(turn) {
            if self.try_again(&what, self.timing.group, now) {
                member.group = Some(chat.create(name)?);
                member.in_group = BTreeSet::from([member.seat]);
                self.note(now, what);
            }
            return Ok(());
        }
        if !fresh && self.try_again(&format!("ask to be let in {number}"), 3 * self.timing.again, now) {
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

    fn invite(&mut self, chat: &dyn Chat, group: &str, number: u64, member: &mut Membership, now: u64) -> Result<()> {
        // Those who asked are members by an installation they no longer have.
        while let Some(seat) = member.asked.pop_first() {
            let Some(address) = member.chat_of(seat) else { continue };
            if self.try_again(&format!("let seat {seat} in {number}"), 2 * self.timing.again, now) {
                chat.add(group, &[address])?;
                self.note(now, format!("let seat {seat} of cohort {number} back in"));
                return Ok(());
            }
        }
        let missing: Vec<_> = member.seated().filter(|seat| !member.in_group.contains(seat)).collect();
        if missing.is_empty() {
            return Ok(());
        }
        let index = member.in_group.iter().position(|seat| *seat == member.seat).unwrap_or(0);
        let what = format!("invite {missing:?} to the group of cohort {number}");
        if !self.my_turn(&what, index, member.in_group.len(), self.timing.group / 2, now)
            || !self.try_again(&what, self.timing.again, now)
        {
            return Ok(());
        }
        // One that cannot be invited keeps the others out. After each failure, try half as many of those that failed least.
        let failures = |seat: &Seat| member.refused.get(seat).copied().unwrap_or(0);
        let mut chosen = missing.clone();
        chosen.sort_by_key(failures);
        let least = failures(&chosen[0]);
        chosen.truncate((missing.len() >> least.min(16)).max(1));
        let addresses: Vec<_> = chosen.iter().filter_map(|seat| member.chat_of(*seat)).collect();
        match chat.add(group, &addresses) {
            Ok(()) => self.note(now, what),
            Err(error) => {
                chosen.into_iter().for_each(|seat| *member.refused.entry(seat).or_default() += 1);
                return Err(format!("{what}: {error}"));
            }
        }
        Ok(())
    }

    fn check_in(&mut self, chat: &dyn Chat, number: u64, member: &mut Membership, now: u64) -> Result<()> {
        let due = member.spoke.is_none_or(|last| now >= last.saturating_add(self.timing.check_in));
        if !due || member.group.is_none() {
            return Ok(());
        }
        self.say(chat, number, member, About::Here, now)
    }

    /// Answers whoever summoned this warden.
    fn answer(&mut self, reader: &Reader, head: &Head, number: u64, member: &mut Membership, now: u64) -> Result<()> {
        for by in reader.list(&inbox(number, member.seat))? {
            let id = SummonsId { cohort: number, seat: member.seat, by };
            let summons: Summons = reader.get(&id)?;
            if summons.over || now >= summons.since.saturating_add(head.config.answer_time) {
                continue;
            }
            let mut held = Vec::new();
            for secret in &summons.secrets {
                match reader.get::<Secret>(secret)?.state {
                    State::Active { cohort, run, item, .. } if cohort == number => held.push((*secret, run, item)),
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
            let what = format!("answer a summons of {} secrets in cohort {number}", held.len());
            let answer = answer.map(|answer| answer.ok_or("the transcript has no such share")).transpose()?;
            self.act(reader.0, now, &what, Instruction::Answer { summons: id, answer })?;
        }
        Ok(())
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
                // It answered. That counts as having been heard.
                if member.summoned.remove(&seat) {
                    member.heard.insert(seat, now);
                    continue;
                }
                let last = member.heard.get(&seat).copied().unwrap_or(0);
                let what = format!("summon seat {seat} of cohort {number}, last heard at {last}");
                if self.my_turn(&what, index, count, self.timing.turn, now) {
                    let secrets = self.some_secrets(number);
                    self.act(reader.0, now, &what, Instruction::Summon { cohort: number, seat, secrets })?;
                }
                continue;
            }
            member.summoned.insert(seat);
            for by in open {
                let id = SummonsId { cohort: number, seat, by };
                let summons: Summons = reader.get(&id)?;
                let what = format!("take seat {seat} of cohort {number} from a warden that does not answer");
                if summons.over
                    || now < summons.since.saturating_add(head.config.answer_time)
                    || !self.my_turn(&what, index, count, self.timing.turn, now)
                {
                    continue;
                }
                let warden = member.record.warden(seat).map_err(|error| format!("{error:?}"))?.account;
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
    fn some_secrets(&mut self, number: u64) -> Vec<SecretId> {
        let held = self.secrets.values();
        let held = held.filter(|(_, secret)| matches!(secret.state, State::Active { cohort, .. } if cohort == number));
        let mut held: Vec<_> = held.map(|(id, _)| *id).collect();
        let mut chosen = Vec::new();
        while !held.is_empty() && chosen.len() < MAX_ASKED {
            chosen.push(held.swap_remove(self.rng.next_u32() as usize % held.len()));
        }
        chosen
    }
}
