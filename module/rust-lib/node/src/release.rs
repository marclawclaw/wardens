//! Giving parts for the events that LEZ shows, and for nothing else.
use std::collections::BTreeMap;

use wardens_core::anchor::Run;
use wardens_core::bond::Registration;
use wardens_core::cohort::Standing;
use wardens_core::message::Instruction;
use wardens_core::program::{Action, Head, Secret, State};
use wardens_core::release::{deadline, scope, Event, Gift, Given};
use wardens_core::transcript::Leaf;
use wardens_threshold::derive::Derivation;
use wardens_threshold::release::Release;
use wardens_threshold::{Point, Seat};

use crate::cohorts::Membership;
use crate::ledger::Reader;
use crate::{rank, Node, Result};

/// An event, and since when LEZ has shown it to this node as it is.
pub(crate) struct Sighting {
    event: Event,
    since: u64,
}

/// An event that the cohort has to give parts for, or had to.
pub(crate) struct Duty {
    event: Event,
    /// Since when it is over.
    over: Option<u64>,
}

#[cfg(test)]
impl Duty {
    pub(crate) fn is_over(&self) -> bool {
        self.over.is_some()
    }
}

/// Whether LEZ shows the same event as before. It may have been closed since.
fn same(now: &Event, before: &Event) -> bool {
    Event { done: None, ..now.clone() } == Event { done: None, ..before.clone() }
}

impl Node {
    /// Finds new events. A block that is not final can be replaced, and an event with it, while what was given for it
    /// cannot be taken back. So each is looked at again until LEZ has shown it for long enough, and later too: should an
    /// even older block be replaced, the cohort owes its parts for what is there now.
    pub(crate) fn follow_events(&mut self, reader: &Reader, head: &Head, now: u64) -> Result<()> {
        self.unsettled.split_off(&head.events);
        self.events_read = self.events_read.min(head.events);
        let settle = self.timing.settle;
        for member in self.cohorts.values_mut() {
            member.duties.split_off(&head.events);
            for number in member.duties.keys().copied().collect::<Vec<_>>() {
                let event: Event = reader.get(&number)?;
                if !same(&event, &member.duties[&number].event) {
                    member.duties.remove(&number);
                    self.unsettled.insert(number, Sighting { event, since: now });
                }
            }
        }
        for number in self.unsettled.keys().copied().collect::<Vec<_>>() {
            let event: Event = reader.get(&number)?;
            let sighting = self.unsettled.get_mut(&number).expect("it is there");
            if !same(&event, &sighting.event) {
                *sighting = Sighting { event, since: now };
            } else {
                sighting.event = event;
            }
        }
        while self.events_read < head.events {
            let event: Event = reader.get(&self.events_read)?;
            // There is nothing to do for a value that was derived long ago.
            let old = now >= event.since.saturating_add(self.timing.keep);
            if !(old && event.done.is_some() && event.action == Action::Derive) {
                self.unsettled.insert(self.events_read, Sighting { event, since: now });
            }
            self.events_read += 1;
        }
        let settled = |sighting: &Sighting| now >= sighting.since.max(sighting.event.since).saturating_add(settle);
        let numbers: Vec<_> =
            self.unsettled.iter().filter(|(_, sighting)| settled(sighting)).map(|(n, _)| *n).collect();
        for number in numbers {
            let Sighting { event, .. } = self.unsettled.remove(&number).expect("it is there");
            self.changed.insert(event.secret);
            if let Some(member) = self.cohorts.get_mut(&event.cohort) {
                member.duties.insert(number, Duty { event, over: None });
            }
        }
        Ok(())
    }

    /// The event is over, and its secret may be too. If all of its run are, the run's file goes: nobody should find shares in it that no warden answers for any more.
    fn forget(&self, reader: &Reader, cohort: u64, event: &Event) -> Result<()> {
        let run: Run = reader.get(&(cohort, event.run))?;
        for id in &run.secrets {
            if !matches!(reader.get::<Secret>(id)?.state, State::Over { .. }) {
                return Ok(());
            }
        }
        self.drop_batch(reader, cohort, event.run, &run)
    }

    /// Does this warden's part for each event.
    pub(crate) fn release(
        &mut self,
        reader: &Reader,
        head: &Head,
        cohort: u64,
        member: &mut Membership,
        now: u64,
    ) -> Result<()> {
        let mut failed = Ok(());
        for number in member.duties.keys().copied().collect::<Vec<_>>() {
            // One that cannot be served must not hold up the others.
            if let Err(error) = self.serve_event(reader, head, cohort, member, number, now) {
                failed = Err(format!("event {number}: {error}"));
            }
        }
        failed
    }

    fn serve_event(
        &mut self,
        reader: &Reader,
        head: &Head,
        cohort: u64,
        member: &mut Membership,
        number: u64,
        now: u64,
    ) -> Result<()> {
        let event: Event = reader.get(&number)?;
        let duty = member.duties.get_mut(&number).ok_or("it is not this cohort's")?;
        if event.done.is_some() {
            if duty.over.is_none() {
                duty.over = Some(now);
                member.batches.remove(&event.run);
                self.changed.insert(event.secret);
            }
            // As long as a block could be replaced after it was taken for final.
            if duty.over.is_some_and(|over| now >= over.saturating_add(self.timing.keep)) {
                self.forget(reader, cohort, &event)?;
                member.duties.remove(&number);
            }
            return Ok(());
        }
        duty.over = None;
        if matches!(reader.get::<Secret>(&event.secret)?.state, State::Over { .. }) {
            // It was retired, so nobody has to give anything.
            return self.close(reader, member, number, Vec::new(), now);
        }

        let mut given = BTreeMap::new();
        for seat in head.config.params.seats() {
            if let Some(gift) = reader.find::<Gift>(&(number, seat))? {
                given.insert(seat, gift);
            }
        }
        let mut good: Vec<(u64, Seat)> =
            given.iter().filter(|(_, gift)| gift.bad.is_none()).map(|(seat, gift)| (gift.at, *seat)).collect();
        good.sort_unstable();
        let t = head.config.params.t();
        if good.len() >= t {
            return self.complete(reader, head, member, number, &event, &good[..t], now);
        }
        // The seat's part is of whoever had it when the batch was made.
        let holder = *member.record.holder(member.seat, event.run).map_err(|error| format!("{error:?}"))?;
        let standing = if holder.account == self.account { holder.standing } else { Standing::Excluded };
        if !given.contains_key(&member.seat) && standing != Standing::Excluded {
            // `t` of them at once, and the others one by one while there are too few.
            let place = rank(&format!("give for event {number}"), usize::from(member.seat) - 1, member.seats());
            let later = (place + 1).saturating_sub(t as u64);
            let what = format!("be among the first for event {number}");
            let since = *self.due.entry(what).or_insert(now);
            if now >= since.saturating_add(later.saturating_mul(self.timing.turn)) {
                return self.give_part(reader, head, cohort, member, number, &event, now);
            }
        }
        let seated = member.record.warden(member.seat).is_ok_and(|warden| warden.account == self.account);
        if !seated || standing != Standing::Seated || now < deadline(&head.config, &event, given.values()) {
            return Ok(());
        }
        // A warden that came after the batch does not owe it.
        let owes = |seat: &Seat| member.record.warden(*seat).is_ok_and(|warden| warden.from <= event.run);
        let missing: Vec<_> = member.seated().filter(|seat| !given.contains_key(seat) && owes(seat)).collect();
        for seat in missing.into_iter().filter(|seat| *seat != member.seat) {
            let what = format!("take seat {seat} of cohort {cohort}, which gave nothing for event {number}");
            if !self.my_turn(&what, usize::from(member.seat) - 1, member.seats(), self.timing.turn, now) {
                continue;
            }
            let warden = member.record.warden(seat).map_err(|error| format!("{error:?}"))?.account;
            let mut registration: Registration = reader.get(&warden)?;
            registration.away = true;
            let mut pool = self.pool(reader)?;
            let proof = registration.proof(&head.config, &warden, &mut pool).map_err(|error| format!("{error:?}"))?;
            return self.act(reader.0, now, &what, Instruction::Miss { event: number, seat, proof }).map(drop);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn give_part(
        &mut self,
        reader: &Reader,
        head: &Head,
        cohort: u64,
        member: &mut Membership,
        number: u64,
        event: &Event,
        now: u64,
    ) -> Result<()> {
        self.load_batch(reader, head, cohort, member, event.run)?;
        let batch = &member.batches[&event.run];
        let item = usize::from(event.item);
        let (key, public) = (&batch.keys[item], &batch.publics[item]);
        let (scope, secret) = (scope(&head.config, number, event), event.secret);
        let point = Point::from_vetted(event.point).ok_or("it names no point")?;
        let failed = |error| format!("{error:?}");
        let (given, share) = match event.action {
            Action::Release | Action::ReleaseToNamed => {
                let release = Release::new(scope, secret, public, point).map_err(failed)?;
                (Given::Share(release.contribute(key, &mut self.rng).map_err(failed)?), None)
            }
            Action::Derive => {
                let derivation = Derivation::new(scope, secret, public, point).map_err(failed)?;
                let share = batch.transcript.piece(Leaf::Share(event.item, member.seat));
                (Given::Part(derivation.part(key, &mut self.rng).map_err(failed)?), share)
            }
            Action::Retire => return Ok(()),
        };
        let what = format!("give seat {}'s part for event {number}", member.seat);
        self.act(reader.0, now, &what, Instruction::Give { event: number, given, share }).map(drop)
    }

    /// Closes an event that has its parts.
    #[allow(clippy::too_many_arguments)]
    fn complete(
        &mut self,
        reader: &Reader,
        head: &Head,
        member: &Membership,
        number: u64,
        event: &Event,
        first: &[(u64, Seat)],
        now: u64,
    ) -> Result<()> {
        let last = first.last().map_or(now, |(at, _)| *at);
        if event.action.releases() && now < last.saturating_add(head.config.challenge_time) {
            return Ok(());
        }
        let mut seats: Vec<_> = first.iter().map(|(_, seat)| *seat).collect();
        seats.sort_unstable();
        self.close(reader, member, number, seats, now)
    }

    fn close(&mut self, reader: &Reader, member: &Membership, number: u64, seats: Vec<Seat>, now: u64) -> Result<()> {
        let what = format!("close event {number}");
        if !self.my_turn(&what, usize::from(member.seat) - 1, member.seats(), self.timing.turn, now) {
            return Ok(());
        }
        self.act(reader.0, now, &what, Instruction::Complete { event: number, seats }).map(drop)
    }
}
