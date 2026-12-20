//! Giving parts for the events that LEZ shows, and for nothing else.
use std::collections::BTreeMap;

use wardens_core::bond::Registration;
use wardens_core::cohort::Standing;
use wardens_core::message::Instruction;
use wardens_core::program::{Action, Head};
use wardens_core::release::{scope, Event, Gift, Given};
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

/// An event that the cohort has to give parts for.
pub(crate) struct Duty {
    event: Event,
    /// Since when it is over.
    over: Option<u64>,
}

impl Node {
    /// Finds new events. A block that is not final can be replaced, and an event with it, while what was given for it
    /// cannot be taken back. So each is looked at again until LEZ has shown it for long enough.
    pub(crate) fn follow_events(&mut self, reader: &Reader, head: &Head, now: u64) -> Result<()> {
        self.unsettled.split_off(&head.events);
        self.events_read = self.events_read.min(head.events);
        let settle = self.timing.settle;
        for number in self.unsettled.keys().copied().collect::<Vec<_>>() {
            let event: Event = reader.get(&number)?;
            let sighting = self.unsettled.get_mut(&number).expect("it is there");
            if sighting.event != event {
                *sighting = Sighting { event, since: now };
            }
        }
        while self.events_read < head.events {
            let event: Event = reader.get(&self.events_read)?;
            // There is nothing to do for one that has long been over.
            let long_over = event.done.is_some() && now >= event.since.saturating_add(2 * settle);
            let since = if long_over { event.since } else { now };
            self.unsettled.insert(self.events_read, Sighting { event, since });
            self.events_read += 1;
        }
        let settled = |sighting: &Sighting| now >= sighting.since.max(sighting.event.since).saturating_add(settle);
        let numbers: Vec<_> =
            self.unsettled.iter().filter(|(_, sighting)| settled(sighting)).map(|(n, _)| *n).collect();
        for number in numbers {
            let Sighting { event, .. } = self.unsettled.remove(&number).expect("it is there");
            if event.done.is_some() {
                self.forget(&event, None);
            } else if let Some(member) = self.cohorts.get_mut(&event.cohort) {
                member.duties.insert(number, Duty { event, over: None });
            }
        }
        Ok(())
    }

    /// The event is over, and its secret may be too. Shares of others in its run are opened again when they are needed.
    fn forget(&mut self, event: &Event, member: Option<&mut Membership>) {
        self.changed.insert(event.secret);
        if let Some(member) = member.or_else(|| self.cohorts.get_mut(&event.cohort)) {
            member.batches.remove(&event.run);
        }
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
            if now >= duty.over.get_or_insert(now).saturating_add(self.timing.settle) {
                member.duties.remove(&number);
                self.forget(&event, Some(member));
            }
            return Ok(());
        }
        duty.over = None;
        if duty.event != event {
            return Err("it is another than the one that was final".into());
        }

        let mut given = BTreeMap::new();
        for seat in head.config.params.seats() {
            if let Some(gift) = reader.find::<Gift>(&(number, seat))? {
                given.insert(seat, gift);
            }
        }
        let mut good: Vec<(u64, Seat)> =
            given.iter().filter(|(_, gift)| !gift.bad).map(|(seat, gift)| (gift.at, *seat)).collect();
        good.sort_unstable();
        let t = head.config.params.t();
        if good.len() >= t {
            return self.complete(reader, head, member, number, &event, &good[..t], now);
        }
        let standing = member.record.warden(member.seat).map_err(|error| format!("{error:?}"))?.standing;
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
        if standing != Standing::Seated || now < event.since.saturating_add(head.config.release_time) {
            return Ok(());
        }
        let missing: Vec<_> = member.seated().filter(|seat| !given.contains_key(seat)).collect();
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
        let what = format!("close event {number}");
        if event.action.releases() && now < last.saturating_add(head.config.challenge_time)
            || !self.my_turn(&what, usize::from(member.seat) - 1, member.seats(), self.timing.turn, now)
        {
            return Ok(());
        }
        let mut seats: Vec<_> = first.iter().map(|(_, seat)| *seat).collect();
        seats.sort_unstable();
        self.act(reader.0, now, &what, Instruction::Complete { event: number, seats }).map(drop)
    }
}
