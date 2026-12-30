//! What any warden can do for all: keep cohorts forming, and secrets finding one.
use std::collections::{BTreeMap, BTreeSet};

use wardens_core::bond::{PoolRoot, Registration};
use wardens_core::cohort::{Cohort, Phase};
use wardens_core::draw;
use wardens_core::formation::{self, Formation, Ready};
use wardens_core::message::Instruction;
use wardens_core::pool::Pool;
use wardens_core::program::{Capacities, Head, Requested, Secret, State};
use wardens_threshold::SecretId;

use crate::ledger::{in_time, Reader};
use crate::{Node, Result, MAX_POOLS};

/// Secrets assigned in one go. Each takes a block.
const ASSIGNED_AT_ONCE: usize = 8;

impl Node {
    pub(crate) fn follow_requests(&mut self, reader: &Reader, head: &Head) -> Result<()> {
        // Blocks that are not final can be replaced, and what they made with them.
        self.requests = self.requests.min(head.requests);
        self.secrets.split_off(&head.requests);
        self.numbers.retain(|_, number| *number < head.requests);
        while self.requests < head.requests {
            let Requested(id) = reader.get(&self.requests)?;
            self.secrets.insert(self.requests, (id, reader.get(&id)?));
            self.numbers.insert(id, self.requests);
            self.requests += 1;
        }
        // An active one stays as it is until an event ends it, or it moves.
        let mut raised: BTreeSet<SecretId> = std::mem::take(&mut self.changed);
        for id in &raised {
            if let Some(number) = self.numbers.get(id).filter(|number| !self.secrets.contains_key(number)) {
                self.secrets.insert(*number, (*id, reader.get(id)?));
            }
        }
        for (number, (id, secret)) in &mut self.secrets {
            if raised.remove(id) || !matches!(secret.state, State::Active { .. }) {
                if reader.find::<Secret>(id)?.is_none() {
                    Requested(*id) = reader.get(number)?;
                }
                *secret = reader.get(id)?;
            }
        }
        let cohorts = &self.cohorts;
        self.secrets.retain(|_, (_, secret): &mut (_, Secret)| match secret.state {
            State::Active { cohort, .. } => cohorts.contains_key(&cohort),
            State::Over { .. } => false,
            _ => true,
        });
        Ok(())
    }

    /// Back in the pool, if this warden was away when it was needed.
    pub(crate) fn join_in(&mut self, reader: &Reader, head: &Head, own: Option<&Registration>, now: u64) -> Result<()> {
        let Some(own) = own.filter(|own| own.away) else { return Ok(()) };
        let back = Registration { away: false, ..*own };
        let proof = self.place_proof(reader, head, &back)?;
        self.act(reader.0, now, "rejoin the pool", Instruction::Rejoin { proof }).map(drop)
    }

    /// Keeps the pool as it is now, since a draw goes by the pool at its start.
    fn remember_pool(&mut self, reader: &Reader) -> Result<()> {
        let PoolRoot(root) = reader.get(&())?;
        if self.pools.iter().any(|(known, _)| *known == root) {
            return Ok(());
        }
        let pool = self.pool(reader)?;
        // Otherwise it changed while it was being read.
        if pool.prove(&[]).map_err(|error| format!("{error:?}"))?.0 == root {
            self.pools.push_back((root, pool));
            if self.pools.len() > MAX_POOLS {
                self.pools.pop_front();
            }
        }
        Ok(())
    }

    pub(crate) fn form_cohorts(
        &mut self,
        reader: &Reader,
        head: &Head,
        own: Option<&Registration>,
        now: u64,
    ) -> Result<()> {
        self.remember_pool(reader)?;
        let config = &head.config;
        let formation: Formation = reader.get(&())?;
        let next = head.cohorts;
        match formation {
            Formation::Waiting { since, pool, seat: Some((cohort, seat)) }
                if now < since.saturating_add(config.draw_time) =>
            {
                self.post_replacement(reader, head, own, (since, pool, cohort, seat), now)
            }
            Formation::Waiting { since, pool, seat: None } if now < since.saturating_add(config.draw_time) => {
                let Some((beacon, value)) = reader.beacon_for(head, since)? else { return Ok(()) };
                let what = format!("post the draw of cohort {next}");
                if !self.my_turn_in_pool(&what, head, own, now) {
                    return Ok(());
                }
                let known = self.pools.iter().find(|(root, _)| *root == pool);
                let (_, pool) = known.ok_or("a draw goes by a pool that this node did not see")?;
                let proofs = draw::prove(pool, &formation::seed(next, &value.value), config.params.n());
                let proofs = proofs.map_err(|error| format!("{what}: {error:?}"))?;
                self.act(reader.0, now, &what, Instruction::PostDraw { beacon, proofs }).map(drop)
            }
            Formation::Gathering { cohort } => self.close_formation(reader, head, own, cohort, now),
            Formation::None | Formation::Waiting { .. } => {
                let capacities: Capacities = reader.get(&())?;
                let free: u128 = capacities.0.iter().map(|capacity| capacity.free).sum();
                if !head.short && free >= config.capacity_target {
                    return self.retire_closed(reader, head, own, &capacities, now);
                }
                // There is no draw to be had from too few.
                let enough = self.pools.back().is_some_and(|(_, pool)| pool.wardens() >= config.params.n());
                // One that came to nothing is another thing to do.
                let what = match formation {
                    Formation::Waiting { since, .. } => format!("start the draw of cohort {next} over, after {since}"),
                    _ => format!("start the draw of cohort {next}"),
                };
                if !enough || !self.my_turn_in_pool(&what, head, own, now) {
                    return Ok(());
                }
                self.act(reader.0, now, &what, Instruction::StartDraw).map(drop)
            }
        }
    }

    /// Takes a closed cohort off the list of capacities, where its room would put off the next draw. One at a time, and
    /// only now and then, as it reads every listed cohort.
    fn retire_closed(
        &mut self,
        reader: &Reader,
        head: &Head,
        own: Option<&Registration>,
        capacities: &Capacities,
        now: u64,
    ) -> Result<()> {
        if !self.try_again("look for closed cohorts", 10 * self.timing.again, now) {
            return Ok(());
        }
        for capacity in &capacities.0 {
            if reader.get::<Cohort>(&capacity.cohort)?.phase == Phase::Closed {
                let what = format!("take cohort {} off the list", capacity.cohort);
                if self.my_turn_in_pool(&what, head, own, now) {
                    let retire = Instruction::RetireCohort { cohort: capacity.cohort };
                    self.act(reader.0, now, &what, retire)?;
                }
                return Ok(());
            }
        }
        Ok(())
    }

    fn close_formation(
        &mut self,
        reader: &Reader,
        head: &Head,
        own: Option<&Registration>,
        cohort: u64,
        now: u64,
    ) -> Result<()> {
        let record: Cohort = reader.get(&cohort)?;
        let Phase::Gathering { since } = record.phase else { return Ok(()) };
        let mut wardens = Vec::with_capacity(record.seats.len());
        for (seat, warden) in (1..).zip(&record.seats) {
            let here = reader.find::<Ready>(&(cohort, seat))?.is_some();
            wardens.push((warden.account, reader.get::<Registration>(&warden.account)?, here));
        }
        if now < since.saturating_add(head.config.ready_time) && wardens.iter().any(|(.., here)| !here) {
            return Ok(());
        }
        let what = format!("close the formation of cohort {cohort}");
        if !self.my_turn_in_pool(&what, head, own, now) {
            return Ok(());
        }
        let mut pool: Pool = self.pool(reader)?;
        let proofs =
            formation::proofs(&head.config, &mut pool, &wardens).map_err(|error| format!("{what}: {error:?}"))?;
        self.act(reader.0, now, &what, Instruction::Form { proofs }).map(drop)
    }

    /// Assigns secrets that wait, and takes back those that their cohort does not make.
    pub(crate) fn place_secrets(
        &mut self,
        reader: &Reader,
        head: &Head,
        own: Option<&Registration>,
        now: u64,
    ) -> Result<()> {
        let waiting: Vec<_> = self.secrets.iter().map(|(&number, (id, secret))| (number, *id, secret.state)).collect();
        let mut phases = BTreeMap::new();
        let mut assigned = 0;
        let mut failed = Ok(());
        for (number, id, state) in waiting {
            // One secret that cannot be placed must not hold up the others.
            if let Err(error) = self.place(reader, head, own, number, id, state, &mut phases, &mut assigned, now) {
                failed = Err(error);
            }
        }
        failed
    }

    #[allow(clippy::too_many_arguments)]
    fn place(
        &mut self,
        reader: &Reader,
        head: &Head,
        own: Option<&Registration>,
        number: u64,
        id: SecretId,
        state: State,
        phases: &mut BTreeMap<u64, Phase>,
        assigned: &mut usize,
        now: u64,
    ) -> Result<()> {
        match state {
            State::Pending { since, .. } if *assigned < ASSIGNED_AT_ONCE => {
                let Some((beacon, _)) = reader.beacon_for(head, since)? else { return Ok(()) };
                // Whoever has the turn at one goes on with the next.
                let turn = format!("assign secret {number}, requested at {since}");
                if *assigned == 0 && !self.my_turn_in_pool(&turn, head, own, now) {
                    *assigned = ASSIGNED_AT_ONCE;
                    return Ok(());
                }
                *assigned += 1;
                let what = format!("assign secret {number}");
                self.act(reader.0, now, &what, Instruction::Assign { secret: id, beacon })?;
            }
            State::Assigned { cohort, since, .. } => {
                let phase = match phases.get(&cohort) {
                    Some(phase) => *phase,
                    None => *phases.entry(cohort).or_insert(reader.get::<Cohort>(&cohort)?.phase),
                };
                let what = format!("take secret {number} back from cohort {cohort}");
                let given_up = phase == Phase::Closed || !in_time(&head.config, since, now);
                if given_up && self.my_turn_in_pool(&what, head, own, now) {
                    // The last run may still make it. Then the program refuses.
                    self.act(reader.0, now, &what, Instruction::Reassign { secret: id })?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}
