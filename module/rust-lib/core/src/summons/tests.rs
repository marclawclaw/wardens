use std::prelude::v1::*;
use std::vec;

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use wardens_threshold::{dkg, KeyPackage, Params, Recipients, Round};

use super::*;
use crate::anchor;
use crate::cohort::Batch;
use crate::program::{Action, Actions};
use crate::testing::{self, account, share_key, signer, Chain, FINE, HOUR, LEAST, SEAT_BOND};
use crate::transcript::{SignedDeal, Transcript};

const SECRETS: usize = MAX_ASKED + 1;
const OUTSIDER: AccountId = [88; 32];
const FEE: u128 = 7;

/// A cohort of 6, any 3 of which have the secrets, that holds five secrets.
struct World {
    chain: Chain,
    transcript: Transcript,
    secrets: Vec<SecretId>,
    /// Seat 2's shares.
    shares: Vec<KeyPackage>,
}

impl World {
    fn new() -> Self {
        let rng = &mut ChaCha20Rng::seed_from_u64(1);
        let mut chain = Chain::new(testing::config(6, 3));
        // Seat 2 has bond to spare, so it is in the pool.
        chain.register(2, 2 * LEAST).unwrap();
        let cohort = chain.cohort(1..=6);
        let secrets: Vec<_> = (0..SECRETS).map(|i| [i as u8 + 1; 32]).collect();
        let params = Params::new(6, 3).unwrap();
        let recipients = Recipients::new(params, (1..=6).map(|i| share_key(i).public()).collect()).unwrap();
        let round = Round::new(anchor::scope(&chain.config(), cohort, 0, None), secrets.clone(), recipients).unwrap();
        let deals: Vec<_> = params.seats().map(|seat| dkg::deal(&round, seat, rng).unwrap()).collect();
        let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
        let publics = dkg::public_packages(&round, &qualified).unwrap();
        let shares = dkg::key_packages(&round, &qualified, &publics, 2, &share_key(2), rng).unwrap().unwrap();
        let scope = anchor::scope(&chain.config(), cohort, 0, None);
        let sign = |deal: wardens_threshold::Deal| {
            let key = share_key(deal.dealer);
            SignedDeal::new(&scope, &secrets, deal, &key, rng).unwrap()
        };
        let signed: Vec<_> = deals.into_iter().map(sign).collect();
        let transcript = Transcript::new(params, SECRETS, &qualified, &signed).unwrap();
        for (item, id) in secrets.iter().enumerate() {
            let key = transcript.keys[item];
            chain.write(id, &secret(State::Active { cohort, run: 0, item: item as u16, key }));
        }
        let mut holder: Cohort = chain.read(&cohort);
        holder.batches = vec![Batch { run: 0, secrets: SECRETS as u16, events: 0 }];
        holder.held = SECRETS as u128;
        chain.write(&cohort, &holder);
        let stage = Stage::Active { anchor: transcript.anchor() };
        chain.write(&(cohort, 0), &Run { starter: 1, secrets: secrets.clone(), stage, source: None });
        Self { chain, transcript, secrets, shares }
    }

    fn summon(&mut self, by: AccountId, seat: Seat, asked: &[usize]) -> Result<SummonsId, Error> {
        let now = self.chain.now;
        let secrets: Vec<_> = asked.iter().map(|&item| self.secrets[item]).collect();
        self.chain.run(|store| summon(store, Caller::Account(by), now, 0, seat, &secrets))?;
        Ok(SummonsId { cohort: 0, seat, by })
    }

    /// Seat 2's answer about these secrets.
    fn prove(&self, id: &SummonsId, items: &[usize]) -> Answer {
        let since = self.chain.read::<Summons>(id).since;
        let shares: Vec<_> = items.iter().map(|&item| (self.secrets[item], &self.shares[item])).collect();
        let question = question(&self.chain.config(), id, since);
        let proof = possession::prove(&question, &shares, &mut ChaCha20Rng::seed_from_u64(2));
        let piece = |&item: &usize| self.transcript.piece(Leaf::Share(item as u16, 2)).unwrap();
        Answer { shares: items.iter().map(piece).collect(), proof }
    }

    fn answer(&mut self, id: &SummonsId, with: Option<&Answer>) -> Result<(), Error> {
        let now = self.chain.now;
        self.chain.run(|store| answer(store, signer(2), now, id, with))
    }

    fn lose(&mut self, id: &SummonsId) -> Result<(), Error> {
        let (now, proof) = (self.chain.now, self.chain.proof(id.seat));
        self.chain.run(|store| lose_seat(store, now, id, &proof))
    }

    fn cohort(&self) -> Cohort {
        self.chain.read(&0)
    }
}

fn secret(state: State) -> Secret {
    Secret {
        requester: Caller::Program([0; 32]),
        raiser: Caller::Program([0; 32]),
        actions: Actions::of(&[Action::Release]),
        payer: [0; 32],
        recipient: [0; 32],
        value: 1,
        context: [0; 32],
        reservation: 1,
        state,
        drawn: None,
        last: None,
    }
}

#[test]
fn a_warden_that_answers_keeps_its_seat_and_gets_the_fee() {
    let mut world = World::new();
    for (round, asked) in [vec![], vec![0], vec![4, 1, 2, 3]].into_iter().enumerate() {
        let id = world.summon(OUTSIDER, 2, &asked).unwrap();
        assert_eq!(world.chain.paid, vec![Payment::In { from: OUTSIDER, amount: FEE }]);
        assert_eq!(world.summon(OUTSIDER, 2, &asked), Err(Error::Exists), "one at a time from each");
        let answer = world.prove(&id, &asked);
        world.chain.now += 24 * HOUR - 1;
        assert_eq!(world.lose(&id), Err(Error::WrongState), "round {round}: there is time left");
        world.answer(&id, (!asked.is_empty()).then_some(&answer)).unwrap();
        assert_eq!(world.chain.paid, vec![Payment::Out { to: account(2), amount: FEE }]);
        assert_eq!(world.answer(&id, Some(&answer)), Err(Error::WrongState));
        world.chain.now += 1;
        assert_eq!(world.lose(&id), Err(Error::WrongState));
        assert_eq!(world.cohort().seats[1].standing, Standing::Seated);
    }
}

#[test]
fn an_answer_shows_the_shares_asked_about() {
    let mut world = World::new();
    let id = world.summon(OUTSIDER, 2, &[0, 1]).unwrap();
    let good = world.prove(&id, &[0, 1]);
    let mut wrong = vec![world.prove(&id, &[0]), world.prove(&id, &[1, 0]), world.prove(&id, &[0, 2])];
    // Seat 3's public shares, and a proof about one secret too few.
    let piece = |item| world.transcript.piece(Leaf::Share(item, 3)).unwrap();
    wrong.push(Answer { shares: vec![piece(0), piece(1)], ..good.clone() });
    wrong.push(Answer { proof: wrong[0].proof, ..good.clone() });
    let mut altered = good.clone();
    altered.shares[0].contents[0] ^= 1;
    wrong.push(altered);
    // It lost its share of the first, and passes off one it has, public share and all, as that.
    let asked = [(world.secrets[0], &world.shares[2]), (world.secrets[1], &world.shares[1])];
    let question = question(&world.chain.config(), &id, world.chain.now);
    let mut made_up = good.clone();
    made_up.shares[0].contents = world.transcript.piece(Leaf::Share(2, 2)).unwrap().contents;
    made_up.proof = possession::prove(&question, &asked, &mut ChaCha20Rng::seed_from_u64(3));
    wrong.push(made_up);
    for answer in &wrong {
        assert_eq!(world.answer(&id, Some(answer)), Err(Error::Invalid));
    }
    assert_eq!(world.answer(&id, None), Err(Error::Invalid));
    // The answer to another's summons, at another time or by another summoner.
    world.chain.now += 1;
    let other = world.summon(account(1), 2, &[0, 1]).unwrap();
    assert_eq!(world.answer(&other, Some(&good)), Err(Error::Invalid));
    // Nobody answers for another.
    let now = world.chain.now;
    for caller in [signer(3), Caller::Account(OUTSIDER), Caller::Program(account(2))] {
        let result = world.chain.run(|store| answer(store, caller, now, &id, Some(&good)));
        assert_eq!(result, Err(Error::Forbidden));
    }
    world.answer(&id, Some(&good)).unwrap();

    // A secret that left the cohort since needs no answer.
    let mut gone: Secret = world.chain.read(&world.secrets[0]);
    gone.state = State::Active { cohort: 9, run: 0, item: 0, key: [0; 32] };
    world.chain.write(&world.secrets[0], &gone);
    let mut holder: Cohort = world.chain.read(&0);
    (holder.batches[0].secrets, holder.held) = (SECRETS as u16 - 1, SECRETS as u128 - 1);
    world.chain.write(&0, &holder);
    assert_eq!(world.answer(&other, Some(&world.prove(&other, &[0, 1]))), Err(Error::Invalid));
    world.answer(&other, Some(&world.prove(&other, &[1]))).unwrap();
}

/// An answer kept from one summons is of no use for another.
#[test]
fn every_summons_asks_another_question() {
    let config = testing::config(6, 3);
    let id = SummonsId { cohort: 0, seat: 2, by: OUTSIDER };
    let questions = [
        question(&config, &id, 1),
        question(&config, &id, 2),
        question(&config, &SummonsId { cohort: 1, ..id }, 1),
        question(&config, &SummonsId { seat: 3, ..id }, 1),
        question(&config, &SummonsId { by: account(1), ..id }, 1),
        question(&Config { program: [8; 32], ..config.clone() }, &id, 1),
    ];
    assert_eq!(std::collections::BTreeSet::from(questions).len(), questions.len());
}

#[test]
fn a_warden_that_does_not_answer_loses_its_seat() {
    let mut world = World::new();
    let late = world.summon(OUTSIDER, 2, &[]).unwrap();
    let second = world.summon(account(1), 2, &[0]).unwrap();
    let bond = world.chain.registration(2).bond;
    assert!(world.chain.registration(2).place.is_some());
    world.chain.now += 24 * HOUR;
    assert_eq!(world.answer(&late, None), Err(Error::WrongState), "too late");
    // The place to leave must be its own.
    let (now, other) = (world.chain.now, world.chain.proof(50));
    let result = world.chain.run(|store| lose_seat(store, now, &late, &other));
    assert_eq!(result, Err(Error::WrongPlace));
    world.lose(&late).unwrap();
    assert_eq!(world.chain.paid, vec![Payment::Out { to: OUTSIDER, amount: FEE + FINE / 4 }]);
    let registration = world.chain.registration(2);
    assert_eq!((registration.bond, registration.away, registration.place), (bond - FINE, true, None));
    let seat = world.cohort().seats[1];
    assert_eq!((seat.standing, seat.bond), (Standing::Lost, SEAT_BOND), "its seat's bond stays");
    assert_eq!(world.cohort().phase, Phase::Open, "five wardens are enough");
    assert_eq!(world.lose(&late), Err(Error::WrongState));
    assert_eq!(world.summon(OUTSIDER, 2, &[]), Err(Error::WrongState));
    assert_eq!(world.cohort().seat(&account(2)), Err(Error::Forbidden), "it has no more part in anything");

    // The second summoner gets its fee back, and the warden pays once.
    world.lose(&second).unwrap();
    assert_eq!(world.chain.paid, vec![Payment::Out { to: account(1), amount: FEE }]);
    assert_eq!(world.chain.registration(2).bond, bond - FINE);

    // One more leaves t + 1. Its free bond is asked for back and collected, so there is nothing to fine.
    world.chain.now += 24 * HOUR;
    let now = world.chain.now;
    world.chain.run(|store| bond::collect(store, signer(3), now)).unwrap();
    let id = world.summon(OUTSIDER, 3, &[]).unwrap();
    world.chain.now += 24 * HOUR;
    world.lose(&id).unwrap();
    assert_eq!(world.chain.paid, vec![Payment::Out { to: OUTSIDER, amount: FEE }]);
    assert_eq!(world.cohort().phase, Phase::Closed);
    // A closed cohort still holds its secrets, so its wardens still answer for them.
    world.summon(OUTSIDER, 4, &[0]).unwrap();
}

/// A draw that waits counts on the bonds in its pool, so fines leave a seat's. Once it can be posted, nothing changes them.
#[test]
fn a_fine_leaves_a_waiting_draw_its_bond() {
    let mut world = World::new();
    let mut registration = world.chain.registration(2);
    let extra = registration.bond - SEAT_BOND - FINE / 2;
    // A bond that a whole fine would take below a seat's.
    (registration.bond, world.chain.escrow) = (registration.bond - extra, world.chain.escrow - extra);
    registration.place = None;
    world.chain.write(&account(2), &registration);
    let root = world.chain.pool().prove(&[]).unwrap().0;
    world.chain.write(&(), &crate::bond::PoolRoot(root));
    let id = world.summon(OUTSIDER, 2, &[]).unwrap();
    world.chain.now += 24 * HOUR;
    for (since, expected) in [(world.chain.now, Ok(())), (world.chain.now - 2 * HOUR, Err(Error::Frozen))] {
        let mut chain = world.chain.clone();
        chain.write(&(), &Formation::Waiting { since, pool: root, seat: None });
        let (now, proof) = (chain.now, chain.proof(2));
        assert_eq!(chain.run(|store| lose_seat(store, now, &id, &proof)), expected);
        if expected.is_ok() {
            assert_eq!((chain.registration(2).bond, chain.registration(2).away), (SEAT_BOND, true));
        }
    }
    // What it is about to take back does not count.
    let mut registration = world.chain.registration(2);
    registration.unbonding = Some(crate::bond::Unbonding { amount: 3, ready: 0 });
    assert_eq!(registration.leave_before_draw(&world.chain.config()), FINE / 2 - 3);
}

#[test]
fn a_cohort_that_cannot_anchor_a_run_closes() {
    let config = |quorum| Config { quorum, ready_quorum: 6, ..testing::config(6, 2) };
    for (quorum, phase) in [(5, Phase::Open), (6, Phase::Closed)] {
        let mut chain = Chain::new(config(quorum));
        let mut cohort: Cohort = {
            let cohort = chain.cohort(1..=6);
            chain.read(&cohort)
        };
        cohort.lose(1, &config(quorum)).unwrap();
        assert_eq!(cohort.phase, phase);
    }
}

#[test]
fn summons_are_about_what_the_cohort_holds() {
    let mut world = World::new();
    for seat in [0, 7] {
        assert_eq!(world.summon(OUTSIDER, seat, &[]), Err(Error::Invalid));
    }
    for asked in [vec![0, 0], (0..SECRETS).collect()] {
        assert_eq!(world.summon(OUTSIDER, 2, &asked), Err(Error::Invalid));
    }
    for state in
        [State::Assigned { cohort: 0, since: 0, run: None }, State::Active { cohort: 1, run: 0, item: 0, key: [0; 32] }]
    {
        world.chain.write(&world.secrets[0], &secret(state));
        assert_eq!(world.summon(OUTSIDER, 2, &[0]), Err(Error::WrongState));
    }
    for phase in [Phase::Gathering { since: 0 }, Phase::Void] {
        world.chain.write(&0, &Cohort { phase, ..world.cohort() });
        assert_eq!(world.summon(OUTSIDER, 2, &[]), Err(Error::WrongState));
    }
    let program = Caller::Program(OUTSIDER);
    assert_eq!(world.chain.run(|store| summon(store, program, 0, 0, 2, &[])), Err(Error::Forbidden));
}
