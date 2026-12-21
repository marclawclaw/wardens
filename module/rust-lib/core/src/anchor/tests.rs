use std::cell::Cell;
use std::collections::BTreeMap;
use std::prelude::v1::*;
use std::vec;

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::Scalar;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use wardens_threshold::{dkg, EncryptionSecret, Qualified, Recipients, Round};

use super::*;
use crate::cohort::Standing;
use crate::merkle;
use crate::program::{Action, Actions, Config};
use crate::testing::{self, account, share_key, signer, Chain, SEAT_BOND};
use crate::transcript::SignedDeal;
use crate::AccountId;

const START: u64 = 1_000_000;
const RUN_TIME: u64 = 1_000;
const CHALLENGE_TIME: u64 = 10_000;
const N: u16 = 5;
const T: u16 = 3;
const QUORUM: u16 = 4;

const CHALLENGER: AccountId = [77; 32];
const RESERVED: u128 = 100;

/// A cohort with two secrets assigned to it.
#[derive(Clone)]
struct World {
    chain: Chain,
    config: Config,
    keys: Vec<EncryptionSecret>,
    secrets: Vec<SecretId>,
    rng: ChaCha20Rng,
}

impl World {
    fn new(seed: u64) -> Self {
        let rng = ChaCha20Rng::seed_from_u64(seed);
        let config =
            Config { quorum: QUORUM, run_time: RUN_TIME, challenge_time: CHALLENGE_TIME, ..testing::config(N, T) };
        let mut chain = Chain::new(config.clone());
        let cohort = chain.cohort(1..=N);
        let secrets = vec![[1; 32], [2; 32]];
        secrets.iter().for_each(|id| chain.write(id, &secret(State::Assigned { cohort, since: START, run: None })));
        World { chain, config, keys: (1..=N).map(share_key).collect(), secrets, rng }
    }

    fn run<T>(&mut self, f: impl FnMut(&mut Store) -> Result<T, Error>) -> Result<T, Error> {
        self.chain.run(f)
    }

    fn read<R: Record>(&self, id: &R::Id) -> R {
        self.chain.read(id)
    }

    fn start(&mut self, seat: Seat, now: u64, secrets: &[SecretId]) -> Result<u64, Error> {
        self.run(|store| start_run(store, signer(seat), now, 0, secrets))
    }

    fn accept(&mut self, seat: Seat, run: u64, anchor: &Anchor) -> Result<(), Error> {
        self.run(|store| accept(store, signer(seat), START, 0, run, anchor))
    }

    /// Starts a run and has a quorum accept the anchor.
    fn anchored(&mut self, transcript: impl Fn(&mut Self, u64) -> Transcript) -> (u64, Transcript) {
        let secrets = self.secrets.clone();
        let run = self.start(1, START, &secrets).unwrap();
        let transcript = transcript(self, run);
        let anchor = transcript.anchor();
        (1..=QUORUM).for_each(|seat| self.accept(seat, run, &anchor).unwrap());
        (run, transcript)
    }

    fn challenge(&mut self, run: u64, with: &Challenge) -> Result<Vec<Seat>, Error> {
        self.run(|store| challenge(store, Caller::Account(CHALLENGER), START + 1, 0, run, with))
    }

    fn round(&self, run: u64) -> Round {
        let keys = self.keys.iter().map(EncryptionSecret::public).collect();
        let recipients = Recipients::new(self.config.params, keys).unwrap();
        Round::new(scope(&self.config, 0, run, None), self.secrets.clone(), recipients).unwrap()
    }

    /// A DKG by seats 1 to 4, with something done to the deals before their dealers sign them.
    fn qualified(
        &mut self,
        run: u64,
        tamper: impl Fn(&mut Vec<wardens_threshold::Deal>),
    ) -> (Qualified, Vec<SignedDeal>) {
        let round = self.round(run);
        let mut deals: Vec<_> = (1..=4).map(|seat| dkg::deal(&round, seat, &mut self.rng).unwrap()).collect();
        tamper(&mut deals);
        let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
        (qualified, deals.into_iter().map(|deal| self.sign(run, deal)).collect())
    }

    /// The deal signed by its dealer, which the others check when they get it.
    fn sign(&mut self, run: u64, deal: wardens_threshold::Deal) -> SignedDeal {
        let (scope, dealer) = (scope(&self.config, 0, run, None), usize::from(deal.dealer) - 1);
        let signed = SignedDeal::new(&scope, &self.secrets, deal, &self.keys[dealer], &mut self.rng).unwrap();
        assert!(signed.holds(&scope, &self.secrets, &self.keys[dealer].public()));
        signed
    }

    fn honest(&mut self, run: u64) -> Transcript {
        let (qualified, signed) = self.qualified(run, |_| ());
        Transcript::new(self.config.params, 2, &qualified, &signed).unwrap()
    }

    fn share_keys(&self) -> Vec<Bytes32> {
        self.keys.iter().map(|key| *key.public().as_bytes()).collect()
    }

    fn find_fault(&self, run: u64, transcript: &Transcript) -> Option<Challenge> {
        let scope = scope(&self.config, 0, run, None);
        find_fault(
            &scope,
            &self.secrets,
            &(self.share_keys(), self.share_keys()),
            &transcript.anchor(),
            transcript,
            None,
            None,
        )
        .unwrap()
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
        reservation: RESERVED,
        state,
        drawn: None,
        last: None,
    }
}

#[test]
fn an_honest_run_activates_its_secrets() {
    let mut world = World::new(1);
    let (run, transcript) = world.anchored(World::honest);
    assert_eq!(world.find_fault(run, &transcript), None);
    let anchor = transcript.anchor();
    assert_eq!(world.accept(5, run, &anchor), Err(Error::WrongState));
    let early = START + CHALLENGE_TIME - 1;
    assert_eq!(world.run(|store| activate(store, early, 0, run)), Err(Error::WrongState));
    world.run(|store| activate(store, early + 1, 0, run)).unwrap();
    for (item, id) in world.secrets.iter().enumerate() {
        let expected = State::Active { cohort: 0, run, item: item as u16, key: anchor.keys[item] };
        assert_eq!(world.read::<Secret>(id).state, expected);
    }
    assert_eq!(world.read::<Run>(&(0, run)).stage, Stage::Active { anchor });
    let cohort: Cohort = world.read(&0);
    assert_eq!((cohort.busy, cohort.phase, cohort.held), (false, Phase::Open, 2 * RESERVED));
    let secrets = world.secrets.clone();
    assert_eq!(world.start(1, START, &secrets), Err(Error::WrongState), "active secrets are not generated again");
}

/// The anchored public shares are the ones the engine computes.
#[test]
fn a_transcript_holds_the_engines_public_data() {
    let mut world = World::new(2);
    let (qualified, signed) = world.qualified(0, |_| ());
    let transcript = Transcript::new(world.config.params, 2, &qualified, &signed).unwrap();
    assert_eq!(Transcript::new(world.config.params, 2, &qualified, &signed[1..]), None);
    let publics = dkg::public_packages(&world.round(0), &qualified).unwrap();
    for (item, public) in publics.iter().enumerate() {
        assert_eq!(public.verifying_key().serialize().unwrap(), transcript.keys[item]);
        for (i, share) in public.verifying_shares().values().enumerate() {
            assert_eq!(share.serialize().unwrap(), transcript.shares[item * usize::from(N) + i]);
        }
    }
}

#[test]
fn only_seated_wardens_run_one_batch_at_a_time() {
    let mut world = World::new(3);
    let secrets = world.secrets.clone();
    assert_eq!(world.start(6, START, &secrets), Err(Error::Forbidden));
    let program = Caller::Program(account(1));
    assert_eq!(world.run(|store| start_run(store, program, START, 0, &secrets)), Err(Error::Forbidden));
    for wrong in [vec![], vec![[1; 32], [1; 32]]] {
        assert_eq!(world.start(1, START, &wrong), Err(Error::Invalid));
    }
    assert_eq!(world.start(1, START, &[[3; 32]]), Err(Error::NotFound));
    world.run(|store| store.create(&[3; 32], &secret(State::Assigned { cohort: 1, since: START, run: None }))).unwrap();
    assert_eq!(world.start(1, START, &[[3; 32]]), Err(Error::WrongState));

    assert_eq!(world.start(1, START, &secrets), Ok(0));
    assert_eq!(world.start(2, START, &secrets), Err(Error::WrongState));
    let anchor = world.honest(0).anchor();
    assert_eq!(world.accept(6, 0, &anchor), Err(Error::Forbidden));
    world.accept(1, 0, &anchor).unwrap();
    assert_eq!(world.accept(1, 0, &anchor), Err(Error::Exists));

    let end = START + RUN_TIME;
    assert_eq!(world.run(|store| expire(store, end - 1, 0, 0)), Err(Error::WrongState));
    world.run(|store| expire(store, end, 0, 0)).unwrap();
    assert_eq!(world.accept(2, 0, &anchor), Err(Error::WrongState));
    // Whoever started it leaves the next ones to the others, so that it cannot keep them from making the secrets.
    assert_eq!(world.start(1, end, &secrets), Err(Error::WrongState));
    assert_eq!(world.start(2, end, &secrets), Ok(1));
    world.run(|store| expire(store, end + RUN_TIME, 0, 1)).unwrap();
    for seat in 1..=2 {
        assert_eq!(world.start(seat, end, &secrets), Err(Error::WrongState));
    }
    let (run, _) = {
        let run = world.start(3, START, &secrets).unwrap();
        let transcript = world.honest(run);
        (1..=QUORUM).for_each(|seat| world.accept(seat, run, &transcript.anchor()).unwrap());
        (run, transcript)
    };
    world.run(|store| activate(store, START + CHALLENGE_TIME, 0, run)).unwrap();
    let cohort: Cohort = world.read(&0);
    assert!(cohort.seats.iter().all(|warden| !warden.stalled));
    assert_eq!(cohort.made, START + CHALLENGE_TIME);
}

/// After that, the secret may go to another cohort at any time.
#[test]
fn runs_start_in_time() {
    let mut world = World::new(11);
    let secrets = world.secrets.clone();
    let end = START + world.config.generation_time;
    assert_eq!(world.start(1, end, &secrets), Err(Error::WrongState));
    assert_eq!(world.start(1, end - 1, &secrets), Ok(0));
    let state = world.read::<Secret>(&secrets[1]).state;
    assert_eq!(state, State::Assigned { cohort: 0, since: START, run: Some(0) });
}

/// A signed deal is for its run, secret by secret, whole and unaltered.
#[test]
fn a_signature_is_for_one_deal() {
    let mut world = World::new(13);
    let (_, mut signed) = world.qualified(0, |_| ());
    let (good, other) = (signed.remove(0), signed.remove(0));
    let (scope, secrets) = (scope(&world.config, 0, 0, None), world.secrets.clone());
    let holds = |deal: &SignedDeal| deal.holds(&scope, &secrets, &world.keys[0].public());
    assert!(holds(&good));
    assert!(!good.holds(&scope, &secrets, &world.keys[1].public()));
    for scope in [Scope { run: 1, ..scope }, Scope { cohort: [0; 32], ..scope }] {
        assert!(!good.holds(&scope, &secrets, &world.keys[0].public()));
    }
    assert!(!good.holds(&scope, &[secrets[1], secrets[0]], &world.keys[0].public()));
    assert!(!good.holds(&scope, &secrets[..1], &world.keys[0].public()));
    let edits: [&dyn Fn(&mut SignedDeal); 8] = [
        &|signed| signed.deal.dealer = 2,
        &|signed| signed.deal.ephemeral = other.deal.ephemeral,
        &|signed| signed.deal.secrets[1].shares[0].0 += Scalar::ONE,
        &|signed| signed.deal.secrets[1].commitments[1] = other.deal.secrets[1].commitments[1],
        &|signed| signed.deal.secrets[1].proof = signed.deal.secrets[0].proof,
        &|signed| signed.deal.secrets.swap(0, 1),
        &|signed| signed.signatures.swap(0, 1),
        &|signed| signed.signatures.truncate(1),
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let mut altered = good.clone();
        edit(&mut altered);
        assert!(!holds(&altered), "edit {i}");
    }
}

/// Wardens that alter what a dealer sent cannot have it blamed: they answer for it if they accept it.
#[test]
fn a_dealer_answers_only_for_what_it_signed() {
    let mut world = World::new(12);
    let given = Cell::default();
    let (run, transcript) = world.anchored(|world, run| {
        // Seat 5 alters what dealer 2 sent it.
        let (_, mut signed) = world.qualified(run, |_| ());
        signed[1].deal.secrets[1].shares[4].0 += Scalar::ONE;
        given.set(signed[1].deal.secrets[1].shares.clone());
        assert!(!signed[1].holds(&scope(&world.config, 0, run, None), &world.secrets, &world.keys[1].public()));
        let round = world.round(run);
        let deals: Vec<_> = signed.iter().map(|signed| signed.deal.clone()).collect();
        let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
        Transcript::new(world.config.params, 2, &qualified, &signed).unwrap()
    });
    let given = given.into_inner();
    let round = world.round(run);
    let piece = |leaf| transcript.piece(leaf).unwrap();
    let (header, dealt) = (piece(Leaf::Header(1)), piece(Leaf::Dealt(1, 1)));
    let key = Point::from_bytes(Header::try_from_slice(&header.contents).unwrap().key).unwrap();
    let opening = evidence::open(&round, 2, key, 5, &world.keys[4], &mut world.rng).unwrap();
    // With the altered shares, and with what the dealer signed.
    for delta in [Scalar::ZERO, -Scalar::ONE] {
        let mut shares = given.clone();
        shares[4].0 += delta;
        let (header, dealt) = (header.clone(), dealt.clone());
        let share = Challenge::Share { secret: 1, dealer: 1, seat: 5, header, dealt, shares, opening };
        assert_eq!(world.challenge(run, &share), Err(Error::Unfounded));
    }
    let fault = world.find_fault(run, &transcript).unwrap();
    assert!(matches!(fault, Challenge::Signature { secret: 1, dealer: 1, .. }), "{fault:?}");
    assert_eq!(world.challenge(run, &fault), Ok(vec![1, 2, 3, 4]));
}

#[test]
fn a_bad_proposal_does_not_stand_in_the_way() {
    let mut world = World::new(4);
    let secrets = world.secrets.clone();
    let run = world.start(1, START, &secrets).unwrap();
    let anchor = world.honest(run).anchor();
    let junk = Anchor { transcript: [0; 32], ..anchor.clone() };
    world.accept(5, run, &junk).unwrap();
    (1..QUORUM).for_each(|seat| world.accept(seat, run, &anchor).unwrap());
    assert!(matches!(world.read::<Run>(&(0, run)).stage, Stage::Dealing { .. }));
    world.accept(QUORUM, run, &anchor).unwrap();
    let Stage::Anchored { anchor: chosen, accepted, .. } = world.read::<Run>(&(0, run)).stage else { unreachable!() };
    assert_eq!((chosen, accepted), (anchor.clone(), vec![1, 2, 3, 4]));

    let run = {
        let mut world = World::new(4);
        world.start(1, START, &secrets).unwrap();
        for dealers in [vec![1, 2], vec![1, 3, 2], vec![1, 2, 2], vec![0, 1, 2], vec![1, 2, 6]] {
            let anchor = Anchor { dealers, ..anchor.clone() };
            assert_eq!(world.accept(1, 0, &anchor), Err(Error::Invalid));
        }
        world.accept(1, 0, &Anchor { keys: vec![[0; 32]], ..anchor })
    };
    assert_eq!(run, Err(Error::Invalid));
}

/// Every way to alter a transcript is found by whoever checks it, and the program agrees.
#[test]
fn any_altered_transcript_is_challenged() {
    let honest = {
        let mut world = World::new(5);
        world.honest(0)
    };
    let layout = honest.layout();
    let torsion = EIGHT_TORSION[1].compress().to_bytes();
    let other =
        *Point::from_eighth(EncryptionSecret::from_bytes([3; 32]).unwrap().public().eighth()).unwrap().as_bytes();
    let mut kinds = BTreeMap::new();
    let mut check = |name: &str, altered: Transcript| {
        assert_ne!(altered.anchor(), honest.anchor(), "{name}");
        let mut world = World::new(5);
        let (run, altered) = world.anchored(|_, _| altered.clone());
        let challenge = world.find_fault(run, &altered).unwrap_or_else(|| std::panic!("{name} goes unnoticed"));
        let kind = std::format!("{challenge:?}").split(' ').next().unwrap().to_string();
        *kinds.entry(kind).or_insert(0) += 1;
        assert_eq!(world.challenge(run, &challenge), Ok(vec![1, 2, 3, 4]), "{name}");
        assert_eq!(world.read::<Run>(&(0, run)).stage, Stage::Failed { guilty: vec![1, 2, 3, 4] });
        // Nothing becomes active, and the cohort's secrets go elsewhere.
        assert_eq!(world.run(|store| activate(store, START * 2, 0, run)), Err(Error::WrongState));
        let (secrets, cohort) = (world.secrets.clone(), world.read::<Cohort>(&0));
        assert_eq!((cohort.phase, cohort.busy), (Phase::Closed, false));
        assert_eq!(world.start(1, START, &secrets), Err(Error::Forbidden));
        assert_eq!(world.start(5, START, &secrets), Err(Error::WrongState));
        world.run(|store| crate::program::reassign(store, START, &secrets[0])).unwrap();
    };

    let trees = [honest.pieces.len(), honest.shares.len()];
    for (tree, count) in trees.into_iter().enumerate() {
        for index in 0..count {
            let edit = |f: &dyn Fn(&mut Vec<u8>)| {
                let mut altered = honest.clone();
                f(if tree == 0 { &mut altered.pieces[index] } else { &mut altered.shares[index] });
                altered
            };
            check("a missing byte", edit(&|leaf| leaf.truncate(leaf.len() - 1)));
            check("a byte too many", edit(&|leaf| leaf.push(0)));
            // The first point in each kind of leaf.
            let place = match layout.leaves()[if tree == 0 { index } else { trees[0] + index }] {
                Leaf::Header(_) => 2,
                Leaf::Dealt(..) | Leaf::Sums(_) => 4,
                Leaf::Share(..) => 0,
            };
            check("another point", edit(&|leaf| leaf[place..place + 32].copy_from_slice(&other)));
            check("a point outside the subgroup", edit(&|leaf| leaf[place..place + 32].copy_from_slice(&torsion)));
        }
    }
    for item in 0..2 {
        let mut altered = honest.clone();
        altered.keys[item] = other;
        check("another key", altered);
        for k in 0..usize::from(T) {
            for (leaf, name) in [(Leaf::Dealt(item as u16, 2), "a commitment"), (Leaf::Sums(item as u16), "a sum")] {
                let mut altered = honest.clone();
                let position = match leaf {
                    Leaf::Dealt(..) => 4 + item * 4 + 2,
                    _ => 12 + item,
                };
                altered.pieces[position][4 + 32 * k..][..32].copy_from_slice(&other);
                check(name, altered);
            }
        }
    }
    // Leaves that decode, with a part too many or too few.
    let reshape = |f: &dyn Fn(&mut Dealt)| {
        let mut altered = honest.clone();
        let mut dealt = Dealt::try_from_slice(&altered.pieces[4]).unwrap();
        f(&mut dealt);
        altered.pieces[4] = borsh::to_vec(&dealt).unwrap();
        altered
    };
    check("a commitment too many", reshape(&|dealt| dealt.commitments.push(other)));
    check("a commitment too few", reshape(&|dealt| dealt.commitments.truncate(usize::from(T) - 1)));
    check("other shares", reshape(&|dealt| dealt.sealed[0] ^= 1));
    for count in [T - 1, T + 1] {
        let mut altered = honest.clone();
        let mut sums: Vec<Bytes32> = Vec::try_from_slice(&altered.pieces[12]).unwrap();
        // The identity, which changes no sum that follows.
        sums.resize(count.into(), core::array::from_fn(|i| u8::from(i == 0)));
        altered.pieces[12] = borsh::to_vec(&sums).unwrap();
        check("another number of sums", altered);
    }
    let mut swapped = honest.clone();
    swapped.pieces.swap(0, 1);
    check("headers swapped", swapped);
    let mut dealers = honest.clone();
    dealers.dealers = vec![1, 2, 3, 5];
    check("another dealer", dealers);

    // A dealer signs a proof that does not hold.
    let mut unproven = honest.clone();
    let (header, mut dealt) =
        (Header::try_from_slice(&honest.pieces[0]).unwrap(), Dealt::try_from_slice(&honest.pieces[4]).unwrap());
    dealt.proof = Some(header.proof);
    let world = World::new(5);
    let message = signed(&scope(&world.config, 0, 0, None), 1, &world.secrets[0], &header.key, &dealt);
    dealt.signature = wardens_threshold::share_key::sign(&message, &share_key(1), &mut ChaCha20Rng::seed_from_u64(1));
    unproven.pieces[4] = borsh::to_vec(&dealt).unwrap();
    check("a constant term not proven", unproven);

    let names: Vec<_> = kinds.keys().map(String::as_str).collect();
    assert_eq!(names, ["Constant", "Ephemeral", "Key", "Malformed", "Point", "PublicShare", "Signature", "Sum"]);
}

/// An honest cohort cannot be challenged: every challenge there is fails on a sound transcript, whatever pieces of it
/// it uses.
#[test]
fn a_sound_transcript_withstands_every_challenge() {
    let mut world = World::new(6);
    let dealt_shares = Cell::default();
    let (run, transcript) = world.anchored(|world, run| {
        let (qualified, signed) = world.qualified(run, |_| ());
        dealt_shares.set(signed.iter().map(|signed| signed.deal.secrets.clone()).collect::<Vec<_>>());
        Transcript::new(world.config.params, 2, &qualified, &signed).unwrap()
    });
    let dealt_shares = dealt_shares.into_inner();
    let layout = transcript.layout();
    let piece = |leaf| transcript.piece(leaf).unwrap();
    let mut challenges = vec![];
    for leaf in layout.leaves() {
        challenges.push(Challenge::Malformed { leaf, piece: piece(leaf) });
        challenges.extend((0..4).map(|place| Challenge::Point { leaf, piece: piece(leaf), place }));
        // A true piece passed off as another leaf.
        challenges.push(Challenge::Malformed { leaf: Leaf::Sums(0), piece: piece(leaf) });
        challenges.push(Challenge::Malformed { leaf: Leaf::Share(0, 1), piece: piece(leaf) });
    }
    for dealer in 0..5 {
        let header = piece(Leaf::Header(dealer.min(3)));
        challenges.push(Challenge::Ephemeral { dealer, header: header.clone() });
        for secret in 0..3 {
            let dealt = piece(Leaf::Dealt(secret.min(1), dealer.min(3)));
            challenges.push(Challenge::Constant { secret, dealer, dealt: dealt.clone() });
            let (own, dealt_too) = (header.clone(), dealt.clone());
            challenges.push(Challenge::Signature { secret, dealer, header: own, dealt: dealt_too });
            for seat in 0..=N + 1 {
                // A seat opens its own correct share.
                let key = &world.keys[usize::from(seat.clamp(1, N)) - 1];
                let round = world.round(run);
                let made = Header::try_from_slice(&header.contents).unwrap();
                let ephemeral = Point::from_bytes(made.key).unwrap();
                let (own, rng) = (seat.clamp(1, N), &mut world.rng);
                let opening = evidence::open(&round, made.dealer, ephemeral, own, key, rng).unwrap();
                let (header, dealt) = (header.clone(), dealt.clone());
                let shares = dealt_shares[usize::from(dealer.min(3))][usize::from(secret.min(1))].shares.clone();
                challenges.push(Challenge::Share { secret, dealer, seat, header, dealt, shares, opening });
            }
        }
    }
    for secret in 0..3 {
        let sums = piece(Leaf::Sums(secret.min(1)));
        let dealt: Vec<_> = (0..4).map(|dealer| piece(Leaf::Dealt(secret.min(1), dealer))).collect();
        challenges.push(Challenge::Key { secret, sums: sums.clone() });
        for k in 0..=T {
            challenges.push(Challenge::Sum { secret, k, dealt: dealt.clone(), sums: sums.clone() });
            challenges.push(Challenge::Sum { secret, k, dealt: dealt[..3].to_vec(), sums: sums.clone() });
            let mut reordered = dealt.clone();
            reordered.swap(0, 1);
            challenges.push(Challenge::Sum { secret, k, dealt: reordered, sums: sums.clone() });
        }
        for seat in 0..=N + 1 {
            let share = piece(Leaf::Share(secret.min(1), seat.clamp(1, N)));
            challenges.push(Challenge::PublicShare { secret, seat, sums: sums.clone(), share });
        }
    }
    for challenge in &challenges {
        assert_eq!(world.challenge(run, challenge), Err(Error::Unfounded), "{challenge:?}");
    }
}

#[test]
fn a_wrong_share_is_the_dealers_fault_alone() {
    let mut world = World::new(7);
    let secrets = world.secrets.clone();
    let run = world.start(1, START, &secrets).unwrap();
    // Dealer 2 cheats seat 5, which was away and complains only once the anchor is up.
    let (qualified, signed) = world.qualified(run, |deals| deals[1].secrets[1].shares[4].0 += Scalar::ONE);
    let transcript = Transcript::new(world.config.params, 2, &qualified, &signed).unwrap();
    assert_eq!(world.find_fault(run, &transcript), None);
    (1..=QUORUM).for_each(|seat| world.accept(seat, run, &transcript.anchor()).unwrap());

    let round = world.round(run);
    let complaint = round.complaints(&qualified, 5, &world.keys[4], &mut world.rng).unwrap()[0];
    assert_eq!((complaint.accused, complaint.seat, complaint.item), (2, 5, 1));
    let piece = |leaf| transcript.piece(leaf).unwrap();
    let challenge = |seat| Challenge::Share {
        secret: 1,
        dealer: 1,
        seat,
        header: piece(Leaf::Header(1)),
        dealt: piece(Leaf::Dealt(1, 1)),
        shares: signed[1].deal.secrets[1].shares.clone(),
        opening: complaint.opening,
    };
    assert_eq!(world.challenge(run, &challenge(4)), Err(Error::Unfounded));
    assert_eq!(world.challenge(run, &challenge(5)), Ok(vec![2]));
    assert_eq!(world.read::<Run>(&(0, run)).stage, Stage::Failed { guilty: vec![2] });
    let cohort: Cohort = world.read(&0);
    for (seat, warden) in (1..).zip(&cohort.seats) {
        let expected = if seat == 2 { (0, Standing::Excluded) } else { (SEAT_BOND, Standing::Seated) };
        assert_eq!((warden.bond, warden.standing), expected);
    }
}

/// A deal has a share for every seat. Who accepts one that does not answers for it.
#[test]
fn a_deal_with_a_share_missing_costs_those_who_accept_it() {
    let mut world = World::new(14);
    let secrets = world.secrets.clone();
    let run = world.start(1, START, &secrets).unwrap();
    let (qualified, mut signed) = world.qualified(run, |_| ());
    let mut deal = signed[1].deal.clone();
    deal.secrets[1].shares.truncate(4);
    let short = world.sign(run, deal);
    let mut transcript = Transcript::new(world.config.params, 2, &qualified, &signed).unwrap();
    let mut dealt = Dealt::try_from_slice(&transcript.pieces[4 + 4 + 1]).unwrap();
    (dealt.sealed, dealt.signature) = (sealed(&short.deal.secrets[1].shares), short.signatures[1]);
    transcript.pieces[4 + 4 + 1] = borsh::to_vec(&dealt).unwrap();
    signed[1] = short;
    (1..=QUORUM).for_each(|seat| world.accept(seat, run, &transcript.anchor()).unwrap());
    let key = signed[1].deal.ephemeral.key;
    let opening = evidence::open(&world.round(run), 2, key, 5, &world.keys[4], &mut world.rng).unwrap();
    let piece = |leaf| transcript.piece(leaf).unwrap();
    let (header, dealt) = (piece(Leaf::Header(1)), piece(Leaf::Dealt(1, 1)));
    let shares = signed[1].deal.secrets[1].shares.clone();
    let fault = Challenge::Share { secret: 1, dealer: 1, seat: 5, header, dealt, shares, opening };
    assert_eq!(world.challenge(run, &fault), Ok(vec![1, 2, 3, 4]));
}

/// Wardens at fault lose all that does not cover the cohort's active secrets, and more than whoever shows it gets.
#[test]
fn a_fault_costs_the_bond() {
    let mut world = World::new(10);
    let (run, _) = world.anchored(World::honest);
    world.run(|store| activate(store, START + CHALLENGE_TIME, 0, run)).unwrap();
    // Two more secrets, and a wrong key for one of them.
    world.secrets = vec![[3; 32], [4; 32]];
    world
        .secrets
        .clone()
        .iter()
        .for_each(|id| world.chain.write(id, &secret(State::Assigned { cohort: 0, since: START, run: None })));
    let (run, transcript) = world.anchored(|world, run| {
        let mut transcript = world.honest(run);
        transcript.keys[0] = transcript.keys[1];
        transcript
    });
    let fault = world.find_fault(run, &transcript).unwrap();
    let program = Caller::Program(CHALLENGER);
    let result = world.run(|store| challenge(store, program, START + 1, 0, run, &fault));
    assert_eq!(result, Err(Error::Forbidden));
    assert_eq!(world.challenge(run, &fault), Ok(vec![1, 2, 3, 4]));
    let taken = 4 * (SEAT_BOND - 2 * RESERVED);
    assert_eq!(world.chain.paid, vec![Payment::Out { to: CHALLENGER, amount: taken / 4 }]);
    assert_eq!(world.read::<Head>(&()).kept, taken - taken / 4);
    let cohort: Cohort = world.read(&0);
    let bonds: Vec<_> = cohort.seats.iter().map(|warden| warden.bond).collect();
    assert_eq!(bonds, [2 * RESERVED, 2 * RESERVED, 2 * RESERVED, 2 * RESERVED, SEAT_BOND]);
    assert!(matches!(world.read::<Secret>(&[1; 32]).state, State::Active { .. }), "what it holds it keeps");
}

#[test]
fn challenges_end_with_the_window() {
    let mut world = World::new(8);
    let (run, transcript) = world.anchored(|world, run| {
        let mut transcript = world.honest(run);
        transcript.keys[0] = transcript.keys[1];
        transcript
    });
    let fault = world.find_fault(run, &transcript).unwrap();
    let end = START + CHALLENGE_TIME;
    assert_eq!(world.run(|store| challenge(store, signer(1), end, 0, run, &fault)), Err(Error::WrongState));
    assert_eq!(world.run(|store| challenge(store, signer(1), end - 1, 0, run, &fault)), Ok(vec![1, 2, 3, 4]));
}

/// Random bytes as pieces and proofs neither panic nor convince.
#[test]
fn junk_challenges_fail() {
    let mut world = World::new(9);
    let (run, transcript) = world.anchored(World::honest);
    let mut rng = ChaCha20Rng::seed_from_u64(9);
    for _ in 0..300 {
        let mut piece = transcript.piece(Leaf::Header(0)).unwrap();
        let size = rng.gen_range(0..200);
        piece.contents = (0..size).map(|_| rng.gen()).collect();
        piece.proof.truncate(rng.gen_range(0..6));
        let leaf = match rng.gen_range(0..4) {
            0 => Leaf::Header(rng.gen()),
            1 => Leaf::Dealt(rng.gen(), rng.gen()),
            2 => Leaf::Sums(rng.gen()),
            _ => Leaf::Share(rng.gen(), rng.gen()),
        };
        assert_eq!(world.challenge(run, &Challenge::Malformed { leaf, piece }), Err(Error::Unfounded));
    }
    assert_eq!(merkle::root(&transcript.pieces), transcript.anchor().transcript);
}
