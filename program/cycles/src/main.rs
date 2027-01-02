//! Builds one secret's messages for each cohort size, and prints what each check costs the zkVM.
use auction::{seal, Auction, Auctions, Bid, Command, Lot, MAX_BIDS};
use curve25519_dalek::{EdwardsPoint, Scalar};
use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng};
use risc0_zkvm::{default_executor, ExecutorEnv};
use wardens_core::anchor::{self, Challenge, Run, Stage, MAX_BATCH};
use wardens_core::cohort::{Cohort, Phase, Warden};
use wardens_core::program::{Caller, Config, Head};
use wardens_core::store::{key, Key};
use wardens_core::transcript::{Leaf, SignedDeal, Transcript};
use wardens_core::{draw, pool, pool::Pool};
use wardens_cycles_methods::CYCLES_ELF;
use wardens_threshold::derive::Derivation;
use wardens_threshold::release::Release;
use wardens_threshold::{dkg, evidence, EncryptionSecret, Operation, Params, Recipients, Round, WireScalar};

include!("../vectors.rs");

/// A run with a sound anchor for a full batch, as records, and a challenge of each kind to it.
#[allow(clippy::type_complexity)]
fn anchored(params: Params, rng: &mut ChaCha20Rng) -> (Vec<(Key, Option<Vec<u8>>)>, Vec<(String, Vec<u8>)>) {
    let config = Config {
        program: [1; 32],
        params,
        margin: 150,
        asset: wardens_core::tokens::Asset::Native,
        seat_bond: 1,
        capacity_target: 1,
        draw_time: 0,
        ready_time: 1,
        ready_quorum: params.n() as u16,
        fee: 0,
        fine: 1,
        reward: 50,
        leak_reward: 50,
        summons_fee: 1,
        answer_time: 1,
        beacon_source: Caller::Account([2; 32]),
        beacon_margin: 0,
        unbonding_time: 1,
        quorum: params.t() as u16,
        run_time: 1,
        challenge_time: 1,
        generation_time: 1,
        release_time: 1,
        event_time: 1,
        event_fee: 1,
    };
    let keys: Vec<_> = params.seats().map(|_| EncryptionSecret::random(rng)).collect();
    let warden = |(seat, key): (u16, &EncryptionSecret)| Warden::new([seat as u8; 32], *key.public().as_bytes(), 1, 0);
    let seats = params.seats().zip(&keys).map(warden).collect();
    let secrets: Vec<_> = (0..MAX_BATCH).map(|i| [i as u8; 32]).collect();
    let recipients = Recipients::new(params, keys.iter().map(EncryptionSecret::public).collect()).unwrap();
    let round = Round::new(anchor::scope(&config, 0, 0, None), secrets.clone(), recipients).unwrap();
    let deals: Vec<_> = params.seats().map(|seat| dkg::deal(&round, seat, rng).unwrap()).collect();
    let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
    let sign = |deal: &wardens_threshold::Deal| {
        let key = &keys[usize::from(deal.dealer) - 1];
        SignedDeal::new(&anchor::scope(&config, 0, 0, None), &secrets, deal.clone(), key, rng).unwrap()
    };
    let signed: Vec<_> = deals.iter().map(sign).collect();
    let transcript = Transcript::new(params, MAX_BATCH, &qualified, &signed).unwrap();

    let stage = Stage::Anchored { since: 0, anchor: transcript.anchor(), accepted: params.seats().collect() };
    let cohort = Cohort::new(seats, pool::Node::empty(), 0, 0, 0);
    let cohort = Cohort { phase: Phase::Open, runs: 1, busy: true, ..cohort };
    let head = Head { config, beacons: 0, requests: 0, events: 0, cohorts: 1, kept: 0, short: false, slots: 0 };
    let records = vec![
        (key::<Head>(&()), Some(borsh::to_vec(&head).unwrap())),
        (key::<Cohort>(&0), Some(borsh::to_vec(&cohort).unwrap())),
        (
            key::<Run>(&(0, 0)),
            Some(borsh::to_vec(&Run { starter: 1, secrets: secrets.clone(), stage, source: None }).unwrap()),
        ),
    ];

    let piece = |leaf| transcript.piece(leaf).unwrap();
    let (header, dealt, sums) = (piece(Leaf::Header(0)), piece(Leaf::Dealt(0, 0)), piece(Leaf::Sums(0)));
    let all = (0..params.n() as u16).map(|dealer| piece(Leaf::Dealt(0, dealer))).collect();
    let opening = evidence::open(&round, 1, deals[0].ephemeral.key, 1, &keys[0], rng).unwrap();
    let share = piece(Leaf::Share(0, 1));
    let shares = deals[0].secrets[0].shares.clone();
    let challenges = [
        ("malformed leaf", Challenge::Malformed { leaf: Leaf::Dealt(0, 0), piece: dealt.clone() }),
        ("bad point", Challenge::Point { leaf: Leaf::Dealt(0, 0), piece: dealt.clone(), place: 0 }),
        ("ephemeral key not proven", Challenge::Ephemeral { dealer: 0, header: header.clone() }),
        (
            "deal not signed",
            Challenge::Signature { secret: 0, dealer: 0, header: header.clone(), dealt: dealt.clone() },
        ),
        ("constant term not proven", Challenge::Constant { secret: 0, dealer: 0, dealt: dealt.clone() }),
        ("wrong sum", Challenge::Sum { secret: 0, k: 0, dealt: all, sums: sums.clone() }),
        ("wrong `P`", Challenge::Key { secret: 0, sums: sums.clone() }),
        ("wrong public share", Challenge::PublicShare { secret: 0, seat: 1, sums, share }),
        ("wrong encrypted share", Challenge::Share { secret: 0, dealer: 0, seat: 1, header, dealt, shares, opening }),
    ];
    let challenges = challenges.map(|(name, challenge)| (name.to_string(), borsh::to_vec(&challenge).unwrap()));
    (records, challenges.to_vec())
}

/// An auction whose bids can be opened, and the command that opens them.
fn auctions(rng: &mut ChaCha20Rng) -> (Auctions, Command) {
    let secret = Scalar::random(rng);
    let key = EdwardsPoint::mul_base(&secret).compress().to_bytes();
    let bid = |i: usize| {
        let (bidder, mut random) = ([i as u8; 32], [0; 64]);
        rng.fill_bytes(&mut random);
        Bid { bidder, sealed: seal(&key, &bidder, 1_000 + i as u128, &random).unwrap() }
    };
    let bids = (0..MAX_BIDS).map(bid).collect();
    let lot = Lot { seller: [1; 32], title: "A lamp".into(), reserve: 1_000, length: 600_000 };
    let auction = Auction { lot, secret: [2; 32], stage: auction::Stage::Opening { key }, bids };
    let auctions = Auctions { wardens: [3; 32], auctions: vec![auction], reading: None };
    (auctions, Command::Settle { number: 0, secret: secret.to_bytes() })
}

fn vectors(n: u16, t: u16) -> Vectors {
    let rng = &mut ChaCha20Rng::seed_from_u64(1);
    let params = Params::new(n, t).unwrap();
    let keys: Vec<_> = params.seats().map(|_| EncryptionSecret::random(rng)).collect();
    let recipients = Recipients::new(params, keys.iter().map(EncryptionSecret::public).collect()).unwrap();
    let round = Round::new(scope(Operation::Dkg), vec![SECRET], recipients).unwrap();
    let deals: Vec<_> = params.seats().map(|seat| dkg::deal(&round, seat, rng).unwrap()).collect();
    let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
    let publics = dkg::public_packages(&round, &qualified).unwrap();
    let shares: Vec<_> = params
        .seats()
        .zip(&keys)
        .map(|(seat, key)| dkg::key_packages(&round, &qualified, &publics, seat, key, rng).unwrap().unwrap().remove(0))
        .collect();

    let recipient = EncryptionSecret::random(rng);
    let release = Release::new(scope(Operation::Release), SECRET, &publics[0], recipient.public()).unwrap();
    let contribution = release.contribute(&shares[0], rng).unwrap();
    let mut wrong = contribution;
    wrong.share = WireScalar(wrong.share.0 + wrong.share.0);
    let opening = release.open(&wrong, &recipient, rng).unwrap().err().expect("a wrong share");
    let base = EncryptionSecret::random(rng).public();
    let derivation = Derivation::new(scope(Operation::Derive), SECRET, &publics[0], base).unwrap();
    let encode = |part| borsh::to_vec(&part).unwrap();
    let parts = shares[..t.into()].iter().map(|share| encode(derivation.part(share, rng).unwrap())).collect();
    let leaf = |i: u16| {
        let mut warden = [0; 32];
        warden[..2].copy_from_slice(&i.to_le_bytes());
        Some(pool::Leaf { warden, stake: 1_000 + u128::from(i) })
    };
    let pool = Pool::new((0..1000).map(leaf).collect());
    let draw = draw::prove(&pool, &BEACON, n.into()).unwrap();
    let (records, challenges) = anchored(params, rng);
    for (name, challenge) in &challenges {
        eprintln!("{t} of {n}, challenge: {name}: {} bytes", challenge.len());
    }
    let (auctions, settle) = auctions(rng);
    Vectors {
        public: publics[0].serialize().unwrap(),
        recipient: recipient.public(),
        contribution: borsh::to_vec(&contribution).unwrap(),
        wrong: borsh::to_vec(&wrong).unwrap(),
        opening: borsh::to_vec(&opening).unwrap(),
        base,
        eighth: (base.element() * Scalar::from(8u8).invert()).compress().to_bytes(),
        parts,
        seats: n,
        pool: pool.prove(&[]).unwrap().0,
        draw: borsh::to_vec(&draw).unwrap(),
        records,
        challenges,
        auctions: borsh::to_vec(&auctions).unwrap(),
        settle: borsh::to_vec(&settle).unwrap(),
    }
}

fn run(n: u16, t: u16) -> Vec<(String, u64)> {
    let input = borsh::to_vec(&vectors(n, t)).unwrap();
    let env = ExecutorEnv::builder().write(&input).unwrap().build().unwrap();
    default_executor().execute(env, CYCLES_ELF).unwrap().journal.decode().unwrap()
}

fn main() {
    println!("| Check | 11 of 16 | 22 of 32 |\n| --- | ---: | ---: |");
    for ((name, small), (_, large)) in run(16, 11).into_iter().zip(run(32, 22)) {
        println!("| {name} | {small} | {large} |");
    }
}
