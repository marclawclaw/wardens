//! Builds one secret's messages for each cohort size, and prints what each check costs the zkVM.
use curve25519_dalek::Scalar;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use risc0_zkvm::{default_executor, ExecutorEnv};
use wardens_core::{
    draw,
    pool::{Leaf, Pool},
};
use wardens_cycles_methods::CYCLES_ELF;
use wardens_threshold::derive::Derivation;
use wardens_threshold::release::Release;
use wardens_threshold::{dkg, EncryptionSecret, Operation, Params, Recipients, Round, WireScalar};

include!("../vectors.rs");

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
        Some(Leaf { warden, stake: 1_000 + u128::from(i) })
    };
    let pool = Pool::new((0..1000).map(leaf).collect());
    let draw = draw::prove(&pool, &BEACON, n.into()).unwrap();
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
