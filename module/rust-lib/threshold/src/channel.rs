//! Scalars encrypted to a seat or a recipient, and the evidence when one is wrong.
//!
//! A sender picks `k`, publishes `K = k·G`, and adds to each scalar a mask hashed from `D = k·R`, with `R` the
//! receiver's key. A receiver that finds a wrong scalar reveals `D = r·K` with a proof, and anyone decrypts it.
//!
//! Revealing `D` opens whatever else was encrypted to `R` under `K`. Were a sender free to copy another's `K`, it could
//! send garbage and have the complaint against it decrypt the other's share. So `K` comes with a proof that its sender
//! knows `k`, made for this run and this sender, and nobody complains about a message without one.
use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::hash::Hash;
use crate::proof::{Dleq, Schnorr};
use crate::{Point, Seat, SecretId, WireScalar};

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[borsh(use_discriminant = false)]
pub enum Operation {
    Dkg,
    Refresh,
    Reshare,
    RepairSplit,
    RepairSum,
    Handover,
    Release,
    Derive,
}

/// What a message is for. No message or proof is valid under another scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Scope {
    pub operation: Operation,
    /// The cohort whose seats send.
    pub cohort: [u8; 32],
    /// The run's number in the cohort. Each attempt takes a new one, so nothing carries over from an aborted run.
    pub run: u64,
}

impl Scope {
    pub(crate) fn hash(&self, domain: &str) -> Hash {
        Hash::new(domain).number(self.operation as u64).bytes(&self.cohort).number(self.run)
    }

    /// The context of what `sender` proves about `secret`.
    pub(crate) fn context(&self, sender: Seat, secret: &SecretId) -> [u8; 32] {
        self.hash("secret-context").number(sender.into()).bytes(secret).digest()
    }

    /// The context of what `sender` proves about the whole run.
    pub(crate) fn batch_context(&self, sender: Seat) -> [u8; 32] {
        self.hash("batch-context").number(sender.into()).digest()
    }
}

/// The private half of an encryption key: a seat's share key or a recipient key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncryptionSecret(pub(crate) Scalar);

impl EncryptionSecret {
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self(Scalar::random(rng))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Option<Self> {
        Option::from(Scalar::from_canonical_bytes(bytes)).filter(|scalar| *scalar != Scalar::ZERO).map(Self)
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }

    pub fn public(&self) -> Point {
        Point::base(&self.0)
    }
}

/// `K`, with the proof that its sender made it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Ephemeral {
    pub key: Point,
    pub proof: Schnorr,
}

impl Ephemeral {
    pub(crate) fn verify(&self, context: &[u8; 32]) -> bool {
        !self.key.is_identity() && self.proof.verify(context, &self.key)
    }
}

pub(crate) struct Sender {
    secret: Zeroizing<Scalar>,
    pub ephemeral: Ephemeral,
}

impl Sender {
    pub fn new<R: RngCore + CryptoRng>(context: &[u8; 32], rng: &mut R) -> Self {
        let secret = Zeroizing::new(Scalar::random(rng));
        let key = Point::base(&secret);
        let proof = Schnorr::prove(context, &secret, &key, rng);
        Self { secret, ephemeral: Ephemeral { key, proof } }
    }

    pub fn shared(&self, receiver: &Point) -> Point {
        Point::new(receiver.element() * *self.secret)
    }
}

/// One sender's encryption to one receiver. `context` is the one the sender's `K` is proven for.
pub(crate) struct Channel {
    pub context: [u8; 32],
    pub key: Point,
    pub receiver: Point,
    /// The receiver's seat, or the sender's own when the receiver has none.
    pub seat: Seat,
}

impl Channel {
    fn mask(&self, secret: &SecretId, shared: &Point) -> Zeroizing<Scalar> {
        Zeroizing::new(
            Hash::new("mask")
                .bytes(&self.context)
                .point(&self.key)
                .point(&self.receiver)
                .number(self.seat.into())
                .bytes(secret)
                .point(shared)
                .scalar(),
        )
    }

    pub fn seal(&self, secret: &SecretId, shared: &Point, scalar: &Scalar) -> WireScalar {
        WireScalar(scalar + *self.mask(secret, shared))
    }

    pub fn unseal(&self, secret: &SecretId, shared: &Point, sealed: &WireScalar) -> Zeroizing<Scalar> {
        Zeroizing::new(sealed.0 - *self.mask(secret, shared))
    }

    /// `D`, as the receiver computes it.
    pub fn receive(&self, secret: &EncryptionSecret) -> Point {
        Point::new(self.key.element() * secret.0)
    }

    fn opening_context(&self) -> [u8; 32] {
        Hash::new("opening").bytes(&self.context).number(self.seat.into()).digest()
    }

    pub fn open<R: RngCore + CryptoRng>(&self, secret: &EncryptionSecret, rng: &mut R) -> Opening {
        let shared = self.receive(secret);
        let proof = Dleq::prove(&self.opening_context(), &secret.0, &self.receiver, &self.key, &shared, rng);
        Opening { shared, proof }
    }

    /// Decrypts with a revealed `D` and compares with the scalar's public counterpart. `None` if `D` is not proven.
    pub fn matches(&self, opening: &Opening, secret: &SecretId, sealed: &WireScalar, expected: &Point) -> Option<bool> {
        let proven = opening.proof.verify(&self.opening_context(), &self.receiver, &self.key, &opening.shared);
        proven.then(|| Point::base(&self.unseal(secret, &opening.shared, sealed)) == *expected)
    }
}

/// The evidence of a complaint: `D`, proven against the receiver's key, so only the receiver can make it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Opening {
    pub shared: Point,
    pub proof: Dleq,
}
