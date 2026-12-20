//! A DKG's transcript, laid out so that anything wrong in it can be shown on LEZ from a few pieces.
//!
//! The anchor holds the root of these leaves, for `q` dealers and `K` secrets:
//!
//! 1. `q` [`Header`]s, in the dealers' order;
//! 2. `K·q` [`Dealt`]s, secret by secret: each dealer's commitments, proof and encrypted shares;
//! 3. `K` sums: for each secret, the `t` sums over the dealers of their commitments.
//!
//! A second tree holds every seat's public share `Y_i` of every secret, by itself because a refresh replaces it.
//!
//! The sums are redundant, and are what keeps evidence small. Checking a `Y_i` straight from the dealers' commitments
//! takes all `q·t` of them, some 700 points for a large cohort, which no transaction can decode. With the sums, either
//! one sum is wrong, which `q` points show, or `Y_i` does not follow from the sums, which `t` points show.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{evidence, Params, Point, Qualified, Schnorr, Seat, WireScalar};

use crate::merkle;

/// A point as its bytes. Decoding a transcript does not check its points: a bad one is a fault of its own.
pub type Bytes32 = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Header {
    pub dealer: Seat,
    /// The dealer's ephemeral key `K` and the proof that it made it.
    pub key: Bytes32,
    pub proof: Schnorr,
}

/// What one dealer dealt for one secret.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Dealt {
    pub commitments: Vec<Bytes32>,
    pub proof: Schnorr,
    pub shares: Vec<WireScalar>,
}

/// What a cohort claims its DKG made. The wardens accept its digest.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Anchor {
    /// `QUAL`, in order.
    pub dealers: Vec<Seat>,
    /// `P` for each secret of the batch.
    pub keys: Vec<Bytes32>,
    pub transcript: Bytes32,
    /// The root of every seat's public shares.
    pub shares: Bytes32,
}

/// A leaf and its proof.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Piece {
    pub contents: Vec<u8>,
    pub proof: Vec<Bytes32>,
}

/// Where things are, given the anchor's counts.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub dealers: usize,
    pub secrets: usize,
    pub params: Params,
}

/// A leaf of the transcript.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Leaf {
    /// By the dealer's position in `QUAL`.
    Header(u16),
    /// By the secret's position in the batch, then the dealer's.
    Dealt(u16, u16),
    Sums(u16),
    /// By the secret's position, then the seat. In the tree of public shares.
    Share(u16, Seat),
}

impl Layout {
    pub fn new(anchor: &Anchor, params: Params) -> Self {
        Self { dealers: anchor.dealers.len(), secrets: anchor.keys.len(), params }
    }

    fn transcript_leaves(&self) -> usize {
        self.dealers + self.secrets * self.dealers + self.secrets
    }

    /// The leaf's position in its tree, if there is such a leaf.
    fn position(&self, leaf: Leaf) -> Option<usize> {
        let within = |index: u16, count: usize| Some(usize::from(index)).filter(|index| *index < count);
        Some(match leaf {
            Leaf::Header(dealer) => within(dealer, self.dealers)?,
            Leaf::Dealt(secret, dealer) => {
                self.dealers + within(secret, self.secrets)? * self.dealers + within(dealer, self.dealers)?
            }
            Leaf::Sums(secret) => self.dealers + self.secrets * self.dealers + within(secret, self.secrets)?,
            Leaf::Share(secret, seat) => {
                within(secret, self.secrets)? * self.params.n() + within(seat.checked_sub(1)?, self.params.n())?
            }
        })
    }

    /// Whether `piece` is this leaf of the anchored trees.
    pub fn holds(&self, anchor: &Anchor, leaf: Leaf, piece: &Piece) -> bool {
        let (root, count) = match leaf {
            Leaf::Share(..) => (&anchor.shares, self.secrets * self.params.n()),
            _ => (&anchor.transcript, self.transcript_leaves()),
        };
        let position = self.position(leaf);
        position.is_some_and(|position| merkle::verify(root, count, position, &piece.contents, &piece.proof))
    }

    pub fn leaves(&self) -> Vec<Leaf> {
        let (dealers, secrets) = (self.dealers as u16, self.secrets as u16);
        let mut leaves: Vec<_> = (0..dealers).map(Leaf::Header).collect();
        leaves.extend((0..secrets).flat_map(|secret| (0..dealers).map(move |dealer| Leaf::Dealt(secret, dealer))));
        leaves.extend((0..secrets).map(Leaf::Sums));
        leaves.extend((0..secrets).flat_map(|secret| self.params.seats().map(move |seat| Leaf::Share(secret, seat))));
        leaves
    }
}

/// A whole transcript, as wardens and auditors keep it.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Transcript {
    pub params: Params,
    pub dealers: Vec<Seat>,
    pub keys: Vec<Bytes32>,
    /// The leaves of each tree.
    pub pieces: Vec<Vec<u8>>,
    pub shares: Vec<Vec<u8>>,
}

fn encode<T: BorshSerialize>(value: &T) -> Vec<u8> {
    borsh::to_vec(value).expect("writing to memory")
}

impl Transcript {
    /// Of a run whose deals qualified, for `secrets` secrets. `None` if a deal is not a DKG's.
    pub fn new(params: Params, secrets: usize, qualified: &Qualified) -> Option<Self> {
        let deals = qualified.deals();
        let header = |deal: &wardens_threshold::Deal| {
            let (key, proof) = (*deal.ephemeral.key.as_bytes(), deal.ephemeral.proof);
            encode(&Header { dealer: deal.dealer, key, proof })
        };
        let mut pieces: Vec<_> = deals.iter().map(header).collect();
        let (mut sums, mut keys, mut shares) = (Vec::new(), Vec::new(), Vec::new());
        for secret in 0..secrets {
            let dealt = deals.iter().map(|deal| deal.secrets.get(secret)).collect::<Option<Vec<_>>>()?;
            for dealt in &dealt {
                let commitments = dealt.commitments.iter().map(|point| *point.as_bytes()).collect();
                pieces.push(encode(&Dealt { commitments, proof: dealt.proof?, shares: dealt.shares.clone() }));
            }
            let sum: Vec<Point> =
                (0..params.t()).map(|k| evidence::sum(dealt.iter().map(|dealt| &dealt.commitments[k]))).collect();
            keys.push(*sum[0].as_bytes());
            shares.extend(params.seats().map(|seat| evidence::evaluate_at(&sum, seat).as_bytes().to_vec()));
            sums.push(encode(&sum));
        }
        pieces.extend(sums);
        Some(Self { params, dealers: qualified.dealers(), keys, pieces, shares })
    }

    pub fn anchor(&self) -> Anchor {
        Anchor {
            dealers: self.dealers.clone(),
            keys: self.keys.clone(),
            transcript: merkle::root(&self.pieces),
            shares: merkle::root(&self.shares),
        }
    }

    pub fn layout(&self) -> Layout {
        Layout { dealers: self.dealers.len(), secrets: self.keys.len(), params: self.params }
    }

    pub fn piece(&self, leaf: Leaf) -> Option<Piece> {
        let position = self.layout().position(leaf)?;
        let leaves = if matches!(leaf, Leaf::Share(..)) { &self.shares } else { &self.pieces };
        Some(Piece { contents: leaves.get(position)?.clone(), proof: merkle::prove(leaves, position) })
    }
}
