//! The transcript of a run, laid out so that anything wrong in it can be shown on LEZ from a few pieces.
//!
//! The anchor holds the root of these leaves, for `q` dealers and `K` secrets:
//!
//! 1. `q` [`Header`]s, in the dealers' order;
//! 2. `K·q` [`Dealt`]s, secret by secret: each dealer's commitments, proof, a digest of the encrypted
//!    shares, and signature;
//! 3. `K` sums: for each secret, the `t` sums over the dealers of their commitments.
//!
//! A second tree holds every seat's public share `Y_i` of every secret, by itself because a refresh replaces it.
//!
//! The encrypted shares are not part of it. A warden keeps the transcript for as long as anyone may ask about the secret,
//! and after a refresh it must not have its old shares in any form that its key opens.
//!
//! The sums are redundant, and are what keeps evidence small. Checking a `Y_i` straight from the dealers' commitments
//! takes all `q·t` of them, some 700 points for a large cohort, which no transaction can decode. With the sums, either
//! one sum is wrong, which `q` points show, or `Y_i` does not follow from the sums, which `t` points show.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use rand_core::{CryptoRng, RngCore};
use wardens_threshold::{
    evidence, publics, share_key, Deal, EncryptionSecret, Params, Point, PublicKeyPackage, Qualified, Schnorr, Scope,
    Seat, SecretId, WireScalar,
};

use crate::hash::hash;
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
    /// In a DKG, that the dealer knows its constant term. In a reshare that term is not its choice.
    pub proof: Option<Schnorr>,
    /// The digest of the encrypted shares, from [`sealed`].
    pub sealed: Bytes32,
    /// By the dealer's share key, of [`signed`]. Without it the wardens that accept a transcript could alter what a dealer
    /// encrypted, and have it blamed.
    pub signature: Schnorr,
}

/// The digest of the shares that a dealer encrypted for one secret, by seat.
pub fn sealed(shares: &[WireScalar]) -> Bytes32 {
    hash("sealed", &[&encode(&shares)])
}

/// What a dealer signs of a deal. `key` is its ephemeral key.
pub fn signed(scope: &Scope, dealer: Seat, secret: &SecretId, key: &Bytes32, dealt: &Dealt) -> Bytes32 {
    let dealt = (&dealt.commitments, &dealt.proof, &dealt.sealed);
    hash("dealt", &[&encode(scope), &dealer.to_le_bytes(), secret, key, &encode(&dealt)])
}

/// A dealer's message: its deal, signed secret by secret. A dealer makes one in each run and never another.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SignedDeal {
    pub deal: Deal,
    pub signatures: Vec<Schnorr>,
}

/// What a transcript has of one dealer: all of its signed deal but the encrypted shares. The whole transcript follows from
/// its dealers' rows.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Row {
    pub header: Header,
    /// By the secret's position.
    pub dealt: Vec<Dealt>,
}

/// The deal's part about one secret, as the transcript has it.
fn dealt(deal: &Deal, secret: usize, signature: Schnorr) -> Option<Dealt> {
    let dealt = deal.secrets.get(secret)?;
    let commitments = dealt.commitments.iter().map(|point| *point.as_bytes()).collect();
    Some(Dealt { commitments, proof: dealt.proof, sealed: sealed(&dealt.shares), signature })
}

impl SignedDeal {
    /// `key` is the dealer's share key. `None` if the deal is not of these secrets.
    pub fn new<R: RngCore + CryptoRng>(
        scope: &Scope,
        secrets: &[SecretId],
        deal: Deal,
        key: &EncryptionSecret,
        rng: &mut R,
    ) -> Option<Self> {
        let unsigned = share_key::sign(&[0; 32], key, rng);
        let mut sign = |(item, secret)| {
            let dealt = dealt(&deal, item, unsigned)?;
            let message = signed(scope, deal.dealer, secret, deal.ephemeral.key.as_bytes(), &dealt);
            Some(share_key::sign(&message, key, rng))
        };
        let signatures = secrets.iter().enumerate().map(&mut sign).collect::<Option<_>>()?;
        Some(Self { deal, signatures })
    }

    /// `None` if it does not have a signature for each secret.
    pub fn row(&self) -> Option<Row> {
        let Deal { dealer, ephemeral, secrets } = &self.deal;
        if self.signatures.len() != secrets.len() {
            return None;
        }
        let header = Header { dealer: *dealer, key: *ephemeral.key.as_bytes(), proof: ephemeral.proof };
        let dealt = self.signatures.iter().enumerate().map(|(item, signature)| dealt(&self.deal, item, *signature));
        Some(Row { header, dealt: dealt.collect::<Option<_>>()? })
    }

    /// Whether the dealer, whose share key is `key`, signed all of it. A warden drops a deal that is not.
    pub fn holds(&self, scope: &Scope, secrets: &[SecretId], key: &Point) -> bool {
        self.signatures.len() == secrets.len()
            && self.deal.secrets.len() == secrets.len()
            && secrets.iter().zip(&self.signatures).enumerate().all(|(item, (secret, signature))| {
                dealt(&self.deal, item, *signature).is_some_and(|dealt| {
                    let ephemeral = self.deal.ephemeral.key.as_bytes();
                    let message = signed(scope, self.deal.dealer, secret, ephemeral, &dealt);
                    share_key::signature_holds(&message, key, signature)
                })
            })
    }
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
    /// Of a run whose deals qualified, for `secrets` secrets. `signed` are the dealers' messages, in any order. `None` if
    /// one of a qualified dealer is missing.
    pub fn new(params: Params, secrets: usize, qualified: &Qualified, signed: &[SignedDeal]) -> Option<Self> {
        let mut rows = Vec::new();
        let mut commitments = Vec::new();
        for deal in qualified.deals() {
            rows.push(signed.iter().find(|signed| signed.deal == *deal)?.row()?);
            commitments.push(deal.secrets.iter().map(|dealt| dealt.commitments.clone()).collect());
        }
        Self::build(params, secrets, &rows, &commitments)
    }

    /// From its dealers' rows, in the dealers' order. `None` if they do not have as many parts as they should, or name
    /// points that are none. Nothing else about them is checked: see [`crate::anchor::find_fault`].
    pub fn from_rows(params: Params, secrets: usize, rows: &[Row]) -> Option<Self> {
        let points = |dealt: &Dealt| dealt.commitments.iter().map(|bytes| Point::from_bytes(*bytes)).collect();
        let row = |row: &Row| row.dealt.iter().map(points).collect::<Option<Vec<Vec<Point>>>>();
        Self::build(params, secrets, rows, &rows.iter().map(row).collect::<Option<Vec<_>>>()?)
    }

    /// `commitments` are those of the rows: by row, secret and degree.
    fn build(params: Params, secrets: usize, rows: &[Row], commitments: &[Vec<Vec<Point>>]) -> Option<Self> {
        let shaped = |row: &Vec<Vec<Point>>| row.len() == secrets && row.iter().all(|dealt| dealt.len() == params.t());
        if !commitments.iter().all(shaped) {
            return None;
        }
        let mut pieces: Vec<_> = rows.iter().map(|row| encode(&row.header)).collect();
        let (mut sums, mut keys, mut shares) = (Vec::new(), Vec::new(), Vec::new());
        for secret in 0..secrets {
            pieces.extend(rows.iter().map(|row| encode(&row.dealt[secret])));
            let sum = |k: usize| evidence::sum(commitments.iter().map(|row| &row[secret][k]));
            let sum: Vec<Point> = (0..params.t()).map(sum).collect();
            keys.push(*sum[0].as_bytes());
            shares.extend(params.seats().map(|seat| evidence::evaluate_at(&sum, seat).as_bytes().to_vec()));
            sums.push(encode(&sum));
        }
        pieces.extend(sums);
        Some(Self { params, dealers: rows.iter().map(|row| row.header.dealer).collect(), keys, pieces, shares })
    }

    /// Everyone's public shares of one of its secrets, as the engine takes them. `None` if there is none such.
    pub fn publics(&self, secret: usize) -> Option<PublicKeyPackage> {
        let n = self.params.n();
        let shares = self.shares.get(secret * n..(secret + 1) * n)?.iter();
        let shares = shares.map(|share| Point::from_bytes(share[..].try_into().ok()?)).collect::<Option<Vec<_>>>()?;
        publics(&Point::from_bytes(*self.keys.get(secret)?)?, &shares, &self.params).ok()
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
