//! The pool: every warden's stake, in a Merkle tree whose nodes also carry the sum of the stakes below them.
//!
//! The leaves lie end to end on a line as long as the total stake, so a proof of a leaf also shows which interval of
//! the line is its own. A draw picks points on the line.
//!
//! A node's hash covers both children's sums, not their total. With only the total, whoever builds the tree could move
//! stake between siblings from one proof to the next.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};

use crate::hash::hash;
use crate::AccountId;

/// The tree has `2^DEPTH` slots for wardens.
pub const DEPTH: usize = 16;

/// A slot: a warden and the stake it is drawn by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Leaf {
    pub warden: AccountId,
    pub stake: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Node {
    pub hash: [u8; 32],
    pub stake: u128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The proof does not lead to the root.
    WrongProof,
    /// The stakes add up to more than the line can hold.
    Overflow,
}

impl Node {
    fn leaf(slot: Option<&Leaf>) -> Self {
        match slot {
            None => Node { hash: hash("pool-empty", &[]), stake: 0 },
            Some(leaf) => {
                Node { hash: hash("pool-leaf", &[&leaf.warden, &leaf.stake.to_le_bytes()]), stake: leaf.stake }
            }
        }
    }

    fn parent(left: &Node, right: &Node) -> Result<Self, Error> {
        let fields: [&[u8]; 4] = [&left.hash, &left.stake.to_le_bytes(), &right.hash, &right.stake.to_le_bytes()];
        let stake = left.stake.checked_add(right.stake).ok_or(Error::Overflow)?;
        Ok(Node { hash: hash("pool-node", &fields), stake })
    }

    /// The root of a pool without wardens.
    pub fn empty() -> Self {
        (0..DEPTH).fold(Node::leaf(None), |node, _| Node::parent(&node, &node).expect("no stake"))
    }
}

/// What a slot holds, with the sibling of each node from it up to the root.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Proof {
    pub slot: u16,
    pub leaf: Option<Leaf>,
    pub siblings: Vec<Node>,
}

/// A proven warden and its part of the line: from `start`, `stake` long.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interval {
    pub warden: AccountId,
    pub start: u128,
    pub stake: u128,
}

impl Interval {
    pub fn contains(&self, point: u128) -> bool {
        point.checked_sub(self.start).is_some_and(|offset| offset < self.stake)
    }
}

impl Proof {
    /// The root with `leaf` in this slot, and the stake to the slot's left.
    fn climb(&self, leaf: Option<&Leaf>) -> Result<(Node, u128), Error> {
        if self.siblings.len() != DEPTH {
            return Err(Error::WrongProof);
        }
        let mut node = Node::leaf(leaf);
        let mut start = 0u128;
        for (level, sibling) in self.siblings.iter().enumerate() {
            node = if self.slot >> level & 1 == 1 {
                start = start.checked_add(sibling.stake).ok_or(Error::Overflow)?;
                Node::parent(sibling, &node)?
            } else {
                Node::parent(&node, sibling)?
            };
        }
        Ok((node, start))
    }

    /// The interval of the slot's warden, or `None` if the slot is empty.
    pub fn verify(&self, root: &Node) -> Result<Option<Interval>, Error> {
        let (found, start) = self.climb(self.leaf.as_ref())?;
        if found != *root {
            return Err(Error::WrongProof);
        }
        Ok(self.leaf.map(|leaf| Interval { warden: leaf.warden, start, stake: leaf.stake }))
    }

    /// The root once the slot holds `leaf` instead.
    pub fn replace(&self, root: &Node, leaf: Option<Leaf>) -> Result<Node, Error> {
        self.verify(root)?;
        Ok(self.climb(leaf.as_ref())?.0)
    }
}

/// The whole tree, as clients keep it to make proofs.
#[derive(Clone, Debug, Default)]
pub struct Pool {
    slots: Vec<Option<Leaf>>,
}

impl Pool {
    /// Slots beyond the ones given are empty. At most `2^DEPTH`.
    pub fn new(slots: Vec<Option<Leaf>>) -> Self {
        assert!(slots.len() <= 1 << DEPTH, "more wardens than slots");
        Self { slots }
    }

    /// The first empty slot.
    pub fn vacant(&self) -> Option<u16> {
        u16::try_from(self.slots.iter().position(Option::is_none).unwrap_or(self.slots.len())).ok()
    }

    pub fn wardens(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Whether it has a warden that is none of `these`.
    pub fn has_other(&self, these: &[AccountId]) -> bool {
        self.slots.iter().flatten().any(|leaf| !these.contains(&leaf.warden))
    }

    pub fn set(&mut self, slot: u16, leaf: Option<Leaf>) {
        let slot = usize::from(slot);
        if slot >= self.slots.len() {
            self.slots.resize(slot + 1, None);
        }
        self.slots[slot] = leaf;
    }

    /// The root, and a proof for each of `slots`.
    pub fn prove(&self, slots: &[u16]) -> Result<(Node, Vec<Proof>), Error> {
        let mut proofs: Vec<_> = slots
            .iter()
            .map(|&slot| Proof {
                slot,
                leaf: self.slots.get(usize::from(slot)).copied().flatten(),
                siblings: Vec::with_capacity(DEPTH),
            })
            .collect();
        let mut level: Vec<_> = self.slots.iter().map(|slot| Node::leaf(slot.as_ref())).collect();
        let mut empty = Node::leaf(None);
        for depth in 0..DEPTH {
            for proof in &mut proofs {
                let sibling = usize::from(proof.slot >> depth) ^ 1;
                proof.siblings.push(level.get(sibling).copied().unwrap_or(empty));
            }
            level = level
                .chunks(2)
                .map(|pair| Node::parent(&pair[0], pair.get(1).unwrap_or(&empty)))
                .collect::<Result<_, _>>()?;
            empty = Node::parent(&empty, &empty)?;
        }
        Ok((level.first().copied().unwrap_or(empty), proofs))
    }

    /// The slot whose interval holds `point`.
    pub fn find(&self, point: u128) -> Option<u16> {
        let mut start = 0u128;
        for (slot, leaf) in self.slots.iter().enumerate() {
            let stake = leaf.map_or(0, |leaf| leaf.stake);
            if point - start < stake {
                return u16::try_from(slot).ok();
            }
            start = start.checked_add(stake)?;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::prelude::v1::*;
    use std::vec;

    use rand::{Rng, SeedableRng};
    use rand_chacha::ChaCha20Rng;

    use super::*;

    fn pool(rng: &mut ChaCha20Rng, size: usize) -> Pool {
        let slot = |_| rng.gen_bool(0.9).then(|| Leaf { warden: rng.gen(), stake: rng.gen_range(0..1000) });
        Pool::new((0..size).map(slot).collect())
    }

    #[test]
    fn intervals_cover_the_line_without_overlap() {
        let rng = &mut ChaCha20Rng::seed_from_u64(1);
        for size in [0, 1, 2, 3, 7, 64, 100] {
            let pool = pool(rng, size);
            let slots: Vec<u16> = (0..size as u16 + 2).collect();
            let (root, proofs) = pool.prove(&slots).unwrap();
            let mut end = 0;
            for interval in proofs.iter().filter_map(|proof| proof.verify(&root).unwrap()) {
                assert_eq!(interval.start, end);
                end += interval.stake;
            }
            assert_eq!(end, root.stake);
            for point in (0..root.stake).step_by(37) {
                let slot = pool.find(point).unwrap();
                assert!(proofs[usize::from(slot)].verify(&root).unwrap().unwrap().contains(point));
            }
            assert_eq!(pool.find(root.stake), None);
        }
        assert_eq!(Pool::default().prove(&[]).unwrap().0, Node::empty());
    }

    #[test]
    fn replacing_a_slot_gives_the_new_pools_root() {
        let rng = &mut ChaCha20Rng::seed_from_u64(2);
        let mut pool = pool(rng, 50);
        let (mut root, _) = pool.prove(&[]).unwrap();
        for _ in 0..50 {
            let slot = rng.gen_range(0..50u16);
            let leaf = rng.gen_bool(0.7).then(|| Leaf { warden: rng.gen(), stake: rng.gen_range(0..1000) });
            let proof = pool.prove(&[slot]).unwrap().1.remove(0);
            let updated = proof.replace(&root, leaf).unwrap();
            pool.slots[usize::from(slot)] = leaf;
            assert_eq!(pool.prove(&[]).unwrap().0, updated);
            assert_eq!(proof.replace(&updated, leaf).is_ok(), updated == root);
            root = updated;
        }
    }

    #[test]
    fn altered_proofs_fail() {
        let rng = &mut ChaCha20Rng::seed_from_u64(3);
        let pool = Pool::new((1..=8).map(|i| Some(Leaf { warden: [i; 32], stake: 10 * u128::from(i) })).collect());
        let (root, proofs) = pool.prove(&[5]).unwrap();
        let good = &proofs[0];
        assert!(good.verify(&root).is_ok());
        let mut bad = vec![good.clone(); 6];
        bad[0].slot ^= 1 << rng.gen_range(0..DEPTH);
        bad[1].leaf.as_mut().unwrap().stake += 1;
        bad[2].leaf.as_mut().unwrap().warden = [9; 32];
        bad[3].leaf = None;
        bad[4].siblings.pop();
        // Stake moved from the sibling to the leaf: the total is right, the split is not.
        bad[5].leaf.as_mut().unwrap().stake += 1;
        bad[5].siblings[0].stake -= 1;
        for proof in bad {
            assert_eq!(proof.verify(&root), Err(Error::WrongProof));
        }
        let mut overflow = good.clone();
        overflow.siblings[DEPTH - 1].stake = u128::MAX;
        assert_eq!(overflow.verify(&root), Err(Error::Overflow));
    }
}
