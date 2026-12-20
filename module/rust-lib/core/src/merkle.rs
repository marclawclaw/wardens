//! Merkle trees over a known number of leaves.
use alloc::vec::Vec;

use crate::hash::hash;

fn leaf(contents: &[u8]) -> [u8; 32] {
    hash("merkle-leaf", &[contents])
}

fn parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    hash("merkle-node", &[left, right])
}

/// What stands in for leaves past the last.
const NONE: [u8; 32] = [0; 32];

fn levels(leaves: &[Vec<u8>]) -> Vec<Vec<[u8; 32]>> {
    let mut level: Vec<_> = leaves.iter().map(|contents| leaf(contents)).collect();
    level.resize(leaves.len().next_power_of_two(), NONE);
    let mut levels = alloc::vec![level];
    while let Some(level) = levels.last().filter(|level| level.len() > 1) {
        let above = level.chunks(2).map(|pair| parent(&pair[0], &pair[1])).collect();
        levels.push(above);
    }
    levels
}

pub fn root(leaves: &[Vec<u8>]) -> [u8; 32] {
    levels(leaves).last().expect("at least one level")[0]
}

/// The siblings from the leaf at `index` up to the root.
pub fn prove(leaves: &[Vec<u8>], index: usize) -> Vec<[u8; 32]> {
    let levels = levels(leaves);
    let below_root = &levels[..levels.len() - 1];
    below_root.iter().enumerate().map(|(depth, level)| level[index >> depth ^ 1]).collect()
}

/// Whether `contents` is at `index` in the tree of `count` leaves with this root.
pub fn verify(root: &[u8; 32], count: usize, index: usize, contents: &[u8], proof: &[[u8; 32]]) -> bool {
    if index >= count || proof.len() != count.next_power_of_two().trailing_zeros() as usize {
        return false;
    }
    let climbed = proof.iter().enumerate().fold(leaf(contents), |node, (depth, sibling)| {
        if index >> depth & 1 == 1 {
            parent(sibling, &node)
        } else {
            parent(&node, sibling)
        }
    });
    climbed == *root
}

#[cfg(test)]
mod tests {
    use std::prelude::v1::*;
    use std::vec;

    use super::*;

    #[test]
    fn a_proof_shows_one_leaf_at_one_place() {
        for count in [1usize, 2, 3, 8, 13] {
            let leaves: Vec<_> = (0..count).map(|i| vec![i as u8; i]).collect();
            let root = root(&leaves);
            for index in 0..count {
                let proof = prove(&leaves, index);
                for other in 0..count + 2 {
                    assert_eq!(verify(&root, count, other, &leaves[index], &proof), other == index);
                }
                assert!(!verify(&root, count, index, b"other", &proof));
                assert!(!verify(&[1; 32], count, index, &leaves[index], &proof));
                assert!(!verify(&root, count * 2, index, &leaves[index], &proof));
            }
        }
    }
}
