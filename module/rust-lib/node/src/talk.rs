//! What wardens say to each other in Logos Chat.
//!
//! Nothing here is secret: shares are encrypted to the seats they are for, and everything else ends up in the transcript
//! that anyone may see. And nothing is taken on trust but who said it.
use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use borsh::{BorshDeserialize, BorshSerialize};
use wardens_core::transcript::{Row, SignedDeal};
use wardens_threshold::{Complaint, Seat};

use crate::{sha256, Address, Chat, Result};

/// A deal by its dealer and its hash.
pub type DealId = (Seat, [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Talk {
    pub cohort: u64,
    pub about: About,
}

#[allow(clippy::large_enum_variant)] // Handled one at a time.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum About {
    /// The sender is here.
    Here,
    /// The sender is in none of the cohort's groups, and wants to be let in. Not sent to a group.
    LetMeIn,
    /// The sender has no shares of a batch that the cohort made, and wants its deals. Not sent to a group.
    Lost { run: u64 },
    /// One of them. Not sent to a group either.
    Kept { run: u64, deal: SignedDeal },
    /// Something about a run.
    Run { run: u64, said: Said },
    /// The sender wants the rows of a run of cohort `of`, to check a move of its secrets. Not sent to a group.
    Ask { of: u64, run: u64 },
    /// One of them. Not sent to a group either.
    Row { of: u64, run: u64, row: Row },
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Said {
    Deal(SignedDeal),
    /// The sender has checked the deals it got, and this is what it finds wrong.
    Verdict(Vec<Complaint>),
    /// The sender accepts the anchor that these deals make, and others should too.
    Accept(Vec<DealId>),
    /// The sender lacks these deals.
    Want(Vec<DealId>),
}

pub fn deal_id(deal: &SignedDeal) -> DealId {
    (deal.deal.dealer, sha256(&[b"deal", &borsh::to_vec(deal).expect("writing to memory")]))
}

const PREFIX: &str = "wardens1:";
/// Bytes of a message in one chat message. Logos Chat takes some 128 KiB, and base64 adds a third.
const PART: usize = 64 * 1024;
/// More than a deal of 64 secrets to 64 seats takes.
const MAX_PARTS: usize = 8;
/// Unfinished messages kept for each sender.
const MAX_UNFINISHED: usize = 4;

#[derive(BorshSerialize, BorshDeserialize)]
struct Frame {
    /// The whole message's hash.
    whole: [u8; 32],
    index: u8,
    count: u8,
    part: Vec<u8>,
}

/// A message as chat messages.
pub fn pack(talk: &Talk) -> Vec<String> {
    let bytes = borsh::to_vec(talk).expect("writing to memory");
    let whole = sha256(&[b"talk", &bytes]);
    let count = bytes.len().div_ceil(PART) as u8;
    let frame = |(index, part): (usize, &[u8])| {
        let frame = Frame { whole, index: index as u8, count, part: part.to_vec() };
        format!("{PREFIX}{}", STANDARD.encode(borsh::to_vec(&frame).expect("writing to memory")))
    };
    bytes.chunks(PART).enumerate().map(frame).collect()
}

/// Writes to one warden alone.
pub(crate) fn tell(chat: &dyn Chat, to: &Address, cohort: u64, about: About) -> Result<()> {
    pack(&Talk { cohort, about }).iter().try_for_each(|text| chat.tell(to, text))
}

/// Puts messages back together.
#[derive(Default)]
pub struct Assembly(BTreeMap<Address, Vec<Unfinished>>);

/// A message's hash, and the parts of it that came.
type Unfinished = ([u8; 32], Vec<Option<Vec<u8>>>);

impl Assembly {
    #[cfg(test)]
    pub fn senders(&self) -> usize {
        self.0.len()
    }

    /// Takes in a chat message. Returns the message it completes.
    pub fn take(&mut self, from: Address, text: &str) -> Option<Talk> {
        let frame = Frame::try_from_slice(&STANDARD.decode(text.strip_prefix(PREFIX)?).ok()?).ok()?;
        let (index, count) = (usize::from(frame.index), usize::from(frame.count));
        if index >= count || count > MAX_PARTS || frame.part.len() > PART {
            return None;
        }
        let own = self.0.entry(from).or_default();
        let place = own.iter().position(|(whole, parts)| *whole == frame.whole && parts.len() == count);
        let place = place.unwrap_or_else(|| {
            if own.len() == MAX_UNFINISHED {
                own.remove(0);
            }
            own.push((frame.whole, vec![None; count]));
            own.len() - 1
        });
        own[place].1[index] = Some(frame.part);
        if own[place].1.iter().any(Option::is_none) {
            return None;
        }
        let (whole, parts) = own.remove(place);
        let bytes = parts.into_iter().flatten().flatten().collect::<Vec<_>>();
        (sha256(&[b"talk", &bytes]) == whole).then(|| Talk::try_from_slice(&bytes).ok()).flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_messages_come_in_parts() {
        let long = Talk { cohort: 1, about: About::Run { run: 2, said: Said::Want(vec![(3, [7; 32]); 5000]) } };
        let short = Talk { cohort: 1, about: About::Here };
        let parts = pack(&long);
        assert_eq!(parts.len(), 3);
        assert!(parts.iter().all(|part| part.len() < 100_000));
        let (alice, bob) = ([1; 32], [2; 32]);
        let mut assembly = Assembly::default();
        // In any order, more than once, and mixed with others.
        assert_eq!(assembly.take(alice, &parts[2]), None);
        assert_eq!(assembly.take(alice, &parts[2]), None);
        assert_eq!(assembly.take(bob, &parts[0]), None);
        assert_eq!(assembly.take(bob, &parts[1]), None);
        assert_eq!(assembly.take(alice, &pack(&short)[0]), Some(short));
        assert_eq!(assembly.take(alice, &parts[0]), None);
        assert_eq!(assembly.take(alice, &parts[1]), Some(long));
        for nothing in ["", "hello", "wardens1:", "wardens1:%%%", "wardens1:AAAA"] {
            assert_eq!(assembly.take(alice, nothing), None);
        }
        // Parts that never become a message do not pile up.
        for i in 0..100 {
            let frame = Frame { whole: [i; 32], index: 0, count: 2, part: vec![0; PART] };
            let text = format!("{PREFIX}{}", STANDARD.encode(borsh::to_vec(&frame).unwrap()));
            assert_eq!(assembly.take(alice, &text), None);
        }
        assert_eq!(assembly.0[&alice].len(), MAX_UNFINISHED);
        // Nor does a message that is not what its parts say.
        let mut frame = Frame { whole: [0; 32], index: 0, count: 1, part: borsh::to_vec(&7u64).unwrap() };
        for (count, part) in [(1, 10), (200, 10), (1, PART + 1)] {
            (frame.count, frame.part) = (count, vec![0; part]);
            let text = format!("{PREFIX}{}", STANDARD.encode(borsh::to_vec(&frame).unwrap()));
            assert_eq!(assembly.take(bob, &text), None);
        }
    }
}
