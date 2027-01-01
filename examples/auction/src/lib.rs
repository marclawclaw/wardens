//! The auction's side of Logos Core: what its app calls. The rules are in the `auction` crate, which the program on LEZ
//! runs as well, so a command that it would refuse is refused here first.
//!
//! Everything here can be tested without Logos Core. What cannot is in `glue`.
#[cfg(feature = "logos_module")]
mod glue;

use auction::{Auction, Stage, EVERYONE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use wardens_core::AccountId;
use wardens_node::Result;
use wardens_threshold::release::{open_right_shares, Contribution};
use wardens_threshold::{EncryptionSecret, Point, Scope, SecretId};

/// A program's account for a seed, as LEZ v0.4 derives it.
pub fn derive(program: &AccountId, seed: &[u8; 32]) -> AccountId {
    let hash = Sha256::new().chain_update(b"/LEE/v0.2/AccountId/PDA/\0\0\0\0\0\0\0\0");
    hash.chain_update(program).chain_update(seed).finalize().into()
}

/// What the module is set to, in hex.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The auction program.
    pub program: String,
    /// The account of the open LEZ wallet that sells, bids and pays.
    pub account: String,
}

pub fn bytes32(hex: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex.trim()).ok().and_then(|bytes| bytes.try_into().ok());
    bytes.ok_or_else(|| format!("{hex:?} is not 32 bytes in hex"))
}

impl Config {
    pub fn parse(json: &str) -> Result<Self> {
        let config: Self = serde_json::from_str(json).map_err(|error| format!("not a configuration: {error}"))?;
        Ok(Self { program: hex::encode(bytes32(&config.program)?), account: hex::encode(bytes32(&config.account)?) })
    }

    pub fn program(&self) -> AccountId {
        bytes32(&self.program).expect("checked when it was parsed")
    }

    pub fn account(&self) -> AccountId {
        bytes32(&self.account).expect("checked when it was parsed")
    }
}

pub fn amount(text: &str) -> Result<u128> {
    text.trim().parse().map_err(|_| format!("{text:?} is not an amount"))
}

/// What the wardens have done for an auction, as far as its stage leaves that open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    /// Nothing that changes what can be done next.
    Waiting,
    Made,
    /// They gave it up.
    Lost,
    /// Shares of it that they have released, and how many it takes.
    Shares {
        given: usize,
        needed: usize,
    },
}

/// An auction as the app shows it.
pub fn shown(number: usize, auction: &Auction, key: Key, account: &AccountId, now: u64) -> Value {
    let none = (Vec::new(), None);
    let (stage, closes, (amounts, winner)) = match (&auction.stage, key) {
        (Stage::Making, Key::Made) => ("ready", None, none),
        (Stage::Making, Key::Lost) => ("lost", None, none),
        (Stage::Making, _) => ("making", None, none),
        (Stage::Bidding { closes, .. }, _) => (if now < *closes { "bidding" } else { "ended" }, Some(*closes), none),
        (Stage::Opening { .. }, Key::Shares { given, needed }) if given >= needed => ("openable", None, none),
        (Stage::Opening { .. }, _) => ("opening", None, none),
        (Stage::Over { amounts, winner }, _) => ("over", None, (amounts.clone(), *winner)),
    };
    let bids = auction.bids.iter().enumerate().map(|(at, bid)| {
        let sealed = borsh::to_vec(&bid.sealed).expect("writing to memory");
        json!({
            "bidder": hex::encode(bid.bidder),
            "sealed": hex::encode(sealed),
            "amount": amounts.get(at).copied().flatten().map(|amount| amount.to_string()),
            "mine": bid.bidder == *account,
        })
    });
    json!({
        "number": number,
        "title": auction.lot.title,
        "seller": hex::encode(auction.lot.seller),
        "reserve": auction.lot.reserve.to_string(),
        "length": auction.lot.length,
        "secret": hex::encode(auction.secret),
        "stage": stage,
        "closes": closes,
        "shares": match key {
            Key::Shares { given, needed } => json!({ "given": given, "needed": needed }),
            _ => Value::Null,
        },
        "bids": bids.collect::<Vec<_>>(),
        "winner": winner,
    })
}

/// Sets of shares tried before giving up.
const MAX_TRIES: usize = 5_000;

/// Puts an auction's secret together from a release to [`EVERYONE`]. A warden can give a wrong share, and only its cohort
/// can tell which one that is, so this tries sets of `needed` shares until one gives the secret of `key`.
pub fn open_release(
    scope: &Scope,
    id: &SecretId,
    key: &Point,
    needed: usize,
    shares: &[Contribution],
) -> Option<[u8; 32]> {
    let everyone = EncryptionSecret::from_bytes(EVERYONE).expect("a scalar");
    // The positions of a set, which goes through all sets in order.
    let mut set: Vec<usize> = (0..needed).collect();
    if needed == 0 || shares.len() < needed {
        return None;
    }
    for _ in 0..MAX_TRIES {
        let some: Vec<_> = set.iter().map(|at| shares[*at]).collect();
        if let Ok(Some(secret)) = open_right_shares(scope, id, key, needed, &some, &everyone) {
            return Some(secret.to_bytes());
        }
        let at = (0..needed).rev().find(|at| set[*at] < shares.len() - needed + at)?;
        set[at] += 1;
        for next in at + 1..needed {
            set[next] = set[next - 1] + 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use auction::{Bid, Lot, Sealed};
    use rand::rngs::OsRng;
    use wardens_threshold::release::Release;
    use wardens_threshold::{dkg, Operation, Params, Recipients, Round};

    use super::*;

    #[test]
    fn anyone_opens_a_release_despite_a_wrong_share() {
        let (params, id) = (Params::new(4, 2).unwrap(), [6; 32]);
        let keys: Vec<_> = params.seats().map(|_| EncryptionSecret::random(&mut OsRng)).collect();
        let recipients = Recipients::new(params, keys.iter().map(EncryptionSecret::public).collect()).unwrap();
        let scope = |operation| Scope { operation, cohort: [7; 32], run: 0 };
        let round = Round::new(scope(Operation::Dkg), vec![id], recipients).unwrap();
        let deals: Vec<_> = params.seats().map(|seat| dkg::deal(&round, seat, &mut OsRng).unwrap()).collect();
        let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
        let publics = dkg::public_packages(&round, &qualified).unwrap();
        let everyone = EncryptionSecret::from_bytes(EVERYONE).unwrap().public();
        let release = Release::new(scope(Operation::Release), id, &publics[0], everyone).unwrap();
        let give = |(seat, key)| {
            let shares = dkg::key_packages(&round, &qualified, &publics, seat, key, &mut OsRng).unwrap().unwrap();
            release.contribute(&shares[0], &mut OsRng).unwrap()
        };
        let mut given: Vec<_> = params.seats().zip(&keys).map(give).collect();
        let key = Point::from_bytes(publics[0].verifying_key().serialize().unwrap().try_into().unwrap()).unwrap();
        let open = |given: &[Contribution]| open_release(&scope(Operation::Release), &id, &key, 2, given);

        let secret = open(&given).unwrap();
        assert!(auction::secret_of(key.as_bytes(), &secret).is_some());
        given[0].share = given[1].share;
        assert_eq!(open(&given), Some(secret), "without the first seat");
        given[2].share = given[1].share;
        assert_eq!(open(&given), Some(secret), "with the second and the last");
        assert_eq!(open(&given[..3]), None, "one right share");
        assert_eq!(open(&given[..1]), None);
    }

    #[test]
    fn amounts_show_only_once_it_is_over() {
        let sealed = Sealed { ephemeral: [1; 32], amount: [2; 16], tag: [3; 16] };
        let lot = Lot { seller: [1; 32], title: "A lamp".into(), reserve: 5, length: 60_000 };
        let bids = [[2; 32], [3; 32]].map(|bidder| Bid { bidder, sealed }).to_vec();
        let mut auction = Auction { lot, secret: [4; 32], stage: Stage::Making, bids };
        let show = |auction: &Auction, key| shown(0, auction, key, &[3; 32], 1_000);
        for (key, stage) in [(Key::Waiting, "making"), (Key::Made, "ready"), (Key::Lost, "lost")] {
            assert_eq!(show(&auction, key)["stage"], stage);
        }
        for (closes, stage) in [(1_001, "bidding"), (1_000, "ended")] {
            auction.stage = Stage::Bidding { key: [0; 32], closes };
            let shown = show(&auction, Key::Waiting);
            assert_eq!((&shown["stage"], &shown["closes"]), (&json!(stage), &json!(closes)));
            assert_eq!(shown["bids"][1]["amount"], Value::Null);
            assert_eq!((&shown["bids"][0]["mine"], &shown["bids"][1]["mine"]), (&json!(false), &json!(true)));
        }
        auction.stage = Stage::Opening { key: [0; 32] };
        for (given, stage) in [(1, "opening"), (2, "openable")] {
            let shown = show(&auction, Key::Shares { given, needed: 2 });
            assert_eq!((&shown["stage"], &shown["shares"]["given"]), (&json!(stage), &json!(given)));
        }
        auction.stage = Stage::Over { amounts: vec![Some(u128::MAX), None], winner: Some(0) };
        let shown = show(&auction, Key::Waiting);
        assert_eq!((&shown["stage"], &shown["winner"]), (&json!("over"), &json!(0)));
        assert_eq!(shown["bids"][0]["amount"], u128::MAX.to_string());
        assert_eq!(shown["bids"][1]["amount"], Value::Null);
    }
}
