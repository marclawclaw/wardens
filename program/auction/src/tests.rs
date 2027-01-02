use alloc::string::ToString;
use alloc::vec;

use super::*;

const PROGRAM: AccountId = [1; 32];
const SELLER: AccountId = [2; 32];
const ANN: AccountId = [3; 32];
const BOB: AccountId = [4; 32];
const START: u64 = 1_000_000;
const LENGTH: u64 = 600_000;

struct Market {
    auctions: Auctions,
    secret: Scalar,
    key: [u8; 32],
    sealed: u8,
}

use curve25519_dalek::{edwards::EdwardsPoint, Scalar};

fn lot(reserve: u128) -> Lot {
    Lot { seller: SELLER, title: "A lamp".to_string(), reserve, length: LENGTH }
}

fn call(now: u64) -> Call {
    Call { now, claims: vec![] }
}

impl Market {
    /// An auction whose key is being made.
    fn new(reserve: u128) -> Self {
        let secret = Scalar::from_bytes_mod_order([77; 32]);
        let key = EdwardsPoint::mul_base(&secret).compress().to_bytes();
        let mut market = Self { auctions: Auctions::new([9; 32]), secret, key, sealed: 0 };
        let open =
            Command::Open { lot: lot(reserve), payer: SELLER, capacities: [5; 32], secret: [6; 32], call: call(START) };
        market.run(open, SELLER).unwrap();
        market
    }

    /// One that takes bids.
    fn bidding(reserve: u128) -> Self {
        let mut market = Self::new(reserve);
        market.run(Command::Start { number: 0, now: START }, BOB).unwrap();
        let record = market.record();
        market.auctions.learn(PROGRAM, &record).unwrap();
        market
    }

    fn run(&mut self, command: Command, signer: AccountId) -> Result<Then, Refusal> {
        self.auctions.run(command, |account| *account == signer)
    }

    fn record(&self) -> Secret {
        let me = Caller::Program(PROGRAM);
        Secret {
            requester: me,
            raiser: me,
            actions: Actions::of(&[Action::Release]),
            payer: SELLER,
            recipient: [0; 32],
            value: VALUE,
            context: context(0),
            reservation: 0,
            state: State::Active { cohort: 0, run: 0, item: 0, key: self.key },
            drawn: None,
            last: None,
        }
    }

    fn seal(&mut self, bidder: AccountId, amount: u128) -> Sealed {
        self.sealed += 1;
        seal(&self.key, &bidder, amount, &[self.sealed; 64]).unwrap()
    }

    fn bid(&mut self, bidder: AccountId, amount: u128) {
        let sealed = self.seal(bidder, amount);
        self.run(Command::Bid { number: 0, bidder, sealed, now: START + 1 }, bidder).unwrap();
    }

    fn close(&mut self, now: u64) -> Result<Then, Refusal> {
        self.run(Command::Close { number: 0, payer: BOB, call: call(now) }, BOB)
    }

    /// Closes the auction and opens its bids.
    fn outcome(mut self) -> (Vec<Option<u128>>, Option<u32>) {
        self.close(START + LENGTH).unwrap();
        let secret = self.secret.to_bytes();
        self.run(Command::Settle { number: 0, secret }, BOB).unwrap();
        let Stage::Over { amounts, winner } = self.auctions.auctions.remove(0).stage else { panic!("not over") };
        (amounts, winner)
    }
}

#[test]
fn the_highest_bid_wins_and_all_are_opened() {
    let mut market = Market::bidding(100);
    market.bid(ANN, 150);
    market.bid(BOB, 240);
    market.bid([5; 32], 90);
    assert_eq!(market.outcome(), (vec![Some(150), Some(240), Some(90)], Some(1)));
}

#[test]
fn of_equal_bids_the_earliest_wins_and_a_new_bid_goes_last() {
    let mut market = Market::bidding(1);
    market.bid(ANN, 200);
    market.bid(BOB, 200);
    market.bid(ANN, 200);
    assert_eq!(market.auctions.auctions[0].bids[0].bidder, BOB);
    assert_eq!(market.outcome(), (vec![Some(200), Some(200)], Some(0)));
}

#[test]
fn nobody_wins_below_the_reserve_or_without_bids() {
    let mut market = Market::bidding(100);
    market.bid(ANN, 99);
    assert_eq!(market.outcome(), (vec![Some(99)], None));
    assert_eq!(Market::bidding(0).outcome(), (vec![], None));
}

#[test]
fn a_copy_of_anothers_bid_and_junk_do_not_count() {
    let mut market = Market::bidding(1);
    let sealed = market.seal(ANN, 500);
    market.run(Command::Bid { number: 0, bidder: ANN, sealed, now: START }, ANN).unwrap();
    market.run(Command::Bid { number: 0, bidder: BOB, sealed, now: START }, BOB).unwrap();
    let junk = Sealed { ephemeral: [2; 32], amount: [0xff; 16], tag: [0; 16] };
    market.run(Command::Bid { number: 0, bidder: SELLER, sealed: junk, now: START }, SELLER).unwrap();
    assert_eq!(market.outcome(), (vec![Some(500), None, None], Some(0)));
}

#[test]
fn the_key_is_released_to_everyone_only_after_closing_time() {
    let mut market = Market::bidding(1);
    let before = market.auctions.clone();
    assert_eq!(market.close(START + LENGTH - 1).unwrap_err(), "the auction still takes bids");
    assert_eq!(market.auctions, before);
    let Then::Tell { instruction, .. } = market.close(START + LENGTH).unwrap() else { panic!("no release") };
    assert_eq!(instruction, release([6; 32], BOB));
    assert!(market.close(START + LENGTH).is_err(), "twice");

    let Instruction::RequestSecret(request) = request(0, SELLER, [5; 32]) else { panic!("no request") };
    assert_eq!((request.raiser, request.actions), (None, Actions::of(&[Action::Release])));
    let recipient = wardens_threshold::Point::from_eighth(request.recipient).unwrap();
    assert_eq!(wardens_threshold::EncryptionSecret::from_bytes(EVERYONE).unwrap().public(), recipient);
}

#[test]
fn bids_are_in_blocks_before_closing_time() {
    let mut market = Market::bidding(1);
    let closes = START + LENGTH;
    let sealed = market.seal(ANN, 5);
    let bid = |now| Command::Bid { number: 0, bidder: ANN, sealed, now };
    let Then::Within { from, until } = market.run(bid(closes - 10), ANN).unwrap() else { panic!("at any time") };
    assert_eq!((from, until), (closes - 10, closes));
    assert!(market.run(bid(closes), ANN).is_err());
    assert!(market.run(bid(START), BOB).is_err(), "in another's name");
    market.close(closes).unwrap();
    assert!(market.run(bid(START), ANN).is_err(), "closed");
}

#[test]
fn an_auction_takes_only_its_own_key_from_wardens() {
    let mut market = Market::new(1);
    let sealed = market.seal(ANN, 5);
    assert!(market.run(Command::Bid { number: 0, bidder: ANN, sealed, now: START }, ANN).is_err(), "no key yet");
    let own = market.record();
    assert!(market.auctions.learn(PROGRAM, &own).is_err(), "nothing was asked");
    let waiting = State::Pending { since: 0, capacities: [0; 32] };
    for wrong in [
        Secret { requester: Caller::Account(SELLER), ..own.clone() },
        Secret { context: context(1), ..own.clone() },
        Secret { state: waiting, ..own.clone() },
    ] {
        market.run(Command::Start { number: 0, now: START }, BOB).unwrap();
        assert!(market.auctions.learn(PROGRAM, &wrong).is_err());
        assert_eq!(market.auctions.auctions[0].stage, Stage::Making);
    }
}

#[test]
fn only_the_auctions_secret_opens_its_bids() {
    let mut market = Market::bidding(1);
    let secret = market.secret.to_bytes();
    assert!(market.run(Command::Settle { number: 0, secret }, BOB).is_err(), "before it is closed");
    market.close(START + LENGTH).unwrap();
    assert!(market.run(Command::Settle { number: 0, secret: [1; 32] }, BOB).is_err());
    assert!(market.run(Command::Settle { number: 1, secret }, BOB).is_err());
    market.run(Command::Settle { number: 0, secret }, BOB).unwrap();
}

#[test]
fn a_lot_and_the_number_of_bids_have_limits() {
    let mut market = Market::bidding(1);
    for wrong in [
        Lot { title: " ".to_string(), ..lot(1) },
        Lot { title: "a".repeat(MAX_TITLE + 1), ..lot(1) },
        Lot { length: MIN_LENGTH - 1, ..lot(1) },
        Lot { length: MAX_LENGTH + 1, ..lot(1) },
        Lot { seller: ANN, ..lot(1) },
    ] {
        let open = Command::Open { lot: wrong, payer: SELLER, capacities: [5; 32], secret: [7; 32], call: call(START) };
        assert!(market.run(open, SELLER).is_err());
    }
    for bidder in 0..MAX_BIDS {
        market.bid([bidder as u8 + 10; 32], 5);
    }
    let sealed = market.seal(ANN, 5);
    assert!(market.run(Command::Bid { number: 0, bidder: ANN, sealed, now: START }, ANN).is_err());
    market.bid([10; 32], 6);
}
