// What the host hands the guest, encoded. Included by both.
#[derive(borsh::BorshSerialize, borsh::BorshDeserialize)]
pub struct Vectors {
    pub public: Vec<u8>,
    pub recipient: wardens_threshold::Point,
    pub contribution: Vec<u8>,
    pub wrong: Vec<u8>,
    pub opening: Vec<u8>,
    pub base: wardens_threshold::Point,
    /// `Q` with `8·Q = base`.
    pub eighth: [u8; 32],
    pub parts: Vec<Vec<u8>>,
    pub seats: u16,
    pub pool: wardens_core::pool::Node,
    pub draw: Vec<u8>,
    /// What a challenge to a full batch's anchor reads, and one of each kind.
    pub records: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pub challenges: Vec<(String, Vec<u8>)>,
    /// The state of the example auction program with all the bids it takes, and what opens them.
    pub auctions: Vec<u8>,
    pub settle: Vec<u8>,
}

pub const BEACON: [u8; 32] = [3; 32];
pub const SECRET: [u8; 32] = [1; 32];

pub fn scope(operation: wardens_threshold::Operation) -> wardens_threshold::Scope {
    wardens_threshold::Scope { operation, cohort: [7; 32], run: 1 }
}
