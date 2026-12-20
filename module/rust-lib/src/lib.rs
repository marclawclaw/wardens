//! A warden as a Logos Core module. `wardens-node` does a warden's work; this gives it LEZ, Logos Chat and a disk.
//!
//! Everything here can be tested without Logos Core. What cannot is in `glue`.
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod files;
#[cfg(feature = "logos_module")]
mod glue;
pub mod json;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use wardens_core::AccountId;
use wardens_node::Timing;

/// A program's account for a seed, as LEZ v0.4 derives it.
pub fn derive(program: &AccountId, seed: &[u8; 32]) -> AccountId {
    let hash = Sha256::new().chain_update(b"/LEE/v0.2/AccountId/PDA/\0\0\0\0\0\0\0\0");
    hash.chain_update(program).chain_update(seed).finalize().into()
}

/// What the module is set to.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    /// The `wardens` program, in hex.
    pub program: String,
    /// The account of the open LEZ wallet that bonds and signs, in hex.
    pub account: String,
    /// The network that `chat_module` is to join, if it has not joined one. Empty for its own default.
    #[serde(default)]
    pub delivery_preset: String,
    /// How long the node waits for things, in seconds, for a network with short periods: see [`Times`].
    #[serde(default)]
    pub times: Times,
}

/// Changes to [`Timing`], in seconds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct Times {
    pub turn: Option<u64>,
    pub next: Option<u64>,
    pub gather: Option<u64>,
    pub deal: Option<u64>,
    pub verify: Option<u64>,
    pub again: Option<u64>,
    pub check_in: Option<u64>,
    pub silence: Option<u64>,
    pub group: Option<u64>,
    pub settle: Option<u64>,
    pub keep: Option<u64>,
}

impl Times {
    pub fn timing(&self) -> Timing {
        let or = |seconds: Option<u64>, default| seconds.map_or(default, |seconds| seconds.saturating_mul(1000));
        let default = Timing::default();
        Timing {
            turn: or(self.turn, default.turn),
            next: or(self.next, default.next),
            gather: or(self.gather, default.gather),
            deal: or(self.deal, default.deal),
            verify: or(self.verify, default.verify),
            again: or(self.again, default.again),
            check_in: or(self.check_in, default.check_in),
            silence: or(self.silence, default.silence),
            group: or(self.group, default.group),
            settle: or(self.settle, default.settle),
            keep: or(self.keep, default.keep),
        }
    }
}

pub fn bytes32(hex: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex.trim()).ok().and_then(|bytes| bytes.try_into().ok());
    bytes.ok_or_else(|| format!("{hex:?} is not 32 bytes in hex"))
}

impl Config {
    pub fn parse(json: &str) -> Result<Self, String> {
        let mut config: Self = serde_json::from_str(json).map_err(|error| format!("not a configuration: {error}"))?;
        config.program = hex::encode(bytes32(&config.program)?);
        config.account = hex::encode(bytes32(&config.account)?);
        Ok(config)
    }

    pub fn program(&self) -> AccountId {
        bytes32(&self.program).expect("checked when it was parsed")
    }

    pub fn account(&self) -> AccountId {
        bytes32(&self.account).expect("checked when it was parsed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configurations_are_checked() {
        let (program, account) = ("AB".repeat(32), "cd".repeat(32));
        let config = Config::parse(&format!(
            r#"{{ "program": "{program}", "account": "{account}", "times": {{ "turn": 5, "checkIn": 60 }} }}"#
        ))
        .unwrap();
        assert_eq!((config.program(), config.account()), ([0xab; 32], [0xcd; 32]));
        let timing = config.times.timing();
        assert_eq!((timing.turn, timing.check_in, timing.deal), (5_000, 60_000, Timing::default().deal));
        assert_eq!(Config::parse(&serde_json::to_string(&config).unwrap()).unwrap(), config);

        for wrong in [
            "{}".to_string(),
            format!(r#"{{ "program": "{program}" }}"#),
            format!(r#"{{ "program": "{program}", "account": "cd" }}"#),
            format!(r#"{{ "program": "{program}", "account": "{account}", "times": {{ "trun": 5 }} }}"#),
        ] {
            assert!(Config::parse(&wrong).is_err(), "{wrong}");
        }
    }
}
