//! Plan the archive and fee budget before consuming either exit signer.
//!
//! Sizes assume the SDK's fresh balanced trees or stateless signatures. Key
//! bytes alone do not establish a peer's mode. Verify the actual signed frames
//! and review the backup again before funding.
use super::{Accept, Archive, Offer, Plan, Sign, witness};
use crate::{
    signing::{Mode, Signature},
    wire,
};
use anyhow::{Result, ensure};
use serde::Serialize;

/// One signed exit, including its P2MR proof, script and both signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExitSize {
    /// Event label or numeric prefix. A timeout has no label.
    pub label: Option<String>,
    /// Transaction virtual size with just the threshold number of openings.
    pub threshold_vbytes: usize,
    /// Transaction virtual size if every oracle supplies a matching opening.
    pub all_vbytes: usize,
}

/// Canonical HDK v1 frame sizes, including the header. The archive is a single
/// frame containing all three messages. Acknowledgments are separate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Estimate {
    /// Proposal with signed announcement(s).
    pub offer_bytes: usize,
    /// Lender's signed batch.
    pub accept_bytes: usize,
    /// Borrower's signed batch.
    pub sign_bytes: usize,
    /// Complete signed recovery archive.
    pub archive_bytes: usize,
    /// Wire ceiling applied to each frame individually.
    pub frame_limit: usize,
    /// Every required contract frame is expected to fit the v1 wire format.
    pub fits_wire: bool,
    /// One entry per exit in signature order, timeout last.
    pub exits: Vec<ExitSize>,
}

impl Estimate {
    /// Fail the negotiation before signing if the chosen modes would exceed
    /// the transport or recovery limit.
    pub fn require_fit(&self) -> Result<()> {
        ensure!(
            self.fits_wire,
            "proposed archive needs {} bytes, exceeds the HDK v1 frame limit of {}",
            self.archive_bytes,
            self.frame_limit
        );
        Ok(())
    }
}

impl Offer {
    /// Validate the proposal and size each transaction and frame without
    /// signing. The two modes are in borrower, lender order. Funding inputs
    /// and fee-bump children are separate transactions and are excluded.
    pub fn estimate(&self, borrower: Mode, lender: Mode) -> Result<Estimate> {
        let offer_id = self.id()?;
        let count = self.terms.exit_count();
        let b = Signature(vec![0; borrower.signature_bytes(count)?]);
        let l = Signature(vec![0; lender.signature_bytes(count)?]);
        let plan = Plan::new(self, offer_id)?;
        // Keep the delimiters of all hex strings and add only the encoded data
        // length. Even an over-limit batch never needs a full dummy archive.
        let empty = vec![Signature(Vec::new()); count];
        let skeleton = Archive {
            offer: self.clone(),
            accept: Accept {
                offer_id,
                lender: empty.clone(),
            },
            sign: Sign {
                offer_id,
                borrower: empty,
            },
        };
        let b_chars = 2 * count * b.0.len();
        let l_chars = 2 * count * l.0.len();
        fn frame_size<T: Serialize>(message: &T) -> Result<usize> {
            Ok(wire::HEADER + serde_json::to_vec(message)?.len())
        }
        let offer_bytes = frame_size(self)?;
        let accept_bytes = frame_size(&skeleton.accept)? + l_chars;
        let sign_bytes = frame_size(&skeleton.sign)? + b_chars;
        let archive_bytes = frame_size(&skeleton)? + b_chars + l_chars;
        let n = self.oracles().count();
        let labels = self
            .terms
            .outcomes
            .keys()
            .map(Some)
            .chain(self.terms.timeout.iter().map(|_| None));
        let exits = labels
            .enumerate()
            .map(|(i, label)| {
                let digits = label.map_or(0, |s| if self.bits().is_some() { s.len() } else { 1 });
                let size = |votes: usize| {
                    let mut slots = vec![vec![0; 32]; votes * digits];
                    slots.resize_with(n * digits, Vec::new);
                    let mut tx = plan.exits[i].clone();
                    tx.input[0].witness = witness(&plan.branches[i], &l, &b, &slots);
                    tx.vsize()
                };
                ExitSize {
                    label: label.cloned(),
                    threshold_vbytes: size(self.threshold()),
                    all_vbytes: size(n),
                }
            })
            .collect();
        Ok(Estimate {
            offer_bytes,
            accept_bytes,
            sign_bytes,
            archive_bytes,
            frame_limit: wire::MAX_FRAME_SIZE,
            fits_wire: archive_bytes <= wire::MAX_FRAME_SIZE,
            exits,
        })
    }
}
