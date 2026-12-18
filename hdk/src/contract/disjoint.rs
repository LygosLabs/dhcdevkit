//! A top-up with independently signed old and new named events. Either opening
//! spends the same coin. The oracle must coordinate decisions across events.
use super::{
    Archive, CreateOfferParams, Offer, VerifiedContract, create_offer,
    funding::{Funding, create_dhc_splice_input},
    review::VerifyPolicy,
    verify_signed_contract,
};
use crate::{
    oracle::{Announcement, Digest},
    wire,
};
use anyhow::{Context, Result, ensure};
use bitcoin::{Amount, Transaction, TxOut};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Direct predecessor identity and its complete authenticated event.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Parent {
    pub(super) id: Digest,
    event: Digest,
    announcement: Announcement,
    // A peer can never supply local evidence. Any edit invalidates it.
    #[serde(skip)]
    checked_offer: Option<Digest>,
}

type Menu = BTreeMap<String, Vec<TxOut>>;
const RELEASE: &str = "released";
fn member(o: &Offer, label: &str) -> String {
    if o.parent.is_some() {
        format!("new/{label}")
    } else {
        label.into()
    }
}

// Preserve every old payout. Send exactly the increase to the old release
// script, merging when the original recipient is already that script.
fn lift(old: &VerifiedContract, new: &Offer) -> Result<Menu> {
    let o = old.offer();
    ensure!(
        o.parent.is_none()
            && o.funding.is_some()
            && o.policy.is_none()
            && o.dlc.is_none()
            && o.refund().is_none()
            && o.timestamps.is_none(),
        "unsupported parent"
    );
    ensure!(
        o.terms.profile == new.terms.profile
            && o.terms.oracle == new.terms.oracle
            && o.terms.exit_fee_sats == new.terms.exit_fee_sats,
        "parent terms changed"
    );
    ensure!(
        new.keys().iter().all(|k| !o.keys().contains(k)),
        "fresh party keys required"
    );
    let funding = new.funding.as_ref().context("full funding required")?;
    ensure!(
        funding.inputs.len() == 2 && funding.inputs[0] == create_dhc_splice_input(old),
        "expected parent coin followed by one added input"
    );
    let delta = new
        .terms
        .locked_sats
        .checked_sub(o.terms.locked_sats)
        .context("collateral decreased")?;
    let release = o
        .terms
        .outcomes
        .get(RELEASE)
        .context("missing parent release")?;
    let back = &release[0].script_pubkey;
    ensure!(
        delta > 0 && delta >= back.minimal_non_dust().to_sat(),
        "insufficient top-up"
    );
    let mut rows = Menu::new();
    for (label, outputs) in &o.terms.outcomes {
        ensure!(
            outputs.len() == 1,
            "expected one parent recipient per outcome"
        );
        let mut row = outputs.clone();
        if row[0].script_pubkey == *back {
            row[0].value += Amount::from_sat(delta);
        } else {
            row.push(TxOut {
                script_pubkey: back.clone(),
                value: Amount::from_sat(delta),
            });
        }
        rows.insert(format!("old/{label}"), row);
    }
    Ok(rows)
}

/// Supply only the new event terms. Provision each signer for the sum of both
/// menu sizes. Both parties must independently approve the resulting offer ID.
pub fn top_up(
    params: CreateOfferParams,
    old: &VerifiedContract,
    funding: Funding,
) -> Result<Offer> {
    let mut offer = create_offer(params)?.with_funding(funding)?;
    let mut rows = lift(old, &offer)?;
    rows.extend(
        offer
            .terms
            .outcomes
            .into_iter()
            .map(|(k, v)| (format!("new/{k}"), v)),
    );
    offer.terms.outcomes = rows;
    offer.parent = Some(Parent {
        id: old.id(),
        event: old.offer().terms.event_id,
        announcement: old.offer().announcement.clone(),
        checked_offer: None,
    });
    offer.bind_parent(old)?;
    Ok(offer)
}

impl Offer {
    /// Required after decoding, before review or signing. Supply a locally
    /// approved, fully verified predecessor. Never trust a peer-provided ID.
    pub fn bind_parent(&mut self, old: &VerifiedContract) -> Result<()> {
        let id = self.id()?;
        let p = self.parent.as_mut().context("missing predecessor")?;
        p.checked_offer = None;
        ensure!(
            p.id == old.id()
                && p.event == old.offer().terms.event_id
                && p.announcement == old.offer().announcement,
            "wrong predecessor"
        );
        self.terms.validate()?;
        for (label, outputs) in lift(old, self)? {
            ensure!(
                self.terms.outcomes.get(&label) == Some(&outputs),
                "incorrect inherited payout"
            );
        }
        self.parent.as_mut().unwrap().checked_offer = Some(id);
        if let Err(e) = self.validate() {
            self.parent.as_mut().unwrap().checked_offer = None;
            return Err(e.into());
        }
        Ok(())
    }

    pub(super) fn validate_union(&self, p: &Parent) -> Result<()> {
        ensure!(
            p.checked_offer == Some(self.id()?),
            "bind the approved predecessor first"
        );
        ensure!(
            self.policy.is_none()
                && self.dlc.is_none()
                && self.timestamps.is_none()
                && self.refund().is_none()
                && self.terms.event_id != p.event,
            "expected two distinct named events without refunds"
        );
        let mut tags = BTreeSet::new();
        crate::oracle::check_commitments([&p.announcement, &self.announcement])?;
        for (role, id, a) in [
            ("old", p.event, &p.announcement),
            ("new", self.terms.event_id, &self.announcement),
        ] {
            a.verify(self.terms.oracle, &id)?;
            ensure!(
                a.commitments.len() >= 2 && a.commitments.contains_key(RELEASE),
                "missing release or alternatives"
            );
            for label in a.commitments.keys() {
                ensure!(!label.is_empty(), "empty label");
                tags.insert(format!("{role}/{label}"));
            }
        }
        ensure!(
            self.terms.outcomes.keys().eq(tags.iter()),
            "missing or extra rows"
        );
        ensure!(
            self.terms.outcomes["new/released"] == self.terms.outcomes["old/released"],
            "release changed"
        );
        Ok(())
    }
    fn source_event<'a, 'b>(&'a self, label: &'b str) -> (Digest, &'a Announcement, &'b str) {
        if let Some(p) = &self.parent {
            if let Some(raw) = label.strip_prefix("old/") {
                return (p.event, &p.announcement, raw);
            }
            if let Some(raw) = label.strip_prefix("new/") {
                return (self.terms.event_id, &self.announcement, raw);
            }
        }
        (self.terms.event_id, &self.announcement, label)
    }
    // A disjoint row selects its own signed announcement. Ordinary quorum
    // contracts use the supplied per-oracle announcement instead.
    pub(super) fn opening_hash(&self, oracle: &Announcement, name: &str) -> Option<Digest> {
        if self.parent.is_some() {
            if !self.terms.outcomes.contains_key(name) {
                return None;
            }
            let (_, a, label) = self.source_event(name);
            a.commitments.get(label).copied()
        } else {
            oracle.commitments.get(name).copied()
        }
    }

    /// Resolve a row to the signed event ID and original outcome.
    pub fn event_outcome<'a>(&self, row: &'a str) -> Result<(Digest, &'a str)> {
        ensure!(
            self.terms.outcomes.contains_key(row) && self.bits().is_none(),
            "unknown named outcome"
        );
        let (event, _, label) = self.source_event(row);
        Ok((event, label))
    }
    /// Resolve an authenticated source event and its unchanged outcome label.
    pub fn row(&self, event: Digest, outcome: &str) -> Result<String> {
        let k = if event == self.terms.event_id {
            member(self, outcome)
        } else {
            ensure!(
                self.parent.as_ref().is_some_and(|p| p.event == event),
                "unknown source event"
            );
            format!("old/{outcome}")
        };
        ensure!(
            self.terms.outcomes.contains_key(&k) && self.bits().is_none(),
            "unknown source outcome"
        );
        Ok(k)
    }
}

impl VerifiedContract {
    /// No oracle relabeling or new attestation.
    pub fn settle_event(&self, event: Digest, label: &str, opening: Digest) -> Result<Transaction> {
        Ok(self.settle(&self.offer().row(event, label)?, opening)?)
    }
}

/// Verify both canonical archives against complete independently pinned
/// policies, including participant keys, funding, exact exits and offer IDs.
/// Check chain state separately before using the result.
pub fn restore(
    parent_frame: &[u8],
    parent_policy: &VerifyPolicy,
    successor_frame: &[u8],
    successor_policy: &VerifyPolicy,
) -> Result<VerifiedContract> {
    fn checked(
        frame: &[u8],
        policy: &VerifyPolicy,
        old: Option<&VerifiedContract>,
    ) -> Result<VerifiedContract> {
        let mut id = Digest::default();
        hex::decode_to_slice(
            policy
                .offer_id
                .as_ref()
                .context("missing approved offer ID")?,
            &mut id,
        )?;
        let mut archive: Archive = wire::decode(frame, id)?;
        if let Some(old) = old {
            archive.offer.bind_parent(old)?;
        }
        ensure!(
            &VerifyPolicy::from_local_offer(&archive.offer)?.with_approved_offer_id(id) == policy,
            "pinned terms mismatch"
        );
        Ok(verify_signed_contract(archive, id)?)
    }
    let parent = checked(parent_frame, parent_policy, None)?;
    checked(successor_frame, successor_policy, Some(&parent))
}
