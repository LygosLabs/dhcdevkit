//! PSBT encoding and validation against a reconstructed funding template.
use super::{ContractError, VerifiedContract};
use anyhow::{Result, ensure};
use bitcoin::{Psbt, TapSighashType, TxOut};
use std::collections::BTreeMap;

/// Decode exactly one binary BIP174 PSBT. This checks framing only.
/// Use the methods on [VerifiedContract] to compare the transaction and signatures
/// against a locally approved funding plan.
pub fn decode_funding_psbt(mut bytes: &[u8]) -> Result<Psbt> {
    let psbt = Psbt::deserialize_from_reader(&mut bytes)?;
    ensure!(bytes.is_empty(), "trailing bytes after funding PSBT");
    Ok(psbt)
}

impl VerifiedContract {
    /// Construct a BIP174 v0 PSBT with the exact agreed coins, amounts and fee.
    /// Check these coins on chain and verify both backups before signing.
    pub fn create_funding_psbt(&self) -> Result<Psbt, ContractError> {
        let mut p = Psbt::from_unsigned_tx(self.funding().clone())
            .map_err(|e| ContractError::PsbtMismatch(e.into()))?;
        for (m, c) in p
            .inputs
            .iter_mut()
            .zip(self.inputs().map_err(ContractError::InvalidFundingInput)?)
        {
            m.witness_utxo = Some(c.output.clone());
            m.sighash_type = Some(TapSighashType::All.into());
        }
        if let Some(dlc) = &self.offer().dlc {
            p.inputs[0].witness_script = Some(dlc.witness_script());
        }
        Ok(p)
    }

    pub(super) fn check_psbt(&self, p: &Psbt) -> Result<Vec<TxOut>> {
        let coins = self.inputs()?;
        ensure!(
            p.version == 0
                && p.unsigned_tx == *self.funding()
                && p.inputs.len() == coins.len()
                && p.outputs.len() == self.funding().output.len(),
            "PSBT differs from the approved funding transaction"
        );
        let mut outputs = Vec::with_capacity(coins.len());
        for (m, c) in p.inputs.iter().zip(coins) {
            ensure!(
                m.witness_utxo.as_ref().is_none_or(|out| out == &c.output)
                    && m.sighash_type
                        .is_none_or(|ty| ty == TapSighashType::All.into())
                    && m.final_script_sig.as_ref().is_none_or(|s| s.is_empty()),
                "inconsistent funding metadata"
            );
            if let Some(parent) = &m.non_witness_utxo {
                ensure!(
                    parent.compute_txid() == c.outpoint.txid
                        && parent.output.get(c.outpoint.vout as usize) == Some(&c.output),
                    "incorrect parent transaction"
                );
            }
            outputs.push(c.output.clone());
        }
        if let Some(dlc) = &self.offer().dlc {
            dlc.check_metadata(&p.inputs[0])?;
        }
        Ok(outputs)
    }

    /// Merge a peer's partial funding PSBT into the local copy. Both transactions
    /// and all supplied input coins must match the approved plan before combining.
    /// Identical retries are allowed. Conflicting signatures fail atomically.
    /// [Self::finalize_funding] still verifies every spending signature.
    pub fn combine_funding_psbt(
        &self,
        local: &mut Psbt,
        remote: Psbt,
    ) -> Result<(), ContractError> {
        self.try_combine(local, remote)
            .map_err(ContractError::PsbtMismatch)
    }

    fn try_combine(&self, local: &mut Psbt, remote: Psbt) -> Result<()> {
        fn compatible<T: Eq>(a: &Option<T>, b: &Option<T>) -> bool {
            !matches!((a, b), (Some(x), Some(y)) if x != y)
        }
        fn agrees<K: Ord, V: Eq>(a: &BTreeMap<K, V>, b: &BTreeMap<K, V>) -> bool {
            b.iter().all(|(k, v)| a.get(k).is_none_or(|seen| seen == v))
        }

        self.check_psbt(local)?;
        self.check_psbt(&remote)?;
        for (a, b) in local.inputs.iter().zip(&remote.inputs) {
            ensure!(
                agrees(&a.proprietary, &b.proprietary)
                    && agrees(&a.partial_sigs, &b.partial_sigs)
                    && agrees(&a.tap_script_sigs, &b.tap_script_sigs)
                    && compatible(&a.tap_key_sig, &b.tap_key_sig)
                    && compatible(&a.final_script_witness, &b.final_script_witness),
                "conflicting PSBT approvals"
            );
        }
        let mut merged = local.clone();
        merged.combine(remote)?;
        self.check_psbt(&merged)?;
        if let Some(dlc) = &self.offer().dlc {
            dlc.verified_witness(&merged, self.inputs()?[0].output.value, true)?;
        }
        *local = merged;
        Ok(())
    }
}
