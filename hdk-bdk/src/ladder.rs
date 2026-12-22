//! Recover loan and buyer positions from the same witnessed wallet scan.

use crate::Tracker;
use anyhow::{Context, ensure};
use hdk::{
    bitcoin::{Amount, OutPoint, TxOut},
    contract::tracker::{ContractUtxo, FundingInfo, SpendInfo, TxStatus},
    ladder::{Spend, VerifiedLadder},
};

/// One live output. A sold lot and the next stage of collateral can share a transaction.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct Coin {
    /// Zero-based stage of the loan or sale.
    pub step: usize,
    /// Exact output to spend.
    pub outpoint: OutPoint,
    /// Value after fees charged up to this output.
    pub value: Amount,
    /// Creation transaction and its depth.
    pub funding: FundingInfo,
}

/// Borrower side only. Outstanding sales survive either terminal state.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq)]
pub enum Position {
    /// No funding transaction in this view.
    #[default]
    Unfunded,
    /// Remaining collateral, excluding sold lots.
    Locked(Coin),
    /// Borrower reclaimed the remaining collateral.
    Repaid {
        /// Stage at which the borrower repaid.
        step: usize,
        /// Observed repayment and depth.
        spend: SpendInfo,
    },
    /// The last split created a lot without a successor.
    SoldOut(SpendInfo),
}

/// Witness-verified collection of a sold lot.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Delivery {
    /// Zero-based sale stage.
    pub step: usize,
    /// Winning buyer identified from the observed transaction.
    pub buyer: String,
    /// Observed delivery and depth.
    pub spend: SpendInfo,
}

/// State at a single chain or mempool boundary.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct State {
    /// Remaining loan position.
    pub position: Position,
    /// Sold but uncollected lots in sale order.
    pub outstanding: Vec<Coin>,
    /// Collected lots in sale order.
    pub delivered: Vec<Delivery>,
}

/// Both projections of the current sync, derived without a second transaction graph.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct View {
    /// Active chain only, ignoring pending spends.
    pub confirmed: State,
    /// Active chain plus current mempool observations.
    pub projected: State,
}

impl View {
    pub(super) fn read(tracker: &Tracker, ladder: &VerifiedLadder) -> anyhow::Result<Self> {
        let watched = |outpoint: OutPoint, expected: &TxOut| -> anyhow::Result<ContractUtxo> {
            let coin = tracker
                .utxo_by_outpoint(&outpoint)
                .with_context(|| format!("unregistered ladder output {outpoint}"))?;
            ensure!(
                &coin.txout == expected,
                "unexpected ladder output {outpoint}"
            );
            if let Some(spend) = coin.spend {
                let funding = coin.funding.context("missing ladder parent")?;
                ensure!(
                    !spend.status.is_confirmed() || funding.status.is_confirmed(),
                    "confirmed spend of pending ladder parent"
                );
            }
            Ok(coin)
        };
        let identify = |spend: SpendInfo| {
            let tx = tracker
                .transaction(&spend.txid)
                .context("missing ladder witness")?;
            ladder.identify(tx)
        };

        let mut view = View::default();
        let mut main = watched(ladder.funding(), ladder.funding_output())?;
        for step in 0..ladder.stages() {
            let split = ladder.split_template(step)?;
            let txid = split.compute_txid();
            let lot = watched(OutPoint::new(txid, 0), &split.output[0])?;
            let exit = main.spend.map(identify).transpose()?;
            let sale = match exit {
                Some(Spend::Split { step: i }) if i == step => main.spend,
                Some(Spend::Repay { step: i }) if i == step => None,
                None => None,
                _ => anyhow::bail!("unexpected exit at step {step}"),
            };
            let created = sale.map(|s| FundingInfo {
                txid: s.txid,
                status: s.status,
            });
            ensure!(lot.funding == created, "incomplete sale at step {step}");
            let delivery = lot
                .spend
                .map(|spend| {
                    let Spend::Delivery { step: i, buyer } = identify(spend)? else {
                        anyhow::bail!("unexpected lot spend at step {step}");
                    };
                    ensure!(i == step, "wrong sale step");
                    Ok(Delivery { step, buyer, spend })
                })
                .transpose()?;

            for (state, confirmed_only) in
                [(&mut view.confirmed, true), (&mut view.projected, false)]
            {
                let visible = |status: TxStatus| !confirmed_only || status.is_confirmed();
                if let Some(funding) = main.funding.filter(|f| visible(f.status)) {
                    state.position = match main.spend.filter(|s| visible(s.status)) {
                        None => Position::Locked(Coin {
                            step,
                            outpoint: main.outpoint,
                            value: main.txout.value,
                            funding,
                        }),
                        Some(spend) if sale.is_none() => Position::Repaid { step, spend },
                        Some(spend) if step + 1 == ladder.stages() => Position::SoldOut(spend),
                        // The next iteration supplies the successor position.
                        Some(_) => state.position,
                    };
                }
                if let Some(d) = delivery.as_ref().filter(|d| visible(d.spend.status)) {
                    state.delivered.push(d.clone());
                } else if let Some(funding) = lot.funding.filter(|f| visible(f.status)) {
                    state.outstanding.push(Coin {
                        step,
                        outpoint: lot.outpoint,
                        value: lot.txout.value,
                        funding,
                    });
                }
            }
            if let Some(next) = split.output.get(1) {
                main = watched(OutPoint::new(txid, 1), next)?;
                ensure!(
                    main.funding == created,
                    "incomplete successor at step {step}"
                );
            }
        }
        Ok(view)
    }
}
