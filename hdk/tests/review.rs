//! Independent local expectations for the published synthetic wire vector.
use anyhow::Result;
use hdk::{
    contract::{
        Archive,
        review::{ReviewStage, ReviewVerdict, VerifyPolicy},
    },
    wire,
};
use sha2::{Digest, Sha256};

fn fixture() -> Result<(Archive, VerifyPolicy)> {
    // Local test data only. Applications instead load their own reviewed terms.
    let a: Archive = serde_json::from_slice(include_bytes!("../fixtures/wire-archive.json"))?;
    let policy = VerifyPolicy::from_terms(
        &a.offer.terms,
        None,
        Some((a.offer.borrower, a.offer.lender)),
        &[],
        1,
        None,
    )?;
    Ok((a, policy))
}

#[test]
fn incomplete_transcript_never_supplies_local_approval() -> Result<()> {
    let (a, policy) = fixture()?;
    let offer = wire::encode(&a.offer)?;
    let accept = wire::encode(&a.accept)?;
    let sign = wire::encode(&a.sign)?;
    let archive = wire::encode(&a)?;
    let before = policy.review_frames(&[&archive])?;
    assert_eq!(before.verdict, ReviewVerdict::Incomplete);
    assert_eq!(before.missing, ["offerId"]);
    assert_eq!(before.actual.offer_id, Some(hex::encode(a.offer.id()?)));
    assert!(before.expected.offer_id.is_none());
    assert_eq!(before.exit_txids[0], before.exit_txids[11]);
    assert_eq!(before.actual.exits[0].label.as_deref(), Some("cancel"));
    assert_eq!(before.actual.exits[11].label.as_deref(), Some("repay"));
    assert_eq!(before.actual.exits[12].lock_time, 120);
    assert!(before.actual.funding.inputs[0].sats.is_none());

    let pinned = policy.with_approved_offer_id(a.offer.id()?);
    for (frames, stage, lender) in [
        (vec![offer.as_slice()], ReviewStage::Offer, false),
        (
            vec![accept.as_slice(), &offer],
            ReviewStage::OfferAccept,
            true,
        ),
    ] {
        let r = pinned.review_frames(&frames)?;
        assert_eq!(r.stage, stage);
        assert_eq!(r.verdict, ReviewVerdict::Incomplete);
        assert!(r.signatures.oracle && !r.signatures.borrower);
        assert_eq!(r.signatures.lender, lender);
        assert!(r.evidence.archive_sha256.is_none());
        assert_eq!(r.exit_txids, before.exit_txids);
        assert_eq!(r.collateral_outpoint, before.collateral_outpoint);
    }
    let full = pinned.review_frames(&[&archive])?;
    assert_eq!(full.verdict, ReviewVerdict::Match);
    assert_eq!(full.stage, ReviewStage::Archive);
    assert_eq!(
        full.evidence.archive_sha256,
        Some(hex::encode(Sha256::digest(&archive)))
    );
    assert_eq!(
        pinned.review_frames(&[&sign, &accept, &offer])?,
        hdk::contract::review::ReviewReport {
            stage: ReviewStage::OfferAcceptSign,
            ..full
        }
    );
    assert_eq!(
        pinned.review_with_backups(&[&archive])?.verdict,
        ReviewVerdict::Incomplete
    );
    for invalid in [
        vec![],
        vec![accept.as_slice()],
        vec![&offer, &sign],
        vec![&archive, &offer],
        vec![&offer, &offer],
    ] {
        assert!(pinned.review_frames(&invalid).is_err());
    }
    let mut changed = a;
    changed.accept.lender[0].0[20] ^= 1;
    assert!(
        pinned
            .review_frames(&[&offer, &wire::encode(&changed.accept)?])
            .is_err()
    );
    assert!(pinned.review_frames(&[&wire::encode(&changed)?]).is_err());
    Ok(())
}

#[test]
fn distinguish_valid_signatures_from_agreed_terms_and_require_strict_references() -> Result<()> {
    let (a, policy) = fixture()?;
    let archive = wire::encode(&a)?;
    let mut wrong = policy.clone().with_approved_offer_id([88; 32]);
    wrong.oracle_keys[0] = "55".repeat(48);
    wrong.exits[1].outputs.reverse();
    wrong.exits[12].lock_time += 1;
    let r = wrong.review_frames(&[&archive])?;
    assert!(r.signatures.oracle && r.signatures.borrower && r.signatures.lender);
    assert_eq!(r.verdict, ReviewVerdict::Mismatch);
    assert_eq!(r.mismatches, ["oracleKeys", "offerId", "exits"]);
    let json = policy.to_json_compact()?;
    assert_eq!(VerifyPolicy::from_json_str(&json)?, policy);
    for invalid in [
        json.replacen('{', r#"{"offerId":null,"#, 1),
        json.replacen('{', r#"{"bits":null,"#, 1),
        json.replacen('{', r#"{"comment":"ignored?","#, 1),
        json.replacen(r#""bits":null,"#, "", 1),
        json.replacen(r#","feeSats":null"#, "", 1),
        json.replacen(r#""sats":null,"#, "", 1),
        json.replacen(r#""label":null,"#, "", 1),
    ] {
        assert_ne!(invalid, json);
        assert!(VerifyPolicy::from_json_str(&invalid).is_err());
    }
    assert!(VerifyPolicy::from_terms(&a.offer.terms, None, None, &[], 1, Some(8)).is_err());
    Ok(())
}

#[cfg(feature = "cli")]
#[test]
fn cli_reports_all_three_verdicts_and_rejects_raw_json() -> Result<()> {
    use std::{fs, process::Command};
    let (a, policy) = fixture()?;
    let dir = std::env::temp_dir().join(format!("hdk-review-{:016x}", getrandom::u64()?));
    fs::create_dir(&dir)?;
    let result = (|| -> Result<()> {
        fs::write(dir.join("backup.hdk"), wire::encode(&a)?)?;
        let run = |args: &[&str]| {
            Command::new(env!("CARGO_BIN_EXE_hdk"))
                .current_dir(&dir)
                .args(["review", "--policy", "expected.json", "backup.hdk"])
                .args(args)
                .output()
        };
        let pinned = policy.clone().with_approved_offer_id(a.offer.id()?);
        for (expected, args, code) in [
            (policy.clone(), vec![], 2),
            (pinned.clone(), vec!["--require-backups"], 2),
            (pinned, vec![], 0),
            (policy.with_approved_offer_id([0; 32]), vec![], 1),
        ] {
            fs::write(dir.join("expected.json"), expected.to_json_pretty()?)?;
            let output = run(&args)?;
            assert_eq!(
                output.status.code(),
                Some(code),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let report: hdk::contract::review::ReviewReport =
                serde_json::from_slice(&output.stdout)?;
            assert_eq!(report.verdict.exit_code(), code);
        }
        fs::write(dir.join("backup.hdk"), serde_json::to_vec(&a)?)?;
        let invalid = run(&[])?;
        assert_eq!(invalid.status.code(), Some(1));
        assert!(invalid.stdout.is_empty());
        Ok(())
    })();
    fs::remove_dir_all(dir)?;
    result
}

#[test]
fn partial_policy_and_explicit_null_do_not_change_coverage_silently() -> Result<()> {
    use hdk::contract::review::{Expectations, ReviewOptions};
    let (a, full) = fixture()?;
    let frame = wire::encode(&a)?;
    let pinned = full.with_approved_offer_id(a.offer.id()?);
    let mut json = serde_json::to_value(&pinned)?;
    for key in ["profile", "bits", "parties", "funding", "exits"] {
        json.as_object_mut().unwrap().remove(key);
    }
    let sparse = Expectations::from_json_slice(&serde_json::to_vec(&json)?)?;
    let report = sparse.review(&[&frame], ReviewOptions::default())?;
    assert_eq!(
        report.unreferenced,
        ["profile", "bits", "parties", "funding", "exits"]
    );
    assert_eq!(report.verdict, ReviewVerdict::Match);
    assert_eq!(serde_json::to_value(report.expected)?, json);
    let strict = ReviewOptions {
        require_terms: true,
        require_backups: false,
    };
    let report = sparse.review(&[&frame], strict)?;
    assert_eq!(report.missing, report.unreferenced);
    assert_eq!(report.verdict, ReviewVerdict::Incomplete);
    let complete = Expectations::from_json_slice(pinned.to_json_compact()?.as_bytes())?;
    assert_eq!(complete.bits, Some(None));
    assert_eq!(
        complete.review(&[&frame], strict)?.verdict,
        ReviewVerdict::Match
    );
    for malformed in [
        r#"{"eventId":null}"#,
        r#"{"exits":null}"#,
        r#"{"threshold":1,"threshold":2}"#,
        r#"{"unknown":2}"#,
    ] {
        assert!(Expectations::from_json_slice(malformed.as_bytes()).is_err());
    }
    let incomplete = Expectations::default().review(&[&frame], strict)?;
    assert_eq!(incomplete.missing.len(), 11);
    assert!(incomplete.checked.is_empty());
    assert_eq!(incomplete.verdict, ReviewVerdict::Incomplete);
    Ok(())
}
