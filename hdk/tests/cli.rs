#![cfg(feature = "cli")]
//! Restore a successor from disk after the original demo process has exited.
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{fs, process::Command};

#[test]
fn offline_recipient_matches_both_approved_archives_across_an_update() -> Result<()> {
    let mut random = [0; 12];
    getrandom::fill(&mut random)?;
    let root = std::env::temp_dir().join(format!("hdk-restore-{}", hex::encode(random)));
    fs::create_dir(&root)?;
    let run = |args: &[&str]| -> Result<Vec<u8>> {
        let output = Command::new(env!("CARGO_BIN_EXE_hdk"))
            .current_dir(&root)
            .args(args)
            .output()?;
        if !output.status.success() {
            assert!(
                output.stdout.is_empty(),
                "refused requests must emit no output"
            );
            anyhow::bail!(
                "CLI {args:?} failed with {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        Ok(output.stdout)
    };
    let result = (|| -> Result<()> {
        run(&[
            "demo",
            "loan",
            "--top-up",
            "--recipients",
            "2",
            "--outcome",
            "liquidate-01",
        ])?;
        let verify = |pin| {
            run(&[
                "verify",
                "loan/archive.hdk",
                "loan/funding.hex",
                "--approved",
                pin,
            ])
        };
        verify("loan/approved.id")?;
        assert!(verify("loan/initial.id").is_err());
        let identify = |pin| {
            run(&[
                "identify",
                "loan/initial.hdk",
                "loan/initial.hex",
                "loan/funding.hex",
                "--approved",
                "loan/initial.id",
                "--successor",
                "loan/archive.hdk",
                "--successor-approved",
                pin,
            ])
        };
        identify("loan/approved.id")?;
        assert!(identify("loan/initial.id").is_err());
        let settle = |file, pin| {
            run(&[
                "settle",
                file,
                "loan/funding.hex",
                "loan/receipt.json",
                "--approved",
                pin,
            ])
        };
        assert!(settle("loan/archive.json", "loan/approved.id").is_err());
        assert!(settle("loan/archive.hdk", "loan/initial.id").is_err());
        let expected = settle("loan/archive.hdk", "loan/approved.id")?;
        assert_eq!(expected.trim_ascii(), fs::read(root.join("loan/exit.hex"))?);
        let claim = run(&[
            "claim",
            "loan/archive.hdk",
            "loan/funding.hex",
            "liquidate-01",
            "--approved",
            "loan/approved.id",
        ])?;
        let pin = hex::encode(Sha256::digest(&claim));
        fs::write(root.join("recipient.hdkc"), claim)?;
        let bundle = run(&[
            "pack",
            "loan/archive.hdk",
            "loan/funding.hex",
            "--approved",
            "loan/approved.id",
        ])?;
        fs::write(root.join("loan.hdkr"), bundle)?;
        fs::remove_file(root.join("loan/archive.hdk"))?;
        fs::remove_file(root.join("loan/archive.json"))?;
        assert_eq!(
            run(&[
                "recover",
                "loan.hdkr",
                "loan/funding.hex",
                "--approved",
                "loan/approved.id",
                "--receipt",
                "loan/receipt.json"
            ])?,
            expected
        );
        fs::remove_file(root.join("loan.hdkr"))?;
        let redeem = || {
            run(&[
                "redeem",
                "recipient.hdkc",
                "loan/funding.hex",
                "--sha256",
                &pin,
                "--receipt",
                "loan/receipt.json",
            ])
        };
        assert_eq!(redeem()?, expected);
        fs::OpenOptions::new()
            .write(true)
            .open(root.join("loan/receipt.json"))?
            .set_len(hdk::wire::MAX_FRAME_SIZE as u64 + 1)?;
        ensure!(redeem().unwrap_err().to_string().contains("byte limit"));
        Ok(())
    })();
    fs::remove_dir_all(&root)?;
    result
}
