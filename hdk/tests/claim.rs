use anyhow::Result;
use bitcoin::{
    Amount, Witness,
    consensus::{deserialize, serialize},
};
use hdk::contract::{self, Archive, claim::Claim, events::Receipt};
use sha2::{Digest, Sha256};

#[test]
fn claim_requires_an_independent_pin_coin_and_two_valid_signatures() -> Result<()> {
    let archive: Archive = serde_json::from_slice(include_bytes!("../fixtures/wire-archive.json"))?;
    let receipt: Receipt = serde_json::from_slice(include_bytes!("../fixtures/wire-receipt.json"))?;
    let id = archive.offer.id()?;
    let loan = contract::verify_signed_contract(archive, id)?;
    let expected = receipt.settle(&loan)?;
    let claim = loan.claim("repay")?;
    let pin = claim.sha256();
    let bytes = claim.encode();
    let point = loan.outpoint();
    let coin = loan.collateral();
    assert_eq!(claim.fee_sats(), 10_000);
    assert_eq!(claim.transaction().compute_txid(), expected.compute_txid());
    assert_eq!(
        Claim::open(&bytes, pin, point, coin)?.settle(&receipt)?,
        expected
    );
    // Another leaf has the same outputs and txid. Its pin and opening differ.
    let alternate = loan.claim("cancel")?;
    assert_eq!(alternate.transaction(), claim.transaction());
    assert_ne!(pin, alternate.sha256());
    assert!(Claim::open(&bytes, alternate.sha256(), point, coin).is_err());
    assert!(alternate.settle(&receipt).is_err());
    let mut other = point;
    other.vout += 1;
    assert!(Claim::open(&bytes, pin, other, coin).is_err());
    let mut other = coin.clone();
    other.value += Amount::ONE_SAT;
    assert!(Claim::open(&bytes, pin, point, &other).is_err());
    other.script_pubkey = expected.output[0].script_pubkey.clone();
    assert!(Claim::open(&bytes, pin, point, &other).is_err());
    // Even with a new file digest, the existing on-chain root and signatures
    // must verify. The pin alone protects label and event metadata.
    let fields: Witness = deserialize(&bytes[6..])?;
    let check = |b: &[u8]| Claim::open(b, Sha256::digest(b).into(), point, coin);
    for i in [0, 3, 4, 5, 6, 7, 8, 9, 10] {
        let mut items = fields.to_vec();
        *items[i].last_mut().unwrap() ^= 1;
        let modified = [&bytes[..6], &serialize(&Witness::from_slice(&items))].concat();
        assert!(check(&modified).is_err(), "field {i}");
    }
    for i in [0, 1, 6, 7, 100, bytes.len() - 1] {
        assert!(check(&bytes[..i]).is_err());
    }
    let mut modified = bytes.clone();
    modified.push(0);
    assert!(check(&modified).is_err());
    Ok(())
}
