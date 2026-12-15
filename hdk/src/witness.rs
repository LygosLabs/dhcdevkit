//! Signature checks for the published fixtures. This is a narrow template reader,
//! not a script interpreter. The replay layer also checks receipts and Merkle paths.
use crate::p2mr::{Profile, message};
use anyhow::{Context, Result, bail, ensure};
use bitcoin::{Script, Transaction, TxOut, script::Instruction, secp256k1};
use p521::{
    AffinePoint, FieldBytes, ProjectivePoint, Scalar,
    elliptic_curve::{PrimeField, sec1::ToEncodedPoint},
};
use sha2::{Digest, Sha512};

fn check_curves(key: &[u8], sig: &[u8], msg: [u8; 32]) -> Result<()> {
    // Type 07: BIP340 signs m; P-521 signs m || BIP340 signature;
    // SHRINCS then authenticates both. Only used for the mined T4 fixture.
    ensure!(
        key.len() == 147 && sig.len() >= 196,
        "malformed triple signature"
    );
    let k1 = secp256k1::XOnlyPublicKey::from_slice(&key[115..])?;
    let schnorr = secp256k1::schnorr::Signature::from_slice(&sig[..64])?;
    secp256k1::Secp256k1::verification_only().verify_schnorr(
        &schnorr,
        &secp256k1::Message::from_digest(msg),
        &k1,
    )?;
    let pk = &key[49..115];
    let mut encoded = [2u8; 67];
    encoded[1..].copy_from_slice(pk);
    let point = p521::PublicKey::from_sec1_bytes(&encoded)
        .map_err(|_| anyhow::anyhow!("invalid P-521 key"))?;
    let mut s = FieldBytes::default();
    s.copy_from_slice(&sig[130..196]);
    let scalar = Option::<Scalar>::from(Scalar::from_repr(s)).context("invalid P-521 scalar")?;
    let tag = Sha512::digest(b"P521Schnorr/challenge");
    let challenge = Sha512::new()
        .chain_update(tag)
        .chain_update(tag)
        .chain_update(&sig[64..130])
        .chain_update(pk)
        .chain_update(msg)
        .chain_update(&sig[..64])
        .finalize();
    let mut e = FieldBytes::default();
    e[2..].copy_from_slice(&challenge);
    let e = Option::<Scalar>::from(Scalar::from_repr(e)).context("invalid P-521 challenge")?;
    let r = AffinePoint::from(
        ProjectivePoint::GENERATOR * scalar - ProjectivePoint::from(*point.as_affine()) * e,
    )
    .to_encoded_point(true);
    ensure!(
        r.as_bytes()[0] == 2 && r.as_bytes()[1..] == sig[64..130],
        "incorrect P-521 signature"
    );
    Ok(())
}

/// Check the signatures on the particular one- or two-key scripts in the eight
/// mined fixtures. Caller must separately verify previous outputs and control paths.
pub fn check_signatures(tx: &Transaction, coins: &[TxOut]) -> Result<()> {
    ensure!(
        tx.input.len() == coins.len() && !coins.is_empty(),
        "missing inputs"
    );
    for (i, input) in tx.input.iter().enumerate() {
        let mut stack: Vec<_> = input.witness.iter().collect();
        let version = *stack
            .pop()
            .and_then(|c| c.first())
            .context("no control block")?
            & 0xfe;
        let profile = match version {
            0xc2 => Profile::Typed,
            0xc0 => Profile::HashCover,
            _ => bail!("unsupported script version"),
        };
        let script = Script::from_bytes(stack.pop().context("no script")?);
        let mut body = script.as_bytes();
        if body.starts_with(&[0xa8, 0x20]) {
            // replay::verify_p2mr_input already checked the oracle opening.
            stack.pop().context("missing oracle opening")?;
            ensure!(body.len() >= 35, "truncated hashlock");
            body = &body[35..];
        }
        let mut instructions = Script::from_bytes(body).instructions_minimal();
        let n = stack.len();
        ensure!(matches!(n, 1 | 2), "not a fixture signing policy");
        for (j, sig) in stack.into_iter().rev().enumerate() {
            let Some(Ok(Instruction::PushBytes(k))) = instructions.next() else {
                bail!("missing key")
            };
            let (verify, check) = profile.checks();
            let expected = if j + 1 == n { check } else { verify };
            ensure!(
                matches!(instructions.next(), Some(Ok(Instruction::Op(op))) if op.to_u8()==expected),
                "unexpected signature opcode"
            );
            let (key, kv, prefix) = match (profile, k.as_bytes()) {
                (Profile::HashCover, pk) if pk.len() == 48 => (pk, 3, 0),
                (Profile::Typed, [1, pk @ ..]) if pk.len() == 48 => (pk, 1, 0),
                (Profile::Typed, pk @ [7, ..]) if pk.len() == 147 => (&pk[1..49], 7, 196),
                _ => bail!("unexpected key type"),
            };
            let msg = message(tx, coins, i, script, version, kv)?;
            let Some((&1, raw)) = sig.split_last() else {
                bail!("expected explicit SIGHASH_ALL")
            };
            if prefix > 0 {
                check_curves(k.as_bytes(), raw, msg)?;
            }
            let signed = [&msg[..], &raw[..prefix]].concat();
            ensure!(
                shrincs::verify(&signed, &raw[prefix..], profile.context(), key),
                "invalid SHRINCS signature on input {i}"
            );
        }
        ensure!(instructions.next().is_none(), "unexpected script suffix");
    }
    Ok(())
}
