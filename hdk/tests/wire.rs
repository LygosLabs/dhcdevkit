//! Cross-language protocol vectors from a real, signed, disposable CLI loan.
use anyhow::Result;
use hdk::{
    contract::{
        self, Accept, Archive, Offer, Sign,
        delivery::{BackupAck, Role},
    },
    oracle::{self, Digest},
    signing::StatelessKey,
    wire::{self, Error as WireError, Message},
};
use sha2::{Digest as _, Sha256};
use std::{
    error::Error as StdError,
    io::{self, BufReader, Read, Write},
    process::{Command, Output, Stdio},
};

const ID: &str = "e8be5e03ca17f4556aaa8c7b5ac00405c27aea013c62e4823be5fc6a79184697";
const RECEIPT: &str = "fixtures/wire-receipt.json";

fn fixture() -> Result<Archive> {
    Ok(serde_json::from_slice(include_bytes!(
        "../fixtures/wire-archive.json"
    ))?)
}

fn python(args: &[&str], data: &[u8]) -> Result<Output> {
    let mut child = Command::new("python3")
        .arg("tools/wire.py")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().unwrap().write_all(data)?;
    Ok(child.wait_with_output()?)
}

fn exchange<T: Message>(kind: &str, message: &T, sha: &str) -> Result<T> {
    let frame = wire::encode(message)?;
    assert_eq!(hex::encode(Sha256::digest(&frame)), sha);
    let mut args = vec!["decode", kind, "--id", ID];
    if matches!(kind, "offer" | "archive") {
        args.extend(["--receipt", RECEIPT]);
    }
    let decoded = python(&args, &frame)?;
    assert!(
        decoded.status.success(),
        "{}",
        String::from_utf8_lossy(&decoded.stderr)
    );
    assert_eq!(decoded.stdout, serde_json::to_vec(message)?);

    // Feed Python ordinary pretty JSON with alphabetized object fields. It must
    // reconstruct struct ordering, including the exact preimage of the offer ID.
    let reordered = serde_json::to_vec_pretty(&serde_json::to_value(message)?)?;
    let encoded = python(&["encode", kind], &reordered)?;
    assert!(
        encoded.status.success(),
        "{}",
        String::from_utf8_lossy(&encoded.stderr)
    );
    assert_eq!(encoded.stdout, frame);
    wire::decode(&encoded.stdout, hex::decode(ID)?.try_into().unwrap())
}

#[test]
fn python_and_rust_exchange_all_messages_and_recover_the_payout() -> Result<()> {
    let a = fixture()?;
    let id = a.offer.id()?;
    assert_eq!(hex::encode(id), ID);
    let offer = exchange(
        "offer",
        &a.offer,
        "34356160b43d32efd6f02f5c7730e5ffa13e8eb967ba04676aeddaa22b3b895a",
    )?;
    let accept = exchange(
        "accept",
        &a.accept,
        "6dcf47790b8bfdd71e00d25e1cf0ec2a60a80b04e3b7eb1ff5f6784fd83ac6cc",
    )?;
    let sign = exchange(
        "sign",
        &a.sign,
        "69777e0debce3c86a8914a1a717b9e4d92aa79282945eb53179f206b5a297390",
    )?;
    let archive = exchange(
        "archive",
        &a,
        "762fdc80aa1744cb81a52858a1b6870ee98657e9ae328a3531b4f6eed73aecbe",
    )?;
    let receipt: serde_json::Value =
        serde_json::from_slice(include_bytes!("../fixtures/wire-receipt.json"))?;
    let opening: Digest = hex::decode(receipt["opening"].as_str().unwrap())?
        .try_into()
        .unwrap();
    for package in [
        archive,
        Archive {
            offer,
            accept,
            sign,
        },
    ] {
        let ready = contract::verify_signed_contract(package, id)?;
        let exit = ready.settle("repay", opening)?;
        assert_eq!(
            exit.compute_txid().to_string(),
            "b62bd386e1bbecb06e72a10617625a16ad3c8270bf26951f2f1f229838a8c0a9"
        );
    }
    Ok(())
}

#[test]
fn python_builds_a_quorum_proposal_with_explicit_funding() -> Result<()> {
    let proposal = fixture()?.offer;
    let signer = StatelessKey::from_seed(&[32; 48])?;
    let event = oracle::announce(
        &[11; 32],
        &signer,
        &proposal.terms.event_id,
        proposal.terms.outcomes.keys(),
    )?;
    let mut input = serde_json::to_value(&proposal)?;
    input["terms"]["profile"] = "hash-cover".into();
    input["terms"]["timeout"] = serde_json::Value::Null;
    input["policy"] = serde_json::json!({
        "threshold": 2,
        "additional": [[signer.public_key(), event]],
        "bits": null,
    });
    let script = &proposal.terms.outcomes["repay"][0].script_pubkey;
    input["funding"] = serde_json::json!({
        "inputs": [{
            "outpoint": proposal.terms.source,
            "output": {"value": 10_020_000, "script_pubkey": script},
        }],
        "change": [{"value": 10_000, "script_pubkey": script}],
        "fee_sats": 10_000,
    });
    let frame = python(&["encode", "offer"], &serde_json::to_vec_pretty(&input)?)?;
    assert!(
        frame.status.success(),
        "{}",
        String::from_utf8_lossy(&frame.stderr)
    );
    let decoded = wire::decode_offer(&frame.stdout)?;
    decoded.validate()?;
    assert_eq!(serde_json::to_value(decoded)?, input);
    Ok(())
}

#[test]
fn unicode_maps_and_escapes_have_one_encoding_even_before_signature_checks() -> Result<()> {
    let mut offer = fixture()?.offer;
    for label in [
        "\u{10000}",
        "\u{e000}",
        "é",
        "e\u{301}",
        "改/\u{0}\n\"\\\u{7f}",
    ] {
        offer.terms.outcomes.insert(label.into(), vec![]);
    }
    let frame = wire::encode(&offer)?;
    let decoded = python(&["decode", "offer"], &frame)?;
    assert!(
        decoded.status.success(),
        "{}",
        String::from_utf8_lossy(&decoded.stderr)
    );
    let encoded = python(&["encode", "offer"], &decoded.stdout)?;
    assert_eq!(encoded.stdout, frame);
    // A consistent frame and ID do not validate the modified payout menu.
    assert!(wire::decode_offer(&encoded.stdout)?.validate().is_err());
    Ok(())
}

fn replace_body(frame: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut changed = frame[..42].to_vec();
    changed[6..10].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    changed.extend(payload);
    changed
}

#[test]
fn both_decoders_reject_bad_headers_and_noncanonical_proposals() -> Result<()> {
    let mut offer = fixture()?.offer;
    let frame = wire::encode(&offer)?;
    assert_eq!(wire::decode_offer(&frame)?.id()?, offer.id()?);
    let reject = |data: &[u8]| -> Result<()> {
        assert!(wire::decode_offer(data).is_err());
        assert_eq!(python(&["decode", "offer"], data)?.status.code(), Some(2));
        Ok(())
    };
    for index in [0, 3, 4, 5, 9, 10] {
        let mut invalid = frame.clone();
        invalid[index] ^= 0xff;
        reject(&invalid)?;
    }
    reject(&frame[..41])?;
    reject(&frame[..frame.len() - 1])?;
    reject(&[frame.as_slice(), b"\n"].concat())?;
    let data = std::str::from_utf8(&frame[42..])?;
    for (from, to) in [
        ("{\"terms\"", "{ \"terms\""),
        ("\"profile\"", "\"profile\":\"typed\",\"profile\""),
        ("\"outcomes\":{", "\"outcomes\":{\"cancel\":[],"),
        ("\"value\"", "\"extra\":1,\"value\""),
        ("\"locked_sats\":10000000", "\"locked_sats\":true"),
        ("\"cancel\"", "\"\\u0063ancel\""),
        ("\"locked_sats\"", "\"reserve\":null,\"locked_sats\""),
    ] {
        assert!(data.contains(from));
        reject(&replace_body(&frame, data.replacen(from, to, 1).as_bytes()))?;
    }
    reject(&replace_body(
        &frame,
        &serde_json::to_vec(&serde_json::to_value(&offer)?)?,
    ))?;

    offer.announcement.commitments.get_mut("repay").unwrap()[0] ^= 1;
    let changed = wire::encode(&offer)?;
    assert_eq!(
        python(&["decode", "offer", "--receipt", RECEIPT], &changed)?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}

#[test]
fn replies_and_archives_require_the_right_id_and_role() -> Result<()> {
    let mut a = fixture()?;
    let id = a.offer.id()?;
    let reply = wire::encode(&a.accept)?;
    assert!(wire::decode::<Sign>(&reply, id).is_err());
    assert!(wire::decode::<Accept>(&reply, [0; 32]).is_err());
    for args in [
        ["decode", "sign", "--id", ID],
        ["decode", "accept", "--id", &"00".repeat(32)],
    ] {
        assert_eq!(python(&args, &reply)?.status.code(), Some(2));
    }

    let frame = wire::encode(&a)?;
    a.accept.offer_id[0] ^= 1;
    let wrong = replace_body(&reply, &serde_json::to_vec(&a.accept)?);
    assert!(wire::decode::<Accept>(&wrong, id).is_err());
    assert_eq!(
        python(&["decode", "accept", "--id", ID], &wrong)?
            .status
            .code(),
        Some(2)
    );
    for flip in [false, true] {
        if flip {
            a.accept.offer_id = id;
            a.sign.offer_id[0] ^= 1;
        }
        assert!(wire::encode(&a).is_err());
        let invalid = replace_body(&frame, &serde_json::to_vec(&a)?);
        assert!(wire::decode::<Archive>(&invalid, id).is_err());
        assert_eq!(
            python(&["decode", "archive", "--id", ID], &invalid)?
                .status
                .code(),
            Some(2)
        );
    }
    Ok(())
}

#[test]
fn reject_oversize_even_with_a_matching_length() -> Result<()> {
    let mut reply = fixture()?.accept;
    let frame = wire::encode(&reply)?;
    // Each added signature byte expands to two hex digits.
    let growth = (wire::MAX_FRAME_SIZE + 1 - frame.len()) / 2;
    let signature = &mut reply.lender[0].0;
    signature.resize(signature.len() + growth, 0);
    assert!(wire::encode(&reply).is_err());
    let oversized = replace_body(&frame, &serde_json::to_vec(&reply)?);
    assert_eq!(oversized.len(), wire::MAX_FRAME_SIZE + 1);
    assert!(wire::decode::<Accept>(&oversized, reply.offer_id).is_err());
    let result = python(&["decode", "accept", "--id", ID], &oversized)?;
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8(result.stderr)?.contains("oversize"));
    Ok(())
}

#[test]
fn stream_reads_exactly_one_bounded_frame_at_a_time() -> Result<()> {
    use hdk::contract::Offer;
    use std::io::BufReader;
    let a = fixture()?;
    let id = a.offer.id()?;
    let offer = wire::encode(&a.offer)?;
    let accept = wire::encode(&a.accept)?;
    let frames = [offer.as_slice(), accept.as_slice()].concat();
    let mut stream = BufReader::with_capacity(7, &frames[..]);
    let proposal: Offer = wire::read(&mut stream, id)?;
    let reply: Accept = wire::read(&mut stream, id)?;
    assert_eq!(wire::encode(&proposal)?, offer);
    assert_eq!(wire::encode(&reply)?, accept);
    assert!(wire::read::<Sign>(&mut stream, id).is_err());
    for end in [0, 1, 41, 42, offer.len() - 1] {
        assert!(wire::read::<Offer>(&mut &offer[..end], id).is_err());
    }
    let mut wrong_id = id;
    wrong_id[0] ^= 1;
    let mut remaining = frames.as_slice();
    assert!(wire::read::<Offer>(&mut remaining, wrong_id).is_err());
    assert_eq!(remaining, &frames[42..]);
    let mut oversize = frames;
    oversize[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut remaining = oversize.as_slice();
    assert!(wire::read::<Offer>(&mut remaining, id).is_err());
    assert_eq!(remaining, &oversize[42..]);
    Ok(())
}

fn wire_err(err: &anyhow::Error) -> &WireError {
    assert!(
        format!("{err:#}").contains("HDK"),
        "wire error text should retain HDK marker for downstream adapters: {err:#}"
    );
    err.downcast_ref::<WireError>()
        .unwrap_or_else(|| panic!("expected wire::Error, got: {err:#}"))
}

struct FailingReader<'a> {
    data: &'a [u8],
    offset: usize,
    fail_at: usize,
    kind: io::ErrorKind,
}

impl Read for FailingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.offset >= self.fail_at {
            return Err(io::Error::new(self.kind, "injected stream failure"));
        }
        let end = (self.fail_at - self.offset)
            .min(self.data.len() - self.offset)
            .min(buf.len());
        buf[..end].copy_from_slice(&self.data[self.offset..self.offset + end]);
        self.offset += end;
        Ok(end)
    }
}

#[test]
fn read_offer_handles_unsolicited_stream_and_subsequent_frames() -> Result<()> {
    let a = fixture()?;
    let id = a.offer.id()?;
    let offer = wire::encode(&a.offer)?;
    let accept = wire::encode(&a.accept)?;
    let sign = wire::encode(&a.sign)?;
    let archive = wire::encode(&a)?;
    let ack = BackupAck {
        offer_id: id,
        role: Role::Borrower,
        archive_sha256: Sha256::digest(&archive).into(),
        signature: a.accept.lender[0].clone(),
    };
    let ack_frame = wire::encode(&ack)?;

    let frames = [
        offer.as_slice(),
        accept.as_slice(),
        sign.as_slice(),
        ack_frame.as_slice(),
    ]
    .concat();
    let mut stream = BufReader::with_capacity(7, &frames[..]);

    // Initial proposal is read without knowing the offer ID ahead of time.
    let proposal = wire::read_offer(&mut stream)?;
    let approved = proposal.id()?;
    assert_eq!(approved, id);
    assert_eq!(wire::encode(&proposal)?, offer);

    let reply: Accept = wire::read(&mut stream, approved)?;
    let signed: Sign = wire::read(&mut stream, approved)?;
    let decoded_ack: BackupAck = wire::read(&mut stream, approved)?;
    assert_eq!(wire::encode(&reply)?, accept);
    assert_eq!(wire::encode(&signed)?, sign);
    assert_eq!(decoded_ack, ack);

    let eof = wire::read::<Sign>(&mut stream, approved).unwrap_err();
    assert!(matches!(wire_err(&eof), WireError::Truncated));
    Ok(())
}

#[test]
fn decode_archive_unverified_checks_framing_only_not_signatures() -> Result<()> {
    let a = fixture()?;
    let id = a.offer.id()?;
    let frame = wire::encode(&a)?;

    let decoded = wire::decode_archive_unverified(&frame)?;
    assert_eq!(decoded.offer.id()?, id);
    assert_eq!(wire::encode(&decoded)?, frame);

    // Tampering with a signature still produces a canonically framed archive
    // with consistent IDs: unverified decoding displays it, while contract
    // finalization must still reject it.
    let mut tampered = a.clone();
    tampered.accept.lender[0].0[0] ^= 1;
    let tampered_frame = wire::encode(&tampered)?;
    let unverified = wire::decode_archive_unverified(&tampered_frame)?;
    assert_eq!(unverified.offer.id()?, id);
    assert!(contract::verify_signed_contract(unverified, id).is_err());

    // Raw unframed JSON archive is rejected as an unsupported header.
    let raw_json = include_bytes!("../fixtures/wire-archive.json");
    assert!(matches!(
        wire_err(&wire::decode_archive_unverified(raw_json).unwrap_err()),
        WireError::UnsupportedHeader { .. }
    ));

    // Wrong kind (Offer instead of Archive).
    let offer_frame = wire::encode(&a.offer)?;
    assert!(matches!(
        wire_err(&wire::decode_archive_unverified(&offer_frame).unwrap_err()),
        WireError::UnexpectedKind {
            expected: 4,
            found: 1,
        }
    ));

    // Tampered self-declared header ID.
    let mut bad_header_id = frame.clone();
    bad_header_id[10] ^= 1;
    let mut flipped = id;
    flipped[0] ^= 1;
    assert!(matches!(
        wire_err(&wire::decode_archive_unverified(&bad_header_id).unwrap_err()),
        WireError::OfferIdMismatch { expected, found } if *expected == flipped && *found == id
    ));

    // Inconsistent nested accept / sign offer IDs.
    let mut bad_accept = a.clone();
    bad_accept.accept.offer_id[0] ^= 1;
    let bad_accept_frame = replace_body(&frame, &serde_json::to_vec(&bad_accept)?);
    assert!(matches!(
        wire_err(&wire::decode_archive_unverified(&bad_accept_frame).unwrap_err()),
        WireError::OfferIdMismatch { expected, found } if *expected == id && *found == bad_accept.accept.offer_id
    ));
    let mut bad_sign = a;
    bad_sign.sign.offer_id[0] ^= 1;
    let bad_sign_frame = replace_body(&frame, &serde_json::to_vec(&bad_sign)?);
    assert!(matches!(
        wire_err(&wire::decode_archive_unverified(&bad_sign_frame).unwrap_err()),
        WireError::OfferIdMismatch { expected, found } if *expected == id && *found == bad_sign.sign.offer_id
    ));

    // Trailing newline and trailing frame.
    let with_newline = [frame.as_slice(), b"\n"].concat();
    assert!(matches!(
        wire_err(&wire::decode_archive_unverified(&with_newline).unwrap_err()),
        WireError::TrailingData { extra: 1 }
    ));
    let with_trailing_frame = [frame.as_slice(), offer_frame.as_slice()].concat();
    assert!(matches!(
        wire_err(&wire::decode_archive_unverified(&with_trailing_frame).unwrap_err()),
        WireError::TrailingData { extra } if *extra == offer_frame.len()
    ));

    // Truncated archive.
    for end in [0, 41, 42, frame.len() - 1] {
        assert!(matches!(
            wire_err(&wire::decode_archive_unverified(&frame[..end]).unwrap_err()),
            WireError::Truncated
        ));
    }

    // Malformed and noncanonical bodies.
    let bad_json = replace_body(&frame, b"{not-json");
    let malformed = wire::decode_archive_unverified(&bad_json).unwrap_err();
    assert!(matches!(wire_err(&malformed), WireError::MalformedBody(_)));
    assert!(wire_err(&malformed).source().is_some());

    let noncanonical = replace_body(&frame, &[b" ", &frame[42..]].concat());
    assert!(matches!(
        wire_err(&wire::decode_archive_unverified(&noncanonical).unwrap_err()),
        WireError::NoncanonicalBody
    ));

    // Oversize declared payload length.
    let mut oversize = frame;
    oversize[6..10].copy_from_slice(&((wire::MAX_FRAME_SIZE - 42 + 1) as u32).to_be_bytes());
    assert!(matches!(
        wire_err(&wire::decode_archive_unverified(&oversize).unwrap_err()),
        WireError::LimitExceeded { size, limit }
            if *size == wire::MAX_FRAME_SIZE as u64 + 1 && *limit == wire::MAX_FRAME_SIZE as u64
    ));
    Ok(())
}

#[test]
fn stream_errors_cover_initial_unknown_id_trailing_frames_and_io() -> Result<()> {
    let a = fixture()?;
    let id = a.offer.id()?;
    let mut wrong_id = id;
    wrong_id[0] ^= 1;
    let offer = wire::encode(&a.offer)?;
    let accept = wire::encode(&a.accept)?;

    // 1. Initial frame with unknown/unapproved ID stops after the 42-byte header.
    let stream_bytes = [offer.as_slice(), accept.as_slice()].concat();
    let mut rem = stream_bytes.as_slice();
    let err = wire::read::<Offer>(&mut rem, wrong_id).unwrap_err();
    assert!(matches!(
        wire_err(&err),
        WireError::OfferIdMismatch { expected, found } if *expected == wrong_id && *found == id
    ));
    assert_eq!(rem, &stream_bytes[42..]);

    // 2. Initial unsolicited offer whose header ID disagrees with its payload ID
    //    fails with OfferIdMismatch while leaving the trailing frame untouched.
    let mut bad_offer_id = offer.clone();
    bad_offer_id[10] ^= 1;
    let with_trailing = [bad_offer_id.as_slice(), accept.as_slice()].concat();
    let mut rem = with_trailing.as_slice();
    let err = wire::read_offer(&mut rem).unwrap_err();
    assert!(matches!(
        wire_err(&err),
        WireError::OfferIdMismatch { expected, found } if *expected == wrong_id && *found == id
    ));
    assert_eq!(rem, accept.as_slice());

    // 3. Initial non-offer frame on read_offer stops after the 42-byte header.
    let wrong_first = [accept.as_slice(), offer.as_slice()].concat();
    let mut rem = wrong_first.as_slice();
    let err = wire::read_offer(&mut rem).unwrap_err();
    assert!(matches!(
        wire_err(&err),
        WireError::UnexpectedKind {
            expected: 1,
            found: 2,
        }
    ));
    assert_eq!(rem, &wrong_first[42..]);

    // 4. Unsupported magic, version and network stop after the 42-byte header.
    for (index, check) in [
        (0usize, ([b'H' ^ 0xff, b'D', b'K'], 1u8, 1u8)),
        (3, (*b"HDK", 1 ^ 0xff, 1)),
        (4, (*b"HDK", 1, 1 ^ 0xff)),
    ] {
        let mut bad = stream_bytes.clone();
        bad[index] ^= 0xff;
        let mut rem = bad.as_slice();
        let err = wire::read_offer(&mut rem).unwrap_err();
        assert!(matches!(
            wire_err(&err),
            WireError::UnsupportedHeader { magic, version, network }
                if (*magic, *version, *network) == check
        ));
        assert_eq!(rem, &bad[42..]);
    }

    // 5. Oversize declared payload stops after the 42-byte header without allocating.
    for declared in [(wire::MAX_FRAME_SIZE - 42 + 1) as u32, u32::MAX] {
        let mut bad = stream_bytes.clone();
        bad[6..10].copy_from_slice(&declared.to_be_bytes());
        let mut rem = bad.as_slice();
        let err = wire::read_offer(&mut rem).unwrap_err();
        assert!(matches!(
            wire_err(&err),
            WireError::LimitExceeded { size, limit }
                if *size == u64::from(declared) + 42 && *limit == wire::MAX_FRAME_SIZE as u64
        ));
        assert_eq!(rem, &bad[42..]);
    }

    // 6. Trailing frames after a valid initial offer:
    //    (a) Trailing frame with an unknown/different offer ID.
    let mut wrong_accept = a.accept.clone();
    wrong_accept.offer_id = wrong_id;
    let wrong_accept_frame = wire::encode(&wrong_accept)?;
    let trailing_unknown_id = [offer.as_slice(), wrong_accept_frame.as_slice()].concat();
    let mut rem = trailing_unknown_id.as_slice();
    assert_eq!(wire::read_offer(&mut rem)?.id()?, id);
    let err = wire::read::<Accept>(&mut rem, id).unwrap_err();
    assert!(matches!(
        wire_err(&err),
        WireError::OfferIdMismatch { expected, found } if *expected == id && *found == wrong_id
    ));
    assert_eq!(rem, &wrong_accept_frame[42..]);

    //    (b) Trailing frame of the wrong kind (a second Offer where Accept is expected).
    let trailing_wrong_kind = [offer.as_slice(), offer.as_slice()].concat();
    let mut rem = trailing_wrong_kind.as_slice();
    assert_eq!(wire::read_offer(&mut rem)?.id()?, id);
    let err = wire::read::<Accept>(&mut rem, id).unwrap_err();
    assert!(matches!(
        wire_err(&err),
        WireError::UnexpectedKind {
            expected: 2,
            found: 1,
        }
    ));
    assert_eq!(rem, &offer[42..]);

    //    (c) Trailing truncated frame (partial header and partial payload) & short garbage.
    for cut in [
        &b"\n"[..],
        &accept[..10],
        &accept[..42],
        &accept[..accept.len() - 1],
    ] {
        let combined = [offer.as_slice(), cut].concat();
        let mut rem = combined.as_slice();
        assert_eq!(wire::read_offer(&mut rem)?.id()?, id);
        let err = wire::read::<Accept>(&mut rem, id).unwrap_err();
        assert!(matches!(wire_err(&err), WireError::Truncated));
    }

    //    (d) Trailing non-HDK garbage >= 42 bytes stops after 42 bytes.
    let garbage = [b'X'; 50];
    let combined = [offer.as_slice(), &garbage].concat();
    let mut rem = combined.as_slice();
    assert_eq!(wire::read_offer(&mut rem)?.id()?, id);
    let err = wire::read::<Accept>(&mut rem, id).unwrap_err();
    assert!(matches!(
        wire_err(&err),
        WireError::UnsupportedHeader {
            magic: [b'X', b'X', b'X'],
            version: b'X',
            network: b'X',
        }
    ));
    assert_eq!(rem, &garbage[42..]);

    //    (e) Trailing frame with payload ID mismatch, malformed JSON, and noncanonical JSON.
    let bad_body_id = replace_body(&accept, &serde_json::to_vec(&wrong_accept)?);
    let combined = [offer.as_slice(), bad_body_id.as_slice()].concat();
    let mut rem = combined.as_slice();
    assert_eq!(wire::read_offer(&mut rem)?.id()?, id);
    let err = wire::read::<Accept>(&mut rem, id).unwrap_err();
    assert!(matches!(
        wire_err(&err),
        WireError::OfferIdMismatch { expected, found } if *expected == id && *found == wrong_id
    ));
    assert!(rem.is_empty());

    let bad_json = replace_body(&accept, &[0xff, 0xfe]);
    let combined = [offer.as_slice(), bad_json.as_slice()].concat();
    let mut rem = combined.as_slice();
    assert_eq!(wire::read_offer(&mut rem)?.id()?, id);
    let err = wire::read::<Accept>(&mut rem, id).unwrap_err();
    assert!(matches!(wire_err(&err), WireError::MalformedBody(_)));
    assert!(wire_err(&err).source().is_some());

    let noncanonical = replace_body(&accept, &[b" ", &accept[42..]].concat());
    let combined = [offer.as_slice(), noncanonical.as_slice()].concat();
    let mut rem = combined.as_slice();
    assert_eq!(wire::read_offer(&mut rem)?.id()?, id);
    let err = wire::read::<Accept>(&mut rem, id).unwrap_err();
    assert!(matches!(wire_err(&err), WireError::NoncanonicalBody));

    //    (f) Single-frame decoders reject concatenated trailing frames cleanly.
    assert!(matches!(
        wire_err(&wire::decode_offer(&stream_bytes).unwrap_err()),
        WireError::TrailingData { extra } if *extra == accept.len()
    ));
    assert!(matches!(
        wire_err(&wire::decode::<Offer>(&stream_bytes, id).unwrap_err()),
        WireError::TrailingData { extra } if *extra == accept.len()
    ));

    // 7. Non-EOF stream I/O failures (start of header, mid-header, mid-payload).
    for fail_at in [0, 10, 50] {
        let mut reader = FailingReader {
            data: &offer,
            offset: 0,
            fail_at,
            kind: io::ErrorKind::TimedOut,
        };
        let err = wire::read_offer(&mut reader).unwrap_err();
        assert!(matches!(
            wire_err(&err),
            WireError::Io(io_err) if io_err.kind() == io::ErrorKind::TimedOut
        ));
        assert!(wire_err(&err).source().is_some());

        let mut reader = FailingReader {
            data: &accept,
            offset: 0,
            fail_at,
            kind: io::ErrorKind::BrokenPipe,
        };
        let err = wire::read::<Accept>(&mut reader, id).unwrap_err();
        assert!(matches!(
            wire_err(&err),
            WireError::Io(io_err) if io_err.kind() == io::ErrorKind::BrokenPipe
        ));
        assert!(wire_err(&err).source().is_some());
    }

    Ok(())
}

#[test]
fn stable_wire_error_classification_for_slice_and_encode_paths() -> Result<()> {
    let mut a = fixture()?;
    let id = a.offer.id()?;
    let offer = wire::encode(&a.offer)?;
    let accept = wire::encode(&a.accept)?;

    // Unsupported header prefix (magic, version, network).
    for (idx, expected_header) in [
        (1usize, ([b'H', b'D' ^ 1, b'K'], 1u8, 1u8)),
        (3, (*b"HDK", 2, 1)),
        (4, (*b"HDK", 1, 2)),
    ] {
        let mut bad = offer.clone();
        bad[idx] = match idx {
            1 => b'D' ^ 1,
            _ => 2,
        };
        assert!(matches!(
            wire_err(&wire::decode_offer(&bad).unwrap_err()),
            WireError::UnsupportedHeader { magic, version, network }
                if (*magic, *version, *network) == expected_header
        ));
    }

    // Wrong and unknown kinds.
    assert!(matches!(
        wire_err(&wire::decode::<Sign>(&accept, id).unwrap_err()),
        WireError::UnexpectedKind {
            expected: 3,
            found: 2,
        }
    ));
    for unknown_kind in [0u8, 6, 255] {
        let mut bad = offer.clone();
        bad[5] = unknown_kind;
        assert!(matches!(
            wire_err(&wire::decode_offer(&bad).unwrap_err()),
            WireError::UnexpectedKind { expected: 1, found } if *found == unknown_kind
        ));
    }

    // Truncated header, truncated payload, and declared length > actual payload.
    for end in [0, 1, 41, 42, offer.len() - 1] {
        assert!(matches!(
            wire_err(&wire::decode_offer(&offer[..end]).unwrap_err()),
            WireError::Truncated
        ));
    }
    let mut longer_declared = offer.clone();
    longer_declared[9] ^= 0xff; // 0x411d -> 0x41e2 > actual payload
    assert!(matches!(
        wire_err(&wire::decode_offer(&longer_declared).unwrap_err()),
        WireError::Truncated
    ));

    // Trailing data via extra bytes or smaller declared length.
    let mut shorter_declared = offer.clone();
    let shorter_len = (offer.len() - 42 - 10) as u32;
    shorter_declared[6..10].copy_from_slice(&shorter_len.to_be_bytes());
    assert!(matches!(
        wire_err(&wire::decode_offer(&shorter_declared).unwrap_err()),
        WireError::TrailingData { extra: 10 }
    ));

    // Limit exceeded on slice decode (frame > MAX_FRAME_SIZE and declared > MAX_FRAME_SIZE - 42)
    // and on encode.
    let mut declared_too_big = offer[..42].to_vec();
    declared_too_big[6..10]
        .copy_from_slice(&((wire::MAX_FRAME_SIZE - 42 + 1) as u32).to_be_bytes());
    assert!(matches!(
        wire_err(&wire::decode_offer(&declared_too_big).unwrap_err()),
        WireError::LimitExceeded { size, limit }
            if *size == wire::MAX_FRAME_SIZE as u64 + 1 && *limit == wire::MAX_FRAME_SIZE as u64
    ));

    let mut oversized_reply = a.accept.clone();
    let growth = (wire::MAX_FRAME_SIZE + 1 - accept.len()) / 2;
    let sig = &mut oversized_reply.lender[0].0;
    sig.resize(sig.len() + growth, 0);
    assert!(matches!(
        wire_err(&wire::encode(&oversized_reply).unwrap_err()),
        WireError::LimitExceeded { size, limit }
            if *size == wire::MAX_FRAME_SIZE as u64 + 1 && *limit == wire::MAX_FRAME_SIZE as u64
    ));
    let oversized_frame = replace_body(&accept, &serde_json::to_vec(&oversized_reply)?);
    assert!(matches!(
        wire_err(&wire::decode::<Accept>(&oversized_frame, id).unwrap_err()),
        WireError::LimitExceeded { size, limit }
            if *size == wire::MAX_FRAME_SIZE as u64 + 1 && *limit == wire::MAX_FRAME_SIZE as u64
    ));

    // Malformed body (invalid UTF-8, invalid JSON, unknown Terms field, wrong type, duplicate struct key).
    let data = std::str::from_utf8(&offer[42..])?;
    for bad_payload in [
        vec![0xff, 0xfe],
        b"{".to_vec(),
        data.replacen("\"locked_sats\"", "\"extra\":1,\"locked_sats\"", 1)
            .into_bytes(),
        data.replacen("\"locked_sats\":10000000", "\"locked_sats\":true", 1)
            .into_bytes(),
        data.replacen("\"profile\"", "\"profile\":\"typed\",\"profile\"", 1)
            .into_bytes(),
    ] {
        let bad = replace_body(&offer, &bad_payload);
        let err = wire::decode_offer(&bad).unwrap_err();
        assert!(matches!(wire_err(&err), WireError::MalformedBody(_)));
        assert!(wire_err(&err).source().is_some());
    }

    // Noncanonical body (whitespace, duplicate map key, noncanonical escape,
    // explicit null, unknown nested TxOut field ignored by dependency, key order).
    for noncanonical_payload in [
        data.replacen("{\"terms\"", "{ \"terms\"", 1).into_bytes(),
        data.replacen("\"outcomes\":{", "\"outcomes\":{\"cancel\":[],", 1)
            .into_bytes(),
        data.replacen("\"cancel\"", "\"\\u0063ancel\"", 1)
            .into_bytes(),
        data.replacen("\"locked_sats\"", "\"reserve\":null,\"locked_sats\"", 1)
            .into_bytes(),
        data.replacen("\"value\"", "\"extra\":1,\"value\"", 1)
            .into_bytes(),
        serde_json::to_vec(&serde_json::to_value(&a.offer)?)?,
    ] {
        let bad = replace_body(&offer, &noncanonical_payload);
        assert!(matches!(
            wire_err(&wire::decode_offer(&bad).unwrap_err()),
            WireError::NoncanonicalBody
        ));
    }

    // ID mismatch on archive encode when nested IDs disagree.
    a.accept.offer_id[0] ^= 1;
    let bad_id = a.accept.offer_id;
    assert!(matches!(
        wire_err(&wire::encode(&a).unwrap_err()),
        WireError::OfferIdMismatch { expected, found } if *expected == id && *found == bad_id
    ));
    Ok(())
}
