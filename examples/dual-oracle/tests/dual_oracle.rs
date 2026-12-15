//! Integration tests for offline deterministic dual-oracle derivation,
//! wrong/conflicting evidence rejection, local loopback HTTP service
//! consumption, nonce-reuse defense under upstream equivocation, and the CLI.

#![forbid(unsafe_code)]

use ddk::ddk_messages::oracle_msgs::{OracleAttestation, tagged_attestation_msg};
use ddk_dlc::secp_utils;
use ddk_dlc::secp256k1_zkp::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use dual_oracle_example::{
    CompanionDlcOracle, DualAnnouncement, DualKeys, DualOutcome, EventId, HttpError,
    LocalDualOracle, LoopbackDhcClient, OutcomeMenu, verify_dual_announcement, verify_dual_outcome,
};
use hdk::contract::events::Receipt;
use hdk::oracle::{self, Announcement as DhcAnnouncement, Digest};
use hdk::signing::{Key as DhcKey, StatelessKey};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const TEST_MATURITY: u32 = 1_800_000_000;

fn event_id(byte: u8) -> EventId {
    EventId::from_bytes([byte; 32])
}

// ============================================================================
// Offline Deterministic & Single-Decision Tests (No HTTP Service Required)
// ============================================================================

#[test]
fn offline_deterministic_dual_oracle_is_reproducible_and_valid() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let seed = [0x33; 32];
    let ev = event_id(0x1a);
    let menu = OutcomeMenu::new(["gamma", "alpha", "beta"]).unwrap();
    assert_eq!(menu.labels(), &["alpha", "beta", "gamma"]);

    let mut oracle_a =
        LocalDualOracle::from_synthetic_seed(seed, dir_a.path().to_path_buf()).unwrap();
    let mut oracle_b =
        LocalDualOracle::from_synthetic_seed(seed, dir_b.path().to_path_buf()).unwrap();

    assert_eq!(oracle_a.keys(), oracle_b.keys());

    let ann_a = oracle_a.announce(ev, &menu, TEST_MATURITY).unwrap();
    let ann_b = oracle_b.announce(ev, &menu, TEST_MATURITY).unwrap();
    assert_eq!(ann_a, ann_b);
    assert_eq!(ann_a.dlc_tlv_hex(), ann_b.dlc_tlv_hex());

    let out_a = oracle_a.decide(ev, "beta").unwrap();
    let out_b = oracle_b.decide(ev, "beta").unwrap();
    assert_eq!(out_a, out_b);
    assert_eq!(out_a.dlc_tlv_hex(), out_b.dlc_tlv_hex());
    assert_eq!(out_a.label, "beta");

    let keys = oracle_a.keys();
    verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &ann_a, &out_a).unwrap();
}

#[test]
fn offline_ephemeral_dual_oracle_happy_path_and_distinct_nonces() {
    let dir = tempfile::tempdir().unwrap();
    let mut oracle = LocalDualOracle::new_ephemeral(dir.path().to_path_buf()).unwrap();
    let menu = OutcomeMenu::new(["outcome_a", "outcome_b"]).unwrap();

    let ev1 = event_id(0x01);
    let ev2 = event_id(0x02);
    let ann1 = oracle.announce(ev1, &menu, TEST_MATURITY).unwrap();
    let ann2 = oracle.announce(ev2, &menu, TEST_MATURITY).unwrap();

    // Distinct events must never share a classical DLC Schnorr nonce.
    assert_ne!(
        ann1.dlc.oracle_event.oracle_nonces,
        ann2.dlc.oracle_event.oracle_nonces
    );

    let out1 = oracle.decide(ev1, "outcome_a").unwrap();
    let out2 = oracle.decide(ev2, "outcome_b").unwrap();

    let keys = oracle.keys();
    verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev1, &ann1, &out1).unwrap();
    verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev2, &ann2, &out2).unwrap();
}

#[test]
fn offline_same_label_idempotency_and_conflicting_decision_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let seed = [0x55; 32];
    let ev = event_id(0x2b);
    let menu_a = OutcomeMenu::new(["alpha", "beta"]).unwrap();
    let menu_reordered = OutcomeMenu::new(["beta", "alpha"]).unwrap();
    let menu_conflict = OutcomeMenu::new(["alpha", "gamma"]).unwrap();

    let mut oracle = LocalDualOracle::from_synthetic_seed(seed, dir.path().to_path_buf()).unwrap();

    // Unannounced event cannot be decided.
    assert!(oracle.decide(ev, "alpha").is_err());

    // Announce is idempotent for the same canonical menu and maturity.
    let ann1 = oracle.announce(ev, &menu_a, TEST_MATURITY).unwrap();
    let ann2 = oracle.announce(ev, &menu_reordered, TEST_MATURITY).unwrap();
    assert_eq!(ann1, ann2);

    // Conflicting menu or maturity fails closed.
    assert!(oracle.announce(ev, &menu_conflict, TEST_MATURITY).is_err());
    assert!(oracle.announce(ev, &menu_a, TEST_MATURITY + 60).is_err());

    // Unannounced label fails closed and does NOT consume the event.
    assert!(oracle.decide(ev, "nonexistent").is_err());

    // First valid decision records DHC first and derives the matching DLC attestation.
    let out1 = oracle.decide(ev, "alpha").unwrap();
    // Same-label retry is idempotent and returns identical receipt & signature.
    let out2 = oracle.decide(ev, "alpha").unwrap();
    assert_eq!(out1, out2);

    // Conflicting label in the same session fails closed.
    assert!(oracle.decide(ev, "beta").is_err());

    // Simulated restart with the same seed and persisted decision directory:
    // same label remains idempotent; conflicting label still fails closed at hdk::oracle::decide.
    let mut restarted =
        LocalDualOracle::from_synthetic_seed(seed, dir.path().to_path_buf()).unwrap();
    let ann_restarted = restarted.announce(ev, &menu_a, TEST_MATURITY).unwrap();
    assert_eq!(ann_restarted, ann1);
    assert!(restarted.decide(ev, "beta").is_err());
    let out_restarted = restarted.decide(ev, "alpha").unwrap();
    assert_eq!(out_restarted, out1);
}

#[test]
fn validation_rejects_malformed_event_ids_and_menus() {
    // EventId strictly requires 64 lowercase hex characters.
    assert!(EventId::from_lowercase_hex("").is_err());
    assert!(EventId::from_lowercase_hex(&"a".repeat(63)).is_err());
    assert!(EventId::from_lowercase_hex(&"a".repeat(65)).is_err());
    assert!(EventId::from_lowercase_hex(&"A".repeat(64)).is_err());
    assert!(EventId::from_lowercase_hex(&format!("{}g", "a".repeat(63))).is_err());
    assert!(EventId::from_lowercase_hex(&"0123456789abcdef".repeat(4)).is_ok());

    // OutcomeMenu requires >= 2 unique non-empty strings.
    assert!(OutcomeMenu::new(["only_one"]).is_err());
    assert!(OutcomeMenu::new(["", "valid"]).is_err());
    assert!(OutcomeMenu::new(["dup", "dup"]).is_err());
}

// ============================================================================
// Wrong & Conflicting Evidence Verification Tests
// ============================================================================

#[test]
fn verifier_rejects_wrong_or_conflicting_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let mut oracle =
        LocalDualOracle::from_synthetic_seed([0x77; 32], dir.path().to_path_buf()).unwrap();
    let ev = event_id(0x44);
    let menu = OutcomeMenu::new(["alpha", "beta"]).unwrap();
    let ann = oracle.announce(ev, &menu, TEST_MATURITY).unwrap();
    let out = oracle.decide(ev, "alpha").unwrap();
    let keys = oracle.keys();

    // Baseline passes.
    verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &ann, &out).unwrap();

    // 1. Wrong pinned DHC key.
    let wrong_dhc_key = StatelessKey::from_seed(&[0x99; 48]).unwrap().public_key();
    assert!(verify_dual_announcement(wrong_dhc_key, keys.dlc_public_key, ev, &ann).is_err());
    assert!(verify_dual_outcome(wrong_dhc_key, keys.dlc_public_key, ev, &ann, &out).is_err());

    // 2. Wrong pinned DLC key.
    let secp = Secp256k1::new();
    let wrong_dlc_sk = SecretKey::from_slice(&[0x88; 32]).unwrap();
    let wrong_dlc_pk =
        XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(&secp, &wrong_dlc_sk)).0;
    assert!(verify_dual_announcement(keys.dhc_key, wrong_dlc_pk, ev, &ann).is_err());
    assert!(verify_dual_outcome(keys.dhc_key, wrong_dlc_pk, ev, &ann, &out).is_err());

    // 3. Tampered DHC announcement signature.
    let mut bad_dhc_sig_ann = ann.clone();
    bad_dhc_sig_ann.dhc.signature.0[0] ^= 0xff;
    assert!(
        verify_dual_announcement(keys.dhc_key, keys.dlc_public_key, ev, &bad_dhc_sig_ann).is_err()
    );

    // 4. Tampered DLC announcement signature.
    let mut bad_dlc_sig_ann = ann.clone();
    let mut sig_bytes = *bad_dlc_sig_ann.dlc.announcement_signature.as_ref();
    sig_bytes[10] ^= 0x01;
    bad_dlc_sig_ann.dlc.announcement_signature =
        ddk_dlc::secp256k1_zkp::schnorr::Signature::from_slice(&sig_bytes).unwrap();
    assert!(
        verify_dual_announcement(keys.dhc_key, keys.dlc_public_key, ev, &bad_dlc_sig_ann).is_err()
    );

    // 5. Mismatched event ID.
    assert!(
        verify_dual_announcement(keys.dhc_key, keys.dlc_public_key, event_id(0x45), &ann).is_err()
    );

    // 6. Tampered DHC opening preimage (wrong SHA-256 hash).
    let mut bad_opening = out.clone();
    if let Receipt::Event { opening, .. } = &mut bad_opening.dhc_receipt {
        opening[0] ^= 0xff;
    }
    assert!(
        verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &ann, &bad_opening).is_err()
    );

    // 7. Non-enumerated DHC receipt (Timeout).
    let mut timeout_out = out.clone();
    timeout_out.dhc_receipt = Receipt::Timeout;
    assert!(
        verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &ann, &timeout_out).is_err()
    );

    // 8. Conflicting labels: valid DHC receipt for "alpha" paired with a valid DLC attestation
    //    for "beta" (from a separate synthetic oracle initialized on the same event/menu).
    let dir_conflict = tempfile::tempdir().unwrap();
    let mut conflict_oracle =
        LocalDualOracle::from_synthetic_seed([0x77; 32], dir_conflict.path().to_path_buf())
            .unwrap();
    let conflict_ann = conflict_oracle.announce(ev, &menu, TEST_MATURITY).unwrap();
    assert_eq!(conflict_ann, ann);
    let beta_out = conflict_oracle.decide(ev, "beta").unwrap();
    let mismatched_pair = DualOutcome {
        event_id: ev,
        label: "alpha".to_owned(),
        dhc_receipt: out.dhc_receipt.clone(),
        dlc_attestation: beta_out.dlc_attestation.clone(),
    };
    assert!(
        verify_dual_outcome(
            keys.dhc_key,
            keys.dlc_public_key,
            ev,
            &ann,
            &mismatched_pair
        )
        .is_err()
    );

    // 9. Wrong DLC attestation event ID.
    let mut bad_att_event = out.clone();
    bad_att_event.dlc_attestation.event_id = event_id(0x46).to_hex();
    assert!(
        verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &ann, &bad_att_event).is_err()
    );

    // 10. Tampered DLC attestation signature.
    let mut bad_att_sig = out.clone();
    let mut att_sig_bytes = *bad_att_sig.dlc_attestation.signatures[0].as_ref();
    att_sig_bytes[40] ^= 0x01;
    bad_att_sig.dlc_attestation.signatures[0] =
        ddk_dlc::secp256k1_zkp::schnorr::Signature::from_slice(&att_sig_bytes).unwrap();
    assert!(
        verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &ann, &bad_att_sig).is_err()
    );

    // 11. Valid Schnorr signature signed with a DIFFERENT nonce than announced.
    let rogue_nonce_sk = SecretKey::from_slice(&[0xab; 32]).unwrap();
    let rogue_kp = Keypair::from_secret_key(&secp, &wrong_dlc_sk);
    let rogue_sig = secp_utils::schnorrsig_sign_with_nonce(
        &secp,
        &tagged_attestation_msg("alpha"),
        &rogue_kp,
        &rogue_nonce_sk.secret_bytes(),
    );
    let mut bad_nonce_out = out.clone();
    bad_nonce_out.dlc_attestation = OracleAttestation {
        event_id: ev.to_hex(),
        oracle_public_key: keys.dlc_public_key,
        signatures: vec![rogue_sig],
        outcomes: vec!["alpha".to_owned()],
    };
    assert!(
        verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &ann, &bad_nonce_out).is_err()
    );
}

// ============================================================================
// Faithful Local Loopback DHC HTTP Service Fixture (127.0.0.1:0)
// ============================================================================

#[derive(Clone, Debug)]
struct ObservedRequest {
    method: String,
    path: String,
    had_authorization: bool,
}

#[derive(Default)]
struct ServerOverrides {
    override_key: Option<DhcKey>,
    override_announcement: Option<DhcAnnouncement>,
    override_receipt: Option<Receipt>,
    chunked_responses: bool,
}

struct MockDhcServerState {
    admin_token: String,
    signer: StatelessKey,
    hmac_key: Digest,
    decision_dir: std::path::PathBuf,
    announcements: BTreeMap<String, (Vec<String>, DhcAnnouncement)>,
    receipts: BTreeMap<String, (String, Receipt)>,
    observed_requests: Vec<ObservedRequest>,
    overrides: ServerOverrides,
}

struct LocalDhcHttpFixture {
    addr: SocketAddr,
    admin_token: String,
    state: Arc<Mutex<MockDhcServerState>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    _temp_dir: tempfile::TempDir,
}

impl LocalDhcHttpFixture {
    fn start(seed_byte: u8) -> Self {
        let temp_dir = tempfile::tempdir().unwrap();
        let signer = StatelessKey::from_seed(&[seed_byte; 48]).unwrap();
        let hmac_key = [seed_byte.wrapping_add(1); 32];
        let admin_token = format!("synthetic-test-token-{seed_byte:02x}");

        let state = Arc::new(Mutex::new(MockDhcServerState {
            admin_token: admin_token.clone(),
            signer,
            hmac_key,
            decision_dir: temp_dir.path().to_path_buf(),
            announcements: BTreeMap::new(),
            receipts: BTreeMap::new(),
            observed_requests: Vec::new(),
            overrides: ServerOverrides::default(),
        }));

        // Bind exclusively to loopback on an OS-assigned ephemeral port (zero conflict).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let state_bg = Arc::clone(&state);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        handle_http_connection(stream, &state_bg);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            admin_token,
            state,
            stop,
            handle: Some(handle),
            _temp_dir: temp_dir,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn dhc_key(&self) -> DhcKey {
        self.state.lock().unwrap().signer.public_key()
    }

    fn raw_opening(&self, ev: EventId, label: &str) -> Digest {
        let st = self.state.lock().unwrap();
        oracle::opening(&st.hmac_key, ev.as_bytes(), label)
    }

    fn post_json(&self, path: &str, token: Option<&str>, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(self.addr).unwrap();
        let auth_hdr = match token {
            Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
            None => String::new(),
        };
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\n{auth_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.addr,
            body.len()
        );
        stream.write_all(req.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, resp_body.to_owned())
    }

    fn clear_observed(&self) {
        self.state.lock().unwrap().observed_requests.clear();
    }

    fn observed(&self) -> Vec<ObservedRequest> {
        self.state.lock().unwrap().observed_requests.clone()
    }
}

impl Drop for LocalDhcHttpFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_http_connection(mut stream: TcpStream, state: &Arc<Mutex<MockDhcServerState>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_owned();
    let path = parts[1].to_owned();

    let mut content_length = 0usize;
    let mut authorization: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("authorization") {
                authorization = Some(v.trim().to_owned());
            }
        }
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 && reader.read_exact(&mut body).is_err() {
        return;
    }

    let mut st = state.lock().unwrap();
    st.observed_requests.push(ObservedRequest {
        method: method.clone(),
        path: path.clone(),
        had_authorization: authorization.is_some(),
    });
    let chunked = st.overrides.chunked_responses;

    let (status, reason, resp_body) =
        dispatch_mock_request(&mut st, &method, &path, authorization.as_deref(), &body);
    drop(st);

    let resp = if chunked {
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            resp_body.len(),
            resp_body
        )
    } else {
        format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            resp_body.len(),
            resp_body
        )
    };
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

#[derive(Deserialize)]
struct PostAnnouncementBody {
    labels: Vec<String>,
}

#[derive(Deserialize)]
struct PostReceiptBody {
    label: String,
}

fn dispatch_mock_request(
    st: &mut MockDhcServerState,
    method: &str,
    path: &str,
    authorization: Option<&str>,
    body: &[u8],
) -> (u16, &'static str, String) {
    if method == "GET" && path == "/v1/key" {
        let key = st
            .overrides
            .override_key
            .unwrap_or_else(|| st.signer.public_key());
        return (200, "OK", serde_json::to_string(&key).unwrap());
    }

    let Some(rest) = path.strip_prefix("/v1/events/") else {
        return (404, "Not Found", r#"{"error":"not found"}"#.into());
    };
    let Some((event_hex, leaf)) = rest.split_once('/') else {
        return (404, "Not Found", r#"{"error":"not found"}"#.into());
    };
    let Ok(ev) = EventId::from_lowercase_hex(event_hex) else {
        return (400, "Bad Request", r#"{"error":"invalid event id"}"#.into());
    };

    match (method, leaf) {
        ("GET", "announcement") => {
            if let Some(over) = &st.overrides.override_announcement {
                return (200, "OK", serde_json::to_string(over).unwrap());
            }
            match st.announcements.get(event_hex) {
                Some((_, ann)) => (200, "OK", serde_json::to_string(ann).unwrap()),
                None => (
                    404,
                    "Not Found",
                    r#"{"error":"announcement not found"}"#.into(),
                ),
            }
        }
        ("GET", "receipt") => {
            if let Some(over) = &st.overrides.override_receipt {
                return (200, "OK", serde_json::to_string(over).unwrap());
            }
            match st.receipts.get(event_hex) {
                Some((_, receipt)) => (200, "OK", serde_json::to_string(receipt).unwrap()),
                None => (404, "Not Found", r#"{"error":"receipt not found"}"#.into()),
            }
        }
        ("POST", "announcement") => {
            let expected_auth = format!("Bearer {}", st.admin_token);
            if authorization != Some(expected_auth.as_str()) {
                return (401, "Unauthorized", r#"{"error":"unauthorized"}"#.into());
            }
            let Ok(req) = serde_json::from_slice::<PostAnnouncementBody>(body) else {
                return (400, "Bad Request", r#"{"error":"invalid json"}"#.into());
            };
            let Ok(menu) = OutcomeMenu::new(req.labels) else {
                return (400, "Bad Request", r#"{"error":"invalid labels"}"#.into());
            };
            let canonical = menu.labels().to_vec();
            if let Some((existing_labels, existing_ann)) = st.announcements.get(event_hex) {
                if *existing_labels == canonical {
                    return (200, "OK", serde_json::to_string(existing_ann).unwrap());
                }
                return (409, "Conflict", r#"{"error":"conflicting labels"}"#.into());
            }
            let ann = oracle::announce(&st.hmac_key, &st.signer, ev.as_bytes(), canonical.iter())
                .unwrap();
            st.announcements
                .insert(event_hex.to_owned(), (canonical, ann.clone()));
            (200, "OK", serde_json::to_string(&ann).unwrap())
        }
        ("POST", "receipt") => {
            let expected_auth = format!("Bearer {}", st.admin_token);
            if authorization != Some(expected_auth.as_str()) {
                return (401, "Unauthorized", r#"{"error":"unauthorized"}"#.into());
            }
            let Ok(req) = serde_json::from_slice::<PostReceiptBody>(body) else {
                return (400, "Bad Request", r#"{"error":"invalid json"}"#.into());
            };
            let Some((_, ann)) = st.announcements.get(event_hex).cloned() else {
                return (
                    404,
                    "Not Found",
                    r#"{"error":"event not announced"}"#.into(),
                );
            };
            if !ann.commitments.contains_key(&req.label) {
                return (
                    400,
                    "Bad Request",
                    r#"{"error":"unannounced label"}"#.into(),
                );
            }
            if let Some((existing_label, existing_receipt)) = st.receipts.get(event_hex) {
                if *existing_label == req.label {
                    return (200, "OK", serde_json::to_string(existing_receipt).unwrap());
                }
                return (
                    409,
                    "Conflict",
                    r#"{"error":"conflicting decision"}"#.into(),
                );
            }
            let opening = oracle::decide(
                &st.decision_dir,
                &st.hmac_key,
                ev.as_bytes(),
                &req.label,
                &ann.commitments,
            )
            .unwrap();
            let receipt = Receipt::Event {
                label: req.label.clone(),
                opening,
            };
            st.receipts
                .insert(event_hex.to_owned(), (req.label, receipt.clone()));
            (200, "OK", serde_json::to_string(&receipt).unwrap())
        }
        _ => (
            405,
            "Method Not Allowed",
            r#"{"error":"method not allowed"}"#.into(),
        ),
    }
}

// ============================================================================
// Loopback HTTP Service Integration & Adversarial Tests
// ============================================================================

#[test]
fn http_loopback_read_only_consumer_happy_path_and_idempotency() {
    let server = LocalDhcHttpFixture::start(0x21);
    let ev = event_id(0xaa);
    let ann_path = format!("/v1/events/{ev}/announcement");
    let rec_path = format!("/v1/events/{ev}/receipt");

    // Verify admin POST contract: 401 without token, 200 on valid POST, idempotent retry, 409 conflict.
    assert_eq!(
        server
            .post_json(&ann_path, None, r#"{"labels":["a","b"]}"#)
            .0,
        401
    );
    assert_eq!(
        server
            .post_json(
                &ann_path,
                Some(&server.admin_token),
                r#"{"labels":["b","a"]}"#
            )
            .0,
        200
    );
    assert_eq!(
        server
            .post_json(
                &ann_path,
                Some(&server.admin_token),
                r#"{"labels":["a","b"]}"#
            )
            .0,
        200
    );
    assert_eq!(
        server
            .post_json(
                &ann_path,
                Some(&server.admin_token),
                r#"{"labels":["a","c"]}"#
            )
            .0,
        409
    );

    // Clear request log before read-only consumer runs.
    server.clear_observed();

    let client = LoopbackDhcClient::new(&server.base_url()).unwrap();
    let state_dir = tempfile::tempdir().unwrap();
    let pinned_key = server.dhc_key();
    let mut companion = CompanionDlcOracle::from_synthetic_seed(
        [0x61; 32],
        pinned_key,
        Some(state_dir.path().to_path_buf()),
    )
    .unwrap();

    // Consumer fetches & pins announcement; receipt is 404 before decision.
    let ann1 = companion
        .fetch_and_pin_announcement(&client, ev, TEST_MATURITY)
        .unwrap();
    let ann2 = companion
        .fetch_and_pin_announcement(&client, ev, TEST_MATURITY)
        .unwrap();
    assert_eq!(ann1, ann2);

    let err = client.get_receipt(ev).unwrap_err();
    assert!(matches!(err, HttpError::Status { status: 404, .. }));

    // Assert every consumer call so far was strictly read-only GET with no Authorization header.
    let observed_before = server.observed();
    assert!(!observed_before.is_empty());
    for req in &observed_before {
        assert_eq!(req.method, "GET");
        assert!(!req.had_authorization);
    }

    // Operator posts decision via admin endpoint (idempotent + 409 conflict).
    assert_eq!(server.post_json(&rec_path, None, r#"{"label":"a"}"#).0, 401);
    assert_eq!(
        server
            .post_json(&rec_path, Some(&server.admin_token), r#"{"label":"a"}"#)
            .0,
        200
    );
    assert_eq!(
        server
            .post_json(&rec_path, Some(&server.admin_token), r#"{"label":"a"}"#)
            .0,
        200
    );
    assert_eq!(
        server
            .post_json(&rec_path, Some(&server.admin_token), r#"{"label":"b"}"#)
            .0,
        409
    );

    server.clear_observed();

    // Consumer fetches verified receipt and derives classical DLC attestation ONCE (idempotent).
    let out1 = companion.fetch_and_attest(&client, ev).unwrap();
    let out2 = companion.fetch_and_attest(&client, ev).unwrap();
    assert_eq!(out1, out2);
    assert_eq!(out1.label, "a");

    let keys = companion.keys();
    verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &ann1, &out1).unwrap();

    // Assert consumer sent only GET /v1/events/{ev}/receipt with zero Authorization headers.
    let observed_after = server.observed();
    assert_eq!(observed_after.len(), 2);
    for req in &observed_after {
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, rec_path);
        assert!(!req.had_authorization);
    }
}

#[test]
fn http_consumer_rejects_wrong_key_tampered_payloads_and_equivocation() {
    let server = LocalDhcHttpFixture::start(0x22);
    let ev = event_id(0xbb);
    let ann_path = format!("/v1/events/{ev}/announcement");
    let rec_path = format!("/v1/events/{ev}/receipt");

    assert_eq!(
        server
            .post_json(
                &ann_path,
                Some(&server.admin_token),
                r#"{"labels":["alpha","beta"]}"#
            )
            .0,
        200
    );
    assert_eq!(
        server
            .post_json(&rec_path, Some(&server.admin_token), r#"{"label":"alpha"}"#)
            .0,
        200
    );

    let client = LoopbackDhcClient::new(&server.base_url()).unwrap();
    let real_key = server.dhc_key();

    // 1. Wrong independently pinned key is rejected.
    let wrong_key = StatelessKey::from_seed(&[0xfe; 48]).unwrap().public_key();
    let mut wrong_key_companion = CompanionDlcOracle::new_ephemeral(wrong_key, None).unwrap();
    assert!(
        wrong_key_companion
            .fetch_and_pin_announcement(&client, ev, TEST_MATURITY)
            .is_err()
    );

    // 2. Server tampering with announcement signature is rejected.
    let valid_ann = client.get_announcement(ev).unwrap();
    let mut forged_ann = valid_ann.clone();
    forged_ann.signature.0[0] ^= 0xff;
    server.state.lock().unwrap().overrides.override_announcement = Some(forged_ann);
    let mut companion_forged = CompanionDlcOracle::new_ephemeral(real_key, None).unwrap();
    assert!(
        companion_forged
            .fetch_and_pin_announcement(&client, ev, TEST_MATURITY)
            .is_err()
    );
    server.state.lock().unwrap().overrides.override_announcement = None;

    // 3. Server tampering with receipt opening preimage is rejected.
    let state_dir = tempfile::tempdir().unwrap();
    let mut companion = CompanionDlcOracle::from_synthetic_seed(
        [0x62; 32],
        real_key,
        Some(state_dir.path().to_path_buf()),
    )
    .unwrap();
    let dual_ann = companion
        .fetch_and_pin_announcement(&client, ev, TEST_MATURITY)
        .unwrap();

    let mut bad_receipt = client.get_receipt(ev).unwrap();
    if let Receipt::Event { opening, .. } = &mut bad_receipt {
        opening[0] ^= 0x55;
    }
    server.state.lock().unwrap().overrides.override_receipt = Some(bad_receipt);
    assert!(companion.fetch_and_attest(&client, ev).is_err());
    server.state.lock().unwrap().overrides.override_receipt = None;

    // 4. First valid receipt ("alpha") succeeds.
    let out_alpha = companion.fetch_and_attest(&client, ev).unwrap();
    let keys = companion.keys();
    verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &dual_ann, &out_alpha).unwrap();

    // 5. Upstream equivocation defense: even if the server later serves a GENUINELY VALID
    //    SHA-256 opening for "beta" on the same event, the companion MUST refuse to attest
    //    a second label so the classical DLC Schnorr nonce is NEVER reused.
    let valid_beta_opening = server.raw_opening(ev, "beta");
    server.state.lock().unwrap().overrides.override_receipt = Some(Receipt::Event {
        label: "beta".to_owned(),
        opening: valid_beta_opening,
    });
    assert!(companion.fetch_and_attest(&client, ev).is_err());

    // Even after a simulated restart with the same seed and state_dir, the durable
    // single-decision record blocks the equivocating "beta" opening!
    let mut restarted = CompanionDlcOracle::from_synthetic_seed(
        [0x62; 32],
        real_key,
        Some(state_dir.path().to_path_buf()),
    )
    .unwrap();
    let restarted_ann = restarted
        .fetch_and_pin_announcement(&client, ev, TEST_MATURITY)
        .unwrap();
    assert_eq!(restarted_ann, dual_ann);
    assert!(restarted.fetch_and_attest(&client, ev).is_err());

    // Restoring the original "alpha" receipt remains idempotent after restart.
    server.state.lock().unwrap().overrides.override_receipt = None;
    let out_alpha_restarted = restarted.fetch_and_attest(&client, ev).unwrap();
    assert_eq!(out_alpha_restarted, out_alpha);
}

#[test]
fn http_client_handles_chunked_encoding_and_rejects_non_loopback_urls() {
    for bad_url in [
        "https://127.0.0.1:8080",
        "http://example.com:8080",
        "http://192.168.1.10:8080",
        "http://10.0.0.1:8080",
        "http://0.0.0.0:8080",
        "http://user:pass@127.0.0.1:8080",
        "http://127.0.0.1:8080/?foo=bar",
        "http://127.0.0.1:8080/#frag",
        "http://127.0.0.1:8080/v1",
        "http://127.0.0.1:0",
        "http://[2001:db8::1]:8080",
    ] {
        assert!(
            LoopbackDhcClient::new(bad_url).is_err(),
            "expected non-loopback or invalid URL {bad_url:?} to be rejected"
        );
    }

    let server = LocalDhcHttpFixture::start(0x23);
    server.state.lock().unwrap().overrides.chunked_responses = true;
    let ev = event_id(0xcc);
    assert_eq!(
        server
            .post_json(
                &format!("/v1/events/{ev}/announcement"),
                Some(&server.admin_token),
                r#"{"labels":["left","right"]}"#
            )
            .0,
        200
    );
    assert_eq!(
        server
            .post_json(
                &format!("/v1/events/{ev}/receipt"),
                Some(&server.admin_token),
                r#"{"label":"right"}"#
            )
            .0,
        200
    );

    let client = LoopbackDhcClient::new(&server.base_url()).unwrap();
    let mut companion = CompanionDlcOracle::new_ephemeral(server.dhc_key(), None).unwrap();
    let ann = companion
        .fetch_and_pin_announcement(&client, ev, TEST_MATURITY)
        .unwrap();
    let out = companion.fetch_and_attest(&client, ev).unwrap();
    let keys = companion.keys();
    verify_dual_outcome(keys.dhc_key, keys.dlc_public_key, ev, &ann, &out).unwrap();
}

// ============================================================================
// CLI Smoke Tests (`demo` and `consume`)
// ============================================================================

#[derive(Deserialize)]
struct CliDemoOutput {
    mode: String,
    keys: DualKeys,
    announcement: DualAnnouncement,
    dlc_announcement_tlv_hex: String,
    outcome: DualOutcome,
    dlc_attestation_tlv_hex: String,
    verified: bool,
}

#[derive(Deserialize)]
struct CliConsumeOutput {
    mode: String,
    keys: DualKeys,
    announcement: DualAnnouncement,
    dlc_announcement_tlv_hex: String,
    outcome: Option<DualOutcome>,
    dlc_attestation_tlv_hex: Option<String>,
    verified: bool,
}

#[test]
fn cli_demo_and_consume_output_verified_json() {
    let bin = env!("CARGO_BIN_EXE_dual-oracle-example");

    // 1. Offline deterministic `demo` produces identical output across two runs.
    let run1 = Command::new(bin)
        .args(["demo", "--outcome", "beta"])
        .output()
        .unwrap();
    assert!(
        run1.status.success(),
        "demo stderr: {}",
        String::from_utf8_lossy(&run1.stderr)
    );
    let run2 = Command::new(bin)
        .args(["demo", "--outcome", "beta"])
        .output()
        .unwrap();
    assert!(run2.status.success());
    assert_eq!(run1.stdout, run2.stdout);

    let demo: CliDemoOutput = serde_json::from_slice(&run1.stdout).unwrap();
    assert_eq!(demo.mode, "offline-deterministic-demo");
    assert!(demo.verified);
    assert_eq!(demo.outcome.label, "beta");
    assert_eq!(
        demo.dlc_announcement_tlv_hex,
        demo.announcement.dlc_tlv_hex()
    );
    assert_eq!(demo.dlc_attestation_tlv_hex, demo.outcome.dlc_tlv_hex());
    verify_dual_outcome(
        demo.keys.dhc_key,
        demo.keys.dlc_public_key,
        demo.announcement.event_id,
        &demo.announcement,
        &demo.outcome,
    )
    .unwrap();

    // 2. Read-only `consume` against the local loopback HTTP fixture:
    //    first --announcement-only before receipt, then full consume after receipt.
    let server = LocalDhcHttpFixture::start(0x24);
    let ev = event_id(0xdd);
    assert_eq!(
        server
            .post_json(
                &format!("/v1/events/{ev}/announcement"),
                Some(&server.admin_token),
                r#"{"labels":["east","west"]}"#
            )
            .0,
        200
    );
    server.clear_observed();

    let state_dir = tempfile::tempdir().unwrap();
    let dhc_key_hex = hex::encode(server.dhc_key().0);
    let seed_hex = "99".repeat(32);

    let pre = Command::new(bin)
        .env_remove("DHC_ADMIN_TOKEN")
        .args([
            "consume",
            "--base-url",
            &server.base_url(),
            "--dhc-key",
            &dhc_key_hex,
            "--event",
            &ev.to_hex(),
            "--seed-hex",
            &seed_hex,
            "--state-dir",
            state_dir.path().to_str().unwrap(),
            "--announcement-only",
        ])
        .output()
        .unwrap();
    assert!(
        pre.status.success(),
        "consume --announcement-only stderr: {}",
        String::from_utf8_lossy(&pre.stderr)
    );
    let pre_json: CliConsumeOutput = serde_json::from_slice(&pre.stdout).unwrap();
    assert_eq!(pre_json.mode, "loopback-read-only-consumer");
    assert!(pre_json.verified);
    assert!(pre_json.outcome.is_none());

    // Admin posts receipt on the service.
    assert_eq!(
        server
            .post_json(
                &format!("/v1/events/{ev}/receipt"),
                Some(&server.admin_token),
                r#"{"label":"west"}"#
            )
            .0,
        200
    );
    server.clear_observed();

    // Consumer runs again with the same seed + state-dir and derives the matching DLC attestation.
    let full = Command::new(bin)
        .env_remove("DHC_ADMIN_TOKEN")
        .args([
            "consume",
            "--base-url",
            &server.base_url(),
            "--dhc-key",
            &dhc_key_hex,
            "--event",
            &ev.to_hex(),
            "--seed-hex",
            &seed_hex,
            "--state-dir",
            state_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        full.status.success(),
        "consume stderr: {}",
        String::from_utf8_lossy(&full.stderr)
    );
    let full_json: CliConsumeOutput = serde_json::from_slice(&full.stdout).unwrap();
    assert!(full_json.verified);
    assert_eq!(full_json.keys, pre_json.keys);
    assert_eq!(full_json.announcement, pre_json.announcement);
    assert_eq!(
        full_json.dlc_announcement_tlv_hex,
        pre_json.dlc_announcement_tlv_hex
    );
    let outcome = full_json.outcome.expect("expected outcome");
    assert_eq!(outcome.label, "west");
    assert_eq!(
        full_json.dlc_attestation_tlv_hex.as_deref(),
        Some(outcome.dlc_tlv_hex().as_str())
    );
    verify_dual_outcome(
        full_json.keys.dhc_key,
        full_json.keys.dlc_public_key,
        ev,
        &full_json.announcement,
        &outcome,
    )
    .unwrap();

    // Verify CLI consumer sent strictly read-only GETs with no Authorization header.
    let observed = server.observed();
    assert_eq!(observed.len(), 3);
    for req in &observed {
        assert_eq!(req.method, "GET");
        assert!(!req.had_authorization);
    }
}
