use anyhow::{Context, Result};
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, WPubkeyHash, hashes::Hash};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Reserve, Terms, disjoint,
        events::{Policy, Receipt},
        funding::{Funding, create_dhc_splice_input},
    },
    ladder,
    oracle::{Announcement, Digest},
    p2mr::Profile,
    signing::{ExitSigner, Key, Mode, StatelessKey},
};
use reqwest::blocking::{Client, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    env,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::Barrier,
    thread,
};

const TOKEN: &str = "test-only-synthetic-bearer-token-32";

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExclusiveGroupResponse {
    events: [String; 2],
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExclusiveReceiptResponse {
    event: String,
    receipt: Receipt,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct StageReceiptResponse {
    main: Receipt,
    #[serde(default)]
    winner: Option<Receipt>,
}

struct Server {
    child: Child,
    base: String,
    client: Client,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    fn start() -> Result<Self> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_dhc-oracle"))
            .env(
                "DHC_DATABASE_URL",
                env::var("DHC_TEST_DATABASE_URL")
                    .context("point DHC_TEST_DATABASE_URL at a disposable PostgreSQL database")?,
            )
            .env("DHC_PORT", "0")
            .env("DHC_ADMIN_TOKEN", TOKEN)
            .stdout(Stdio::piped())
            .spawn()?;
        let base = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .next()
            .context("oracle startup failed")??;
        Ok(Self {
            child,
            base: format!("{base}/v1"),
            client: Client::builder().no_proxy().build()?,
        })
    }

    fn get(&self, path: &str) -> Result<Response> {
        Ok(self.client.get(format!("{}{path}", self.base)).send()?)
    }

    fn post(&self, path: &str, body: &Value) -> Result<Response> {
        Ok(self
            .client
            .post(format!("{}{path}", self.base))
            .bearer_auth(TOKEN)
            .json(body)
            .send()?)
    }

    fn assert_unauthorized_and_absent(&self, path: &str, body: &Value) -> Result<()> {
        let req = self.client.post(format!("{}{path}", self.base)).json(body);
        assert_eq!(req.try_clone().unwrap().send()?.status(), 401);
        assert_eq!(req.bearer_auth("wrong").send()?.status(), 401);
        assert_eq!(self.get(path)?.status(), 404);
        Ok(())
    }
}

fn random_id() -> Result<Digest> {
    let mut id = [0u8; 32];
    getrandom::fill(&mut id)?;
    Ok(id)
}

fn p2wpkh(tag: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20]))
}

#[test]
fn decide_once_across_processes_and_settle_after_restart() -> Result<()> {
    for numeric in [false, true] {
        let id = random_id()?;
        let event = format!("/events/{}", hex::encode(id));
        let announce = format!("{event}/announcement");
        let decide = format!("{event}/receipt");
        let a = Server::start()?;
        let b = Server::start()?;
        let key: Key = a.get("/key")?.json()?;
        let (menu, retry, changed, choices, invalid) = if numeric {
            (
                json!({"bits":8}),
                json!({"bits":8}),
                json!({"bits":9}),
                [json!({"value":42}), json!({"value":255})],
                json!({"value":256}),
            )
        } else {
            (
                json!({"labels":["0","1"]}),
                json!({"labels":["1","0"]}),
                json!({"labels":["0","2"]}),
                [json!({"label":"0"}), json!({"label":"1"})],
                json!({"label":"2"}),
            )
        };
        for (path, body) in [(&announce, &menu), (&decide, &choices[0])] {
            a.assert_unauthorized_and_absent(path, body)?;
        }
        assert_eq!(a.post(&decide, &choices[0])?.status(), 404);
        for bad in [
            json!({"bits":64}),
            json!({"labels":["a","a"]}),
            json!({"bits":8,"labels":["0","1"]}),
        ] {
            assert_eq!(a.post(&announce, &bad)?.status(), 400);
        }
        let signed: Announcement = a.post(&announce, &menu)?.error_for_status()?.json()?;
        signed.verify(key, &id)?;
        assert_eq!(b.post(&announce, &retry)?.json::<Announcement>()?, signed);
        assert_eq!(b.post(&announce, &changed)?.status(), 409);
        let alternate = if numeric {
            json!({"labels":["0","1"]})
        } else {
            json!({"bits":8})
        };
        assert_eq!(b.post(&announce, &alternate)?.status(), 409);
        assert_eq!(b.post(&decide, &invalid)?.status(), 400);
        assert_eq!(
            a.client
                .post(format!("{}{decide}", a.base))
                .json(&choices[0])
                .send()?
                .status(),
            401
        );
        assert_eq!(a.get(&decide)?.status(), 404);

        let barrier = Barrier::new(2);
        let race = |server: &Server, index: usize| {
            barrier.wait();
            server.post(&decide, &choices[index])
        };
        let [first, second] = thread::scope(|s| {
            let other = s.spawn(|| race(&b, 1));
            [race(&a, 0), other.join().unwrap()]
        });
        let [first, second] = [first?, second?];
        let (winner, ok, conflict) = if first.status() == 200 {
            (0, first, second)
        } else {
            (1, second, first)
        };
        assert_eq!(ok.status(), 200);
        assert_eq!(conflict.status(), 409);
        assert!(conflict.bytes()?.is_empty());
        let receipt: Receipt = ok.json()?;
        drop(a);
        drop(b);

        let restarted = Server::start()?;
        assert_eq!(restarted.get("/key")?.json::<Key>()?, key);
        assert_eq!(restarted.get(&announce)?.json::<Announcement>()?, signed);
        assert_eq!(restarted.get(&decide)?.json::<Receipt>()?, receipt);
        assert_eq!(
            restarted
                .post(&decide, &choices[winner])?
                .json::<Receipt>()?,
            receipt
        );
        assert_eq!(restarted.post(&decide, &choices[1 - winner])?.status(), 409);
        settle(id, key, signed, numeric, &receipt, winner)?;
    }
    Ok(())
}

#[test]
fn exclusive_pair_enforces_mutual_exclusion_and_settles_top_up() -> Result<()> {
    let a = Server::start()?;
    let b = Server::start()?;
    let key: Key = a.get("/key")?.json()?;

    // Exercise three race patterns across mutually exclusive pairs:
    // 0: group endpoint vs group endpoint
    // 1: legacy single-event endpoint vs legacy single-event endpoint
    // 2: legacy single-event endpoint vs group endpoint
    for mode in 0..3 {
        let old_id = random_id()?;
        let new_id = random_id()?;
        let third_id = random_id()?;
        let group_id = random_id()?;
        let old_hex = hex::encode(old_id);
        let new_hex = hex::encode(new_id);
        let third_hex = hex::encode(third_id);
        let group_path = format!("/exclusive/{}", hex::encode(group_id));
        let group_receipt_path = format!("{group_path}/receipt");
        let old_ann_path = format!("/events/{old_hex}/announcement");
        let new_ann_path = format!("/events/{new_hex}/announcement");
        let old_rcpt_path = format!("/events/{old_hex}/receipt");
        let new_rcpt_path = format!("/events/{new_hex}/receipt");

        let menu = json!({"labels": ["released", "liquidated-by-a", "liquidated-by-b"]});
        let pair_body = json!({"events": [&old_hex, &new_hex]});
        let decide_old_group = json!({"event": &old_hex, "label": "released"});
        let decide_new_group = json!({"event": &new_hex, "label": "liquidated-by-a"});

        if mode == 0 {
            a.assert_unauthorized_and_absent(&group_path, &pair_body)?;
            a.assert_unauthorized_and_absent(&group_receipt_path, &decide_old_group)?;
            // Bad inputs and unannounced events.
            assert_eq!(
                a.post(&group_path, &json!({"events": [&old_hex, &old_hex]}))?
                    .status(),
                400
            );
            assert_eq!(
                a.post(&group_path, &json!({"events": ["not-hex", &new_hex]}))?
                    .status(),
                400
            );
            assert_eq!(
                a.post(
                    &group_path,
                    &json!({"events": [&old_hex, &new_hex], "extra": 1})
                )?
                .status(),
                400
            );
            assert_eq!(a.post(&group_path, &pair_body)?.status(), 404);
            assert_eq!(
                a.post(&group_receipt_path, &decide_old_group)?.status(),
                404
            );
        }

        let old_ann: Announcement = a.post(&old_ann_path, &menu)?.error_for_status()?.json()?;
        // Only one event announced so far -> grouping still returns 404.
        assert_eq!(a.post(&group_path, &pair_body)?.status(), 404);
        let new_ann: Announcement = b.post(&new_ann_path, &menu)?.error_for_status()?.json()?;
        a.post(&format!("/events/{third_hex}/announcement"), &menu)?
            .error_for_status()?;

        // Create group with reversed/uppercase order; response is canonical ascending order.
        let mut expected = [old_hex.clone(), new_hex.clone()];
        expected.sort();
        let created: ExclusiveGroupResponse = a
            .post(
                &group_path,
                &json!({"events": [new_hex.to_uppercase(), old_hex.clone()]}),
            )?
            .error_for_status()?
            .json()?;
        assert_eq!(created.events, expected);
        // Idempotent retry on another process in the opposite order.
        assert_eq!(
            b.post(&group_path, &pair_body)?
                .error_for_status()?
                .json::<ExclusiveGroupResponse>()?,
            created
        );
        assert_eq!(
            b.get(&group_path)?
                .error_for_status()?
                .json::<ExclusiveGroupResponse>()?,
            created
        );
        // Conflicting group definition on the same group_id is rejected.
        assert_eq!(
            b.post(&group_path, &json!({"events": [&old_hex, &third_hex]}))?
                .status(),
            409
        );
        // Non-member event or invalid label on an undecided group returns 400.
        assert_eq!(
            a.post(
                &group_receipt_path,
                &json!({"event": &third_hex, "label": "released"})
            )?
            .status(),
            400
        );
        assert_eq!(
            a.post(
                &group_receipt_path,
                &json!({"event": &old_hex, "label": "unknown"})
            )?
            .status(),
            400
        );

        let barrier = Barrier::new(2);
        let [first, second] = thread::scope(|s| {
            let other = s.spawn(|| {
                barrier.wait();
                match mode {
                    0 | 2 => b.post(&group_receipt_path, &decide_new_group),
                    1 => b.post(&new_rcpt_path, &json!({"label": "liquidated-by-a"})),
                    _ => unreachable!(),
                }
            });
            barrier.wait();
            let mine = match mode {
                0 => a.post(&group_receipt_path, &decide_old_group),
                1 | 2 => a.post(&old_rcpt_path, &json!({"label": "released"})),
                _ => unreachable!(),
            };
            [mine, other.join().unwrap()]
        });
        let [first, second] = [first?, second?];
        let (winner_is_old, ok, conflict) = if first.status() == 200 {
            (true, first, second)
        } else {
            (false, second, first)
        };
        assert_eq!(ok.status(), 200);
        assert_eq!(conflict.status(), 409);
        assert!(conflict.bytes()?.is_empty());

        let (winner_id, winner_hex, winner_label, other_label, loser_hex) = if winner_is_old {
            (old_id, &old_hex, "released", "liquidated-by-b", &new_hex)
        } else {
            (new_id, &new_hex, "liquidated-by-a", "released", &old_hex)
        };
        let winning_receipt: Receipt = match (mode, winner_is_old) {
            (0, _) | (2, false) => {
                let parsed: ExclusiveReceiptResponse = ok.json()?;
                assert_eq!(parsed.event, *winner_hex);
                parsed.receipt
            }
            (1, _) | (2, true) => ok.json()?,
            _ => unreachable!(),
        };

        // Verify durable state across a full process restart.
        let restarted = Server::start()?;
        let stored_group_rcpt: ExclusiveReceiptResponse = restarted
            .get(&group_receipt_path)?
            .error_for_status()?
            .json()?;
        assert_eq!(stored_group_rcpt.event, *winner_hex);
        assert_eq!(stored_group_rcpt.receipt, winning_receipt);
        assert_eq!(
            restarted
                .get(&format!("/events/{winner_hex}/receipt"))?
                .error_for_status()?
                .json::<Receipt>()?,
            winning_receipt
        );
        // Loser has no published opening and cannot be decided via either route.
        assert_eq!(
            restarted
                .get(&format!("/events/{loser_hex}/receipt"))?
                .status(),
            404
        );
        assert_eq!(
            restarted
                .post(
                    &format!("/events/{loser_hex}/receipt"),
                    &json!({"label": "released"})
                )?
                .status(),
            409
        );
        assert_eq!(
            restarted
                .post(
                    &group_receipt_path,
                    &json!({"event": loser_hex, "label": "released"})
                )?
                .status(),
            409
        );
        // Idempotent retries succeed on both routes; conflicting choices fail with 409.
        assert_eq!(
            restarted
                .post(&group_path, &pair_body)?
                .error_for_status()?
                .json::<ExclusiveGroupResponse>()?,
            created
        );
        assert_eq!(
            restarted
                .post(
                    &group_receipt_path,
                    &json!({"event": winner_hex, "label": winner_label})
                )?
                .error_for_status()?
                .json::<ExclusiveReceiptResponse>()?,
            stored_group_rcpt
        );
        assert_eq!(
            restarted
                .post(
                    &group_receipt_path,
                    &json!({"event": winner_hex, "label": other_label})
                )?
                .status(),
            409
        );
        assert_eq!(
            restarted
                .post(
                    &format!("/events/{winner_hex}/receipt"),
                    &json!({"label": winner_label})
                )?
                .error_for_status()?
                .json::<Receipt>()?,
            winning_receipt
        );
        assert_eq!(
            restarted
                .post(
                    &format!("/events/{winner_hex}/receipt"),
                    &json!({"label": other_label})
                )?
                .status(),
            409
        );

        // Prove the released opening settles a real HDK disjoint top-up contract.
        if mode == 0 {
            settle_top_up(
                key,
                old_id,
                old_ann,
                new_id,
                new_ann,
                winner_id,
                &winning_receipt,
            )?;
        }
    }

    // Chained top-ups: G1 = {e1, e2}, G2 = {e2, e3}. Deciding e2 closes both G1 and G2.
    let e1 = random_id()?;
    let e2 = random_id()?;
    let e3 = random_id()?;
    let g1 = random_id()?;
    let g2 = random_id()?;
    let menu = json!({"labels": ["released", "liquidated-by-a"]});
    for e in [e1, e2, e3] {
        a.post(&format!("/events/{}/announcement", hex::encode(e)), &menu)?
            .error_for_status()?;
    }
    a.post(
        &format!("/exclusive/{}", hex::encode(g1)),
        &json!({"events": [hex::encode(e1), hex::encode(e2)]}),
    )?
    .error_for_status()?;
    a.post(
        &format!("/exclusive/{}", hex::encode(g2)),
        &json!({"events": [hex::encode(e2), hex::encode(e3)]}),
    )?
    .error_for_status()?;
    let e2_receipt: Receipt = a
        .post(
            &format!("/events/{}/receipt", hex::encode(e2)),
            &json!({"label": "released"}),
        )?
        .error_for_status()?
        .json()?;
    for g in [g1, g2] {
        let gr: ExclusiveReceiptResponse = b
            .get(&format!("/exclusive/{}/receipt", hex::encode(g)))?
            .error_for_status()?
            .json()?;
        assert_eq!(gr.event, hex::encode(e2));
        assert_eq!(gr.receipt, e2_receipt);
    }
    for blocked in [e1, e3] {
        assert_eq!(
            b.post(
                &format!("/events/{}/receipt", hex::encode(blocked)),
                &json!({"label": "released"}),
            )?
            .status(),
            409
        );
    }

    // Conflicting concurrent creation on the same group_id with disjoint event pairs.
    let g_race = random_id()?;
    let d1 = random_id()?;
    let d2 = random_id()?;
    let d3 = random_id()?;
    let d4 = random_id()?;
    for id in [d1, d2, d3, d4] {
        a.post(&format!("/events/{}/announcement", hex::encode(id)), &menu)?
            .error_for_status()?;
    }
    let barrier = Barrier::new(2);
    let [ga, gb] = thread::scope(|s| {
        let other = s.spawn(|| {
            barrier.wait();
            b.post(
                &format!("/exclusive/{}", hex::encode(g_race)),
                &json!({"events": [hex::encode(d3), hex::encode(d4)]}),
            )
        });
        barrier.wait();
        [
            a.post(
                &format!("/exclusive/{}", hex::encode(g_race)),
                &json!({"events": [hex::encode(d1), hex::encode(d2)]}),
            ),
            other.join().unwrap(),
        ]
    });
    let statuses = [ga?.status().as_u16(), gb?.status().as_u16()];
    assert!(statuses == [200, 409] || statuses == [409, 200]);
    Ok(())
}

#[test]
fn pre_decided_events_cannot_be_grouped_or_staged() -> Result<()> {
    let a = Server::start()?;
    let b = Server::start()?;

    // 1. Pre-decided event cannot be placed into a new exclusive group.
    let e1 = random_id()?;
    let e2 = random_id()?;
    let g1 = random_id()?;
    let menu = json!({"labels": ["left", "right"]});
    a.post(&format!("/events/{}/announcement", hex::encode(e1)), &menu)?
        .error_for_status()?;
    a.post(&format!("/events/{}/announcement", hex::encode(e2)), &menu)?
        .error_for_status()?;
    a.post(
        &format!("/events/{}/receipt", hex::encode(e1)),
        &json!({"label": "left"}),
    )?
    .error_for_status()?;
    assert_eq!(
        b.post(
            &format!("/exclusive/{}", hex::encode(g1)),
            &json!({"events": [hex::encode(e1), hex::encode(e2)]}),
        )?
        .status(),
        409
    );

    // 2. Event already closed by a decided exclusive group cannot be grouped again.
    let c0 = random_id()?;
    let c1 = random_id()?;
    let c2 = random_id()?;
    let cg0 = random_id()?;
    let cg1 = random_id()?;
    for id in [c0, c1, c2] {
        a.post(&format!("/events/{}/announcement", hex::encode(id)), &menu)?
            .error_for_status()?;
    }
    a.post(
        &format!("/exclusive/{}", hex::encode(cg0)),
        &json!({"events": [hex::encode(c0), hex::encode(c1)]}),
    )?
    .error_for_status()?;
    a.post(
        &format!("/events/{}/receipt", hex::encode(c0)),
        &json!({"label": "left"}),
    )?
    .error_for_status()?;
    assert_eq!(
        a.post(
            &format!("/exclusive/{}", hex::encode(cg1)),
            &json!({"events": [hex::encode(c1), hex::encode(c2)]}),
        )?
        .status(),
        409
    );

    // 3. Concurrent race: deciding r1 vs grouping {r1, r2}.
    // Either grouping is rejected (409) or grouping wins and r2 can never be decided.
    for _ in 0..4 {
        let r1 = random_id()?;
        let r2 = random_id()?;
        let rg = random_id()?;
        a.post(&format!("/events/{}/announcement", hex::encode(r1)), &menu)?
            .error_for_status()?;
        a.post(&format!("/events/{}/announcement", hex::encode(r2)), &menu)?
            .error_for_status()?;
        let barrier = Barrier::new(2);
        let (dec_res, grp_res) = thread::scope(|s| {
            let grp = s.spawn(|| {
                barrier.wait();
                b.post(
                    &format!("/exclusive/{}", hex::encode(rg)),
                    &json!({"events": [hex::encode(r1), hex::encode(r2)]}),
                )
            });
            barrier.wait();
            let dec = a.post(
                &format!("/events/{}/receipt", hex::encode(r1)),
                &json!({"label": "left"}),
            );
            (dec, grp.join().unwrap())
        });
        let dec_res = dec_res?;
        let grp_res = grp_res?;
        assert_eq!(dec_res.status(), 200);
        match grp_res.status().as_u16() {
            409 => {}
            200 => {
                // Group won before r1 decided, so r1 pinned the group and r2 is blocked.
                assert_eq!(
                    b.post(
                        &format!("/events/{}/receipt", hex::encode(r2)),
                        &json!({"label": "right"}),
                    )?
                    .status(),
                    409
                );
            }
            other => anyhow::bail!("unexpected group status {other}"),
        }
    }

    // 4. Pre-decided main or winner event cannot be bound into a liquidation stage.
    let pre_main = random_id()?;
    let fresh_winner = random_id()?;
    let s1 = random_id()?;
    a.post(
        &format!("/events/{}/announcement", hex::encode(pre_main)),
        &json!({"labels": ["repay", "sell"]}),
    )?
    .error_for_status()?;
    a.post(
        &format!("/events/{}/receipt", hex::encode(pre_main)),
        &json!({"label": "repay"}),
    )?
    .error_for_status()?;
    assert_eq!(
        a.post(
            &format!("/stages/{}/announcement", hex::encode(s1)),
            &json!({
                "main": hex::encode(pre_main),
                "winner": hex::encode(fresh_winner),
                "buyers": ["buyer-a", "buyer-b"],
            }),
        )?
        .status(),
        409
    );

    let fresh_main = random_id()?;
    let pre_winner = random_id()?;
    let s2 = random_id()?;
    a.post(
        &format!("/events/{}/announcement", hex::encode(pre_winner)),
        &json!({"labels": ["buyer-a", "buyer-b"]}),
    )?
    .error_for_status()?;
    a.post(
        &format!("/events/{}/receipt", hex::encode(pre_winner)),
        &json!({"label": "buyer-a"}),
    )?
    .error_for_status()?;
    assert_eq!(
        a.post(
            &format!("/stages/{}/announcement", hex::encode(s2)),
            &json!({
                "main": hex::encode(fresh_main),
                "winner": hex::encode(pre_winner),
                "buyers": ["buyer-a", "buyer-b"],
            }),
        )?
        .status(),
        409
    );

    // Pre-announced event with incompatible menu cannot be bound into a stage.
    let bad_main = random_id()?;
    let s3 = random_id()?;
    a.post(
        &format!("/events/{}/announcement", hex::encode(bad_main)),
        &json!({"labels": ["left", "right"]}),
    )?
    .error_for_status()?;
    assert_eq!(
        a.post(
            &format!("/stages/{}/announcement", hex::encode(s3)),
            &json!({
                "main": hex::encode(bad_main),
                "winner": hex::encode(random_id()?),
                "buyers": ["buyer-a", "buyer-b"],
            }),
        )?
        .status(),
        409
    );

    Ok(())
}

#[test]
fn stage_paired_releases_block_bypass_and_settle_ladder() -> Result<()> {
    let a = Server::start()?;
    let b = Server::start()?;
    let key: Key = a.get("/key")?.json()?;

    // 1. Validation, auth, idempotency, old-route blocking, and repay-without-buyer.
    let stage0 = random_id()?;
    let main0 = random_id()?;
    let winner0 = random_id()?;
    let s0_ann_path = format!("/stages/{}/announcement", hex::encode(stage0));
    let s0_rcpt_path = format!("/stages/{}/receipt", hex::encode(stage0));
    let spec0 = json!({
        "main": hex::encode(main0),
        "winner": hex::encode(winner0),
        "buyers": ["buyer-b", "buyer-a"],
    });
    a.assert_unauthorized_and_absent(&s0_ann_path, &spec0)?;
    a.assert_unauthorized_and_absent(&s0_rcpt_path, &json!({"label": "repay"}))?;
    assert_eq!(
        a.post(&s0_rcpt_path, &json!({"label": "repay"}))?.status(),
        404
    );

    // Invalid stage specs -> 400.
    for bad in [
        json!({"main": hex::encode(main0), "winner": hex::encode(main0), "buyers": ["buyer-a", "buyer-b"]}),
        json!({"main": hex::encode(main0), "winner": hex::encode(winner0), "buyers": ["buyer-a"]}),
        json!({"main": hex::encode(main0), "winner": hex::encode(winner0), "buyers": ["buyer-a", "buyer-a"]}),
        json!({"main": hex::encode(main0), "winner": hex::encode(winner0), "buyers": ["", "buyer-a"]}),
        json!({"main": hex::encode(main0), "winner": hex::encode(winner0), "buyers": ["buyer-a", "buyer-b"], "extra": true}),
    ] {
        assert_eq!(a.post(&s0_ann_path, &bad)?.status(), 400);
    }

    let announced0: ladder::Events = a.post(&s0_ann_path, &spec0)?.error_for_status()?.json()?;
    announced0.main.verify(key, &main0)?;
    announced0.winner.verify(key, &winner0)?;
    assert_eq!(
        b.post(
            &s0_ann_path,
            &json!({
                "main": hex::encode(main0).to_uppercase(),
                "winner": hex::encode(winner0),
                "buyers": ["buyer-a", "buyer-b"],
            })
        )?
        .error_for_status()?
        .json::<ladder::Events>()?,
        announced0
    );
    assert_eq!(
        b.get(&s0_ann_path)?
            .error_for_status()?
            .json::<ladder::Events>()?,
        announced0
    );
    assert_eq!(
        b.get(&format!("/events/{}/announcement", hex::encode(main0)))?
            .error_for_status()?
            .json::<Announcement>()?,
        announced0.main
    );
    assert_eq!(
        b.get(&format!("/events/{}/announcement", hex::encode(winner0)))?
            .error_for_status()?
            .json::<Announcement>()?,
        announced0.winner
    );
    // Conflicting stage announcement on same stage_id or reusing either event -> 409.
    assert_eq!(
        b.post(
            &s0_ann_path,
            &json!({
                "main": hex::encode(main0),
                "winner": hex::encode(winner0),
                "buyers": ["buyer-a", "buyer-c"],
            })
        )?
        .status(),
        409
    );
    assert_eq!(
        b.post(
            &format!("/stages/{}/announcement", hex::encode(random_id()?)),
            &json!({
                "main": hex::encode(winner0),
                "winner": hex::encode(random_id()?),
                "buyers": ["buyer-a", "buyer-b"],
            })
        )?
        .status(),
        409
    );
    // Stage events cannot be added to an exclusive group.
    assert_eq!(
        b.post(
            &format!("/exclusive/{}", hex::encode(random_id()?)),
            &json!({"events": [hex::encode(main0), hex::encode(winner0)]}),
        )?
        .status(),
        409
    );

    // Invalid stage decision inputs -> 400.
    for bad in [
        json!({"label": "repay", "buyer": "buyer-a"}),
        json!({"label": "sell"}),
        json!({"label": "sell", "buyer": ""}),
        json!({"label": "other"}),
        json!({"label": "sell", "buyer": "buyer-unknown"}),
    ] {
        assert_eq!(a.post(&s0_rcpt_path, &bad)?.status(), 400);
    }

    // Old single-event decision routes MUST NOT bypass stage semantics (before decision).
    assert_eq!(
        a.post(
            &format!("/events/{}/receipt", hex::encode(main0)),
            &json!({"label": "repay"})
        )?
        .status(),
        409
    );
    assert_eq!(
        a.post(
            &format!("/events/{}/receipt", hex::encode(main0)),
            &json!({"label": "sell"})
        )?
        .status(),
        409
    );
    assert_eq!(
        a.post(
            &format!("/events/{}/receipt", hex::encode(winner0)),
            &json!({"label": "buyer-a"})
        )?
        .status(),
        409
    );

    // Concurrent identical repay succeeds idempotently and publishes NO buyer opening.
    let barrier = Barrier::new(2);
    let [r_a, r_b] = thread::scope(|s| {
        let other = s.spawn(|| {
            barrier.wait();
            b.post(&s0_rcpt_path, &json!({"label": "repay"}))
        });
        barrier.wait();
        [
            a.post(&s0_rcpt_path, &json!({"label": "repay"})),
            other.join().unwrap(),
        ]
    });
    let r_a: StageReceiptResponse = r_a?.error_for_status()?.json()?;
    let r_b: StageReceiptResponse = r_b?.error_for_status()?.json()?;
    assert_eq!(r_a, r_b);
    assert!(r_a.winner.is_none());
    assert!(matches!(
        &r_a.main,
        Receipt::Event { label, .. } if label == "repay"
    ));

    // After repay: winner has NO receipt, sell is 409, old routes still 409.
    assert_eq!(
        a.get(&format!("/events/{}/receipt", hex::encode(main0)))?
            .error_for_status()?
            .json::<Receipt>()?,
        r_a.main
    );
    assert_eq!(
        a.get(&format!("/events/{}/receipt", hex::encode(winner0)))?
            .status(),
        404
    );
    assert_eq!(
        b.post(&s0_rcpt_path, &json!({"label": "sell", "buyer": "buyer-a"}))?
            .status(),
        409
    );
    assert_eq!(
        b.post(
            &format!("/events/{}/receipt", hex::encode(winner0)),
            &json!({"label": "buyer-a"})
        )?
        .status(),
        409
    );

    // 2. Conflicting concurrent race: repay vs sell(buyer-a), and sell(buyer-a) vs sell(buyer-b).
    for (left_choice, right_choice) in [
        (
            json!({"label": "repay"}),
            json!({"label": "sell", "buyer": "buyer-a"}),
        ),
        (
            json!({"label": "sell", "buyer": "buyer-a"}),
            json!({"label": "sell", "buyer": "buyer-b"}),
        ),
    ] {
        let sid = random_id()?;
        let mid = random_id()?;
        let wid = random_id()?;
        let ann_path = format!("/stages/{}/announcement", hex::encode(sid));
        let rcpt_path = format!("/stages/{}/receipt", hex::encode(sid));
        a.post(
            &ann_path,
            &json!({
                "main": hex::encode(mid),
                "winner": hex::encode(wid),
                "buyers": ["buyer-a", "buyer-b"],
            }),
        )?
        .error_for_status()?;

        let barrier = Barrier::new(2);
        let [first, second] = thread::scope(|s| {
            let other = s.spawn(|| {
                barrier.wait();
                b.post(&rcpt_path, &right_choice)
            });
            barrier.wait();
            [a.post(&rcpt_path, &left_choice), other.join().unwrap()]
        });
        let [first, second] = [first?, second?];
        let (winning_choice, losing_choice, ok, conflict) = if first.status() == 200 {
            (&left_choice, &right_choice, first, second)
        } else {
            (&right_choice, &left_choice, second, first)
        };
        assert_eq!(ok.status(), 200);
        assert_eq!(conflict.status(), 409);
        assert!(conflict.bytes()?.is_empty());
        let stage_rcpt: StageReceiptResponse = ok.json()?;

        let restarted = Server::start()?;
        assert_eq!(
            restarted
                .get(&rcpt_path)?
                .error_for_status()?
                .json::<StageReceiptResponse>()?,
            stage_rcpt
        );
        assert_eq!(
            restarted
                .post(&rcpt_path, winning_choice)?
                .error_for_status()?
                .json::<StageReceiptResponse>()?,
            stage_rcpt
        );
        assert_eq!(restarted.post(&rcpt_path, losing_choice)?.status(), 409);
        if winning_choice["label"] == "repay" {
            assert!(stage_rcpt.winner.is_none());
            assert_eq!(
                restarted
                    .get(&format!("/events/{}/receipt", hex::encode(wid)))?
                    .status(),
                404
            );
        } else {
            let expected_buyer = winning_choice["buyer"].as_str().unwrap();
            let winner_rcpt = stage_rcpt
                .winner
                .as_ref()
                .context("sell must include winner receipt")?;
            assert!(matches!(
                winner_rcpt,
                Receipt::Event { label, .. } if label == expected_buyer
            ));
            assert_eq!(
                restarted
                    .get(&format!("/events/{}/receipt", hex::encode(wid)))?
                    .error_for_status()?
                    .json::<Receipt>()?,
                *winner_rcpt
            );
        }
        assert_eq!(
            restarted
                .post(
                    &format!("/events/{}/receipt", hex::encode(mid)),
                    &json!({"label": "repay"})
                )?
                .status(),
            409
        );
        assert_eq!(
            restarted
                .post(
                    &format!("/events/{}/receipt", hex::encode(wid)),
                    &json!({"label": "buyer-a"})
                )?
                .status(),
            409
        );
    }

    // 3. End-to-end 2-step HDK liquidation ladder settlement through the HTTP service.
    let borrower_signer = ExitSigner::fresh(Mode::Stateful, 8)?;
    let lender_signer = ExitSigner::fresh(Mode::Stateful, 8)?;
    let buyers_map = BTreeMap::from([
        (String::from("buyer-a"), p2wpkh(11)),
        (String::from("buyer-b"), p2wpkh(12)),
    ]);
    let policy = ladder::Policy {
        profile: Profile::Typed,
        id: random_id()?,
        oracle: key,
        borrower: borrower_signer.public_key(),
        lender: lender_signer.public_key(),
        collateral_sat: 200_000,
        lot_sat: 100_000,
        split_fee_sat: 1_000,
        repay_fee_sat: 1_000,
        repay_script: p2wpkh(10),
        delivery: ladder::Delivery::Fixed {
            fee_sat: 1_000,
            buyers: buyers_map,
        },
    };
    let mut stage_ids = Vec::new();
    let mut ladder_events = Vec::new();
    for step in 0..policy.stages()? {
        let (main_id, winner_id) = policy.event_ids(step)?;
        let stage_id = random_id()?;
        let ev: ladder::Events = a
            .post(
                &format!("/stages/{}/announcement", hex::encode(stage_id)),
                &json!({
                    "main": hex::encode(main_id),
                    "winner": hex::encode(winner_id),
                    "buyers": ["buyer-a", "buyer-b"],
                }),
            )?
            .error_for_status()?
            .json()?;
        stage_ids.push((stage_id, main_id, winner_id));
        ladder_events.push(ev);
    }

    let funding = OutPoint::new(Txid::from_byte_array(random_id()?), 0);
    let bound = ladder::Plan::new(policy, ladder_events)?.bind(funding)?;
    let borrower_approval = bound.approve(borrower_signer)?;
    let lender_approval = bound.approve(lender_signer)?;
    let verified = bound.finish(borrower_approval, lender_approval)?;

    drop(a);
    drop(b);
    let restarted = Server::start()?;

    // Step 0: sell to buyer-a -> atomically releases both main ("sell") and winner ("buyer-a").
    let step0_rcpt: StageReceiptResponse = restarted
        .post(
            &format!("/stages/{}/receipt", hex::encode(stage_ids[0].0)),
            &json!({"label": "sell", "buyer": "buyer-a"}),
        )?
        .error_for_status()?
        .json()?;
    let Receipt::Event {
        label: sale_label,
        opening: sale_opening,
    } = step0_rcpt.main
    else {
        anyhow::bail!("expected event receipt for stage main");
    };
    assert_eq!(sale_label, "sell");
    let Receipt::Event {
        label: winner_label,
        opening: winner_opening,
    } = step0_rcpt
        .winner
        .context("expected winner receipt on sell")?
    else {
        anyhow::bail!("expected event receipt for stage winner");
    };
    assert_eq!(winner_label, "buyer-a");
    let split_tx = verified.split(0, sale_opening)?;
    assert_eq!(split_tx.output.len(), 2);
    let delivery_tx = verified.deliver(0, "buyer-a", sale_opening, winner_opening)?;
    assert_eq!(delivery_tx.output[0].script_pubkey, p2wpkh(11));

    // Step 1: repay -> closes choice without publishing any buyer opening.
    let step1_rcpt: StageReceiptResponse = restarted
        .post(
            &format!("/stages/{}/receipt", hex::encode(stage_ids[1].0)),
            &json!({"label": "repay"}),
        )?
        .error_for_status()?
        .json()?;
    assert!(step1_rcpt.winner.is_none());
    assert_eq!(
        restarted
            .get(&format!("/events/{}/receipt", hex::encode(stage_ids[1].2)))?
            .status(),
        404
    );
    let Receipt::Event {
        label: repay_label,
        opening: repay_opening,
    } = step1_rcpt.main
    else {
        anyhow::bail!("expected event receipt for stage repay");
    };
    assert_eq!(repay_label, "repay");
    let repay_tx = verified.repay(1, repay_opening)?;
    assert_eq!(repay_tx.output[0].script_pubkey, p2wpkh(10));

    // 4. Adopting a pre-announced undecided main event binds it and blocks legacy receipts.
    let pre_ann_main = random_id()?;
    let pre_ann_winner = random_id()?;
    let pre_ann_stage = random_id()?;
    let existing_main_ann: Announcement = restarted
        .post(
            &format!("/events/{}/announcement", hex::encode(pre_ann_main)),
            &json!({"labels": ["sell", "repay"]}),
        )?
        .error_for_status()?
        .json()?;
    let adopted: ladder::Events = restarted
        .post(
            &format!("/stages/{}/announcement", hex::encode(pre_ann_stage)),
            &json!({
                "main": hex::encode(pre_ann_main),
                "winner": hex::encode(pre_ann_winner),
                "buyers": ["buyer-a", "buyer-b"],
            }),
        )?
        .error_for_status()?
        .json()?;
    assert_eq!(adopted.main, existing_main_ann);
    assert_eq!(
        restarted
            .post(
                &format!("/events/{}/receipt", hex::encode(pre_ann_main)),
                &json!({"label": "repay"}),
            )?
            .status(),
        409
    );

    // 5. Concurrent stages racing to claim the same event: exactly one succeeds.
    let peer = Server::start()?;
    let shared_main = random_id()?;
    let s_left = random_id()?;
    let s_right = random_id()?;
    let w_left = random_id()?;
    let w_right = random_id()?;
    let barrier = Barrier::new(2);
    let [sa, sb] = thread::scope(|s| {
        let other = s.spawn(|| {
            barrier.wait();
            peer.post(
                &format!("/stages/{}/announcement", hex::encode(s_right)),
                &json!({
                    "main": hex::encode(shared_main),
                    "winner": hex::encode(w_right),
                    "buyers": ["buyer-a", "buyer-b"],
                }),
            )
        });
        barrier.wait();
        [
            restarted.post(
                &format!("/stages/{}/announcement", hex::encode(s_left)),
                &json!({
                    "main": hex::encode(shared_main),
                    "winner": hex::encode(w_left),
                    "buyers": ["buyer-a", "buyer-b"],
                }),
            ),
            other.join().unwrap(),
        ]
    });
    let statuses = [sa?.status().as_u16(), sb?.status().as_u16()];
    assert!(statuses == [200, 409] || statuses == [409, 200]);

    Ok(())
}

// The two labels double as a complete one-bit prefix cover for 8-bit observations.
fn settle(
    event_id: Digest,
    oracle: Key,
    announcement: Announcement,
    numeric: bool,
    receipt: &Receipt,
    winner: usize,
) -> Result<()> {
    let outputs = [1, 2].map(|tag| TxOut {
        value: Amount::from_sat(99_000),
        script_pubkey: p2wpkh(tag),
    });
    let terms = Terms {
        profile: Profile::Typed,
        event_id,
        oracle,
        source: OutPoint::new(Txid::from_byte_array(event_id), 0),
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: outputs
            .iter()
            .enumerate()
            .map(|(i, out)| (i.to_string(), vec![out.clone()]))
            .collect(),
        timeout: None,
    };
    let borrower = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let lender = ExitSigner::fresh(Mode::Stateful, terms.exit_count())?;
    let offer = contract::create_offer(contract::CreateOfferParams {
        terms,
        announcement,
        borrower: PartyKeys::new(&borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&lender, &StatelessKey::fresh()?),
        policy: numeric.then_some(Policy {
            threshold: 1,
            additional: vec![],
            bits: Some(8),
        }),
    })?;
    let id = offer.id()?;
    let accept = contract::accept_offer(&offer, id, lender)?;
    let sign = contract::sign_accept(&offer, id, &accept, borrower)?;
    let ready = contract::verify_signed_contract(
        Archive {
            offer,
            accept,
            sign,
        },
        id,
    )?;
    assert_eq!(receipt.settle(&ready)?.output, outputs[winner..=winner]);
    Ok(())
}

fn settle_top_up(
    oracle: Key,
    old_id: Digest,
    old_announcement: Announcement,
    new_id: Digest,
    new_announcement: Announcement,
    decided_event: Digest,
    receipt: &Receipt,
) -> Result<()> {
    let borrower_script = p2wpkh(20);
    let buyer_a_script = p2wpkh(21);
    let buyer_b_script = p2wpkh(22);

    let old_source = OutPoint::new(Txid::from_byte_array(old_id), 0);
    let old_terms = Terms {
        profile: Profile::Typed,
        event_id: old_id,
        oracle,
        source: old_source,
        reserve: None,
        locked_sats: 100_000,
        exit_fee_sats: 1_000,
        outcomes: BTreeMap::from([
            (
                String::from("released"),
                vec![TxOut {
                    value: Amount::from_sat(99_000),
                    script_pubkey: borrower_script.clone(),
                }],
            ),
            (
                String::from("liquidated-by-a"),
                vec![TxOut {
                    value: Amount::from_sat(99_000),
                    script_pubkey: buyer_a_script.clone(),
                }],
            ),
            (
                String::from("liquidated-by-b"),
                vec![TxOut {
                    value: Amount::from_sat(99_000),
                    script_pubkey: buyer_b_script.clone(),
                }],
            ),
        ]),
        timeout: None,
    };
    let old_borrower = ExitSigner::fresh(Mode::Stateful, old_terms.exit_count())?;
    let old_lender = ExitSigner::fresh(Mode::Stateful, old_terms.exit_count())?;
    let old_offer = contract::create_offer(contract::CreateOfferParams {
        terms: old_terms,
        announcement: old_announcement,
        borrower: PartyKeys::new(&old_borrower, &StatelessKey::fresh()?),
        lender: PartyKeys::new(&old_lender, &StatelessKey::fresh()?),
        policy: None,
    })?
    .with_funding(Funding {
        inputs: vec![Reserve {
            outpoint: old_source,
            output: TxOut {
                value: Amount::from_sat(101_000),
                script_pubkey: borrower_script.clone(),
            },
        }],
        change: vec![],
        fee_sats: 1_000,
    })?;
    let old_offer_id = old_offer.id()?;
    let old_accept = contract::accept_offer(&old_offer, old_offer_id, old_lender)?;
    let old_sign = contract::sign_accept(&old_offer, old_offer_id, &old_accept, old_borrower)?;
    let old_ready = contract::verify_signed_contract(
        Archive {
            offer: old_offer,
            accept: old_accept,
            sign: old_sign,
        },
        old_offer_id,
    )?;

    let new_terms = Terms {
        profile: Profile::Typed,
        event_id: new_id,
        oracle,
        source: old_ready.outpoint(),
        reserve: None,
        locked_sats: 150_000,
        exit_fee_sats: 1_000,
        outcomes: BTreeMap::from([
            (
                String::from("released"),
                vec![TxOut {
                    value: Amount::from_sat(149_000),
                    script_pubkey: borrower_script.clone(),
                }],
            ),
            (
                String::from("liquidated-by-a"),
                vec![TxOut {
                    value: Amount::from_sat(149_000),
                    script_pubkey: buyer_a_script,
                }],
            ),
            (
                String::from("liquidated-by-b"),
                vec![TxOut {
                    value: Amount::from_sat(149_000),
                    script_pubkey: buyer_b_script,
                }],
            ),
        ]),
        timeout: None,
    };
    let top_up_funding = Funding {
        inputs: vec![
            create_dhc_splice_input(&old_ready),
            Reserve {
                outpoint: OutPoint::new(Txid::from_byte_array(new_id), 1),
                output: TxOut {
                    value: Amount::from_sat(51_000),
                    script_pubkey: borrower_script,
                },
            },
        ],
        change: vec![],
        fee_sats: 1_000,
    };
    // Union contract has 6 outcomes (3 old + 3 new).
    let new_borrower = ExitSigner::fresh(Mode::Stateful, 6)?;
    let new_lender = ExitSigner::fresh(Mode::Stateful, 6)?;
    let top_up_offer = disjoint::top_up(
        contract::CreateOfferParams {
            terms: new_terms,
            announcement: new_announcement,
            borrower: PartyKeys::new(&new_borrower, &StatelessKey::fresh()?),
            lender: PartyKeys::new(&new_lender, &StatelessKey::fresh()?),
            policy: None,
        },
        &old_ready,
        top_up_funding,
    )?;
    let top_up_id = top_up_offer.id()?;
    let top_up_accept = contract::accept_offer(&top_up_offer, top_up_id, new_lender)?;
    let top_up_sign =
        contract::sign_accept(&top_up_offer, top_up_id, &top_up_accept, new_borrower)?;
    let top_up_ready = contract::verify_signed_contract(
        Archive {
            offer: top_up_offer,
            accept: top_up_accept,
            sign: top_up_sign,
        },
        top_up_id,
    )?;

    let Receipt::Event { label, opening } = receipt else {
        anyhow::bail!("expected event receipt for top-up settlement");
    };
    let tx = top_up_ready.settle_event(decided_event, label, *opening)?;
    assert!(!tx.output.is_empty());
    Ok(())
}
