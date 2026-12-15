use anyhow::{Context, Result};
use bitcoin::{Amount, OutPoint, ScriptBuf, TxOut, Txid, WPubkeyHash, hashes::Hash};
use hdk::{
    contract::{
        self, Archive, PartyKeys, Terms,
        events::{Policy, Receipt},
    },
    oracle::{Announcement, Digest},
    p2mr::Profile,
    signing::{ExitSigner, Key, Mode, StatelessKey},
};
use reqwest::blocking::{Client, Response};
use serde_json::{Value, json};
use std::{
    env,
    io::{BufRead, BufReader},
    process::{Child, Command, Stdio},
    sync::Barrier,
    thread,
};

const TOKEN: &str = "test-only-synthetic-bearer-token-32";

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
}

#[test]
fn decide_once_across_processes_and_settle_after_restart() -> Result<()> {
    for numeric in [false, true] {
        let mut id = [0; 32];
        getrandom::fill(&mut id)?;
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
            let req = a.client.post(format!("{}{path}", a.base)).json(body);
            assert_eq!(req.try_clone().unwrap().send()?.status(), 401);
            assert_eq!(req.bearer_auth("wrong").send()?.status(), 401);
            assert_eq!(a.get(path)?.status(), 404);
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
        script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20])),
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
