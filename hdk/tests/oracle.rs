use std::{collections::BTreeMap, env, fs, path::PathBuf, process, sync::Barrier, thread};

use hdk::oracle::{Digest, commitment, decide, opening};

const KEY: Digest = [7; 32];
const EVENT: Digest = [9; 32];

fn menu() -> BTreeMap<String, Digest> {
    ["repay", "liquidate"]
        .map(|label| (label.to_owned(), commitment(&opening(&KEY, &EVENT, label))))
        .into()
}

fn directory(name: &str) -> PathBuf {
    let path = env::temp_dir().join(format!("hdk-oracle-{}-{name}", process::id()));
    fs::create_dir(&path).unwrap();
    path
}

#[test]
fn matches_python_study_encoding() {
    // Generated with Python's hmac.digest(key, json.dumps(
    // ["loan-signet-opening-v1", 1, event.hex(), label], separators=(",", ":")
    // ).encode("ascii"), "sha256") and hashlib.sha256 on the raw result.
    let key = std::array::from_fn(|i| i as u8);
    let event = std::array::from_fn(|i| 224 + i as u8);
    let value = opening(&key, &event, "liquidate/雪😀\x7f\"\\\n\t");
    assert_eq!(
        hex::encode(value),
        "6a151baddadcc580103598418d441a67f2dd7ae827150a1d8bd312094a2fb06a"
    );
    assert_eq!(
        hex::encode(commitment(&value)),
        "371081d20c3cd143e5c050c3902f9a6debf2c1ae75e68bf4fec24368739f1243"
    );
}

#[test]
fn invalid_announcements_do_not_consume_an_event() {
    let dir = directory("validate");
    let valid = menu();
    let mut bad = valid.clone();
    bad.get_mut("repay").unwrap()[0] ^= 1;
    assert!(decide(&dir, &KEY, &EVENT, "liquidate", &bad).is_err());
    assert!(decide(&dir, &KEY, &EVENT, "cancel", &valid).is_err());
    assert!(decide(&dir, &[1; 32], &EVENT, "repay", &valid).is_err());
    assert!(decide(&dir, &KEY, &[2; 32], "repay", &valid).is_err());
    assert_eq!(
        decide(&dir, &KEY, &EVENT, "repay", &valid).unwrap(),
        opening(&KEY, &EVENT, "repay")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stores_only_the_choice_and_menu_hash_and_rejects_damage() {
    let dir = directory("record");
    decide(&dir, &KEY, &EVENT, "repay", &menu()).unwrap();
    let mut entries = fs::read_dir(&dir).unwrap();
    let path = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    let record: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    // Python SHA-256 of compact sorted JSON mapping each label to its hash bytes.
    assert_eq!(
        record,
        serde_json::json!({
            "outcome": "repay",
            "menu_sha256": "1cc230ceea62fc559837e1dcdeb06e08ed14963deff5a11460a57d4428f161c5",
        })
    );
    fs::write(path, b"").unwrap();
    assert!(decide(&dir, &KEY, &EVENT, "liquidate", &menu()).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn decision_and_menu_survive_restart() {
    const CHILD_DIR: &str = "HDK_ORACLE_TEST_CHILD_DIR";
    let announced = menu();
    if let Some(dir) = env::var_os(CHILD_DIR) {
        decide(&PathBuf::from(dir), &KEY, &EVENT, "repay", &announced).unwrap();
        return;
    }

    let dir = directory("restart");
    let status = process::Command::new(env::current_exe().unwrap())
        .args(["--exact", "decision_and_menu_survive_restart"])
        .env(CHILD_DIR, &dir)
        .status()
        .unwrap();
    assert!(status.success());
    assert!(decide(&dir, &KEY, &EVENT, "liquidate", &announced).is_err());
    let mut reduced = announced.clone();
    reduced.remove("liquidate");
    assert!(decide(&dir, &KEY, &EVENT, "repay", &reduced).is_err());
    assert_eq!(
        decide(&dir, &KEY, &EVENT, "repay", &announced).unwrap(),
        opening(&KEY, &EVENT, "repay")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn racing_callers_agree_on_one_label_and_menu() {
    let dir = directory("race");
    let announced = menu();
    let mut reduced = announced.clone();
    reduced.remove("liquidate");
    let choices = [
        ("repay", &announced),
        ("liquidate", &announced),
        ("repay", &reduced),
    ]
    .repeat(2);
    let start = Barrier::new(choices.len());
    let results = thread::scope(|scope| {
        let mut calls = Vec::new();
        for (label, menu) in &choices {
            calls.push(scope.spawn(|| {
                start.wait();
                decide(&dir, &KEY, &EVENT, label, menu).ok()
            }));
        }
        calls
            .into_iter()
            .map(|call| call.join().unwrap())
            .collect::<Vec<_>>()
    });
    let winner = results.iter().position(Option::is_some).unwrap();
    for (choice, result) in choices.iter().zip(results) {
        assert_eq!(
            result,
            (*choice == choices[winner]).then(|| opening(&KEY, &EVENT, choice.0))
        );
    }
    fs::remove_dir_all(dir).unwrap();
}
