#!/usr/bin/env python3
"""Validate the saved alpha.3 study and reproduce summary figures without a node."""

import argparse
import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median_low

from batch_timings import CAPACITY
from recovery_matrix import schedule, validated_rows


def check(condition, message):
    if not condition:
        raise ValueError(message)


def rows(path):
    with path.open(newline="") as source:
        return list(csv.DictReader(source, strict=True))


def digest(value):
    return len(value) == 64 and len(bytes.fromhex(value)) == 32


def timeout_sizes(root):
    """Match the offline and node schedules to their measured CLTV widths."""
    cases = rows(root / "timeout.csv")
    samples = {}
    seen = set()
    for row in cases:
        key = row["profile"], row["mode"], int(row["deadline"])
        fingerprint = row["exit_sha256"]
        check(
            key not in samples and digest(fingerprint) and fingerprint not in seen,
            "duplicate timeout fixture",
        )
        seen.add(fingerprint)
        width, weight, vbytes = (
            int(row[k]) for k in ("script_bytes", "weight", "vbytes")
        )
        check(weight > 0 and vbytes == (weight + 3) // 4, "incorrect virtual size")
        samples[key] = width, weight, vbytes
    check(len(samples) == 12, "incomplete timeout study")
    for profile in ("typed", "hashcover"):
        for mode in ("stateful", "mixed", "stateless"):
            small = samples[profile, mode, 120]
            large = samples[profile, mode, 128]
            check(
                large[0] == small[0] + 1 and large[1] == small[1] + 1,
                "unexpected CLTV width delta",
            )
    return samples


def tally_matrices(root):
    deadlines = timeout_sizes(root)
    runs = {}
    offers = set()
    exits = set()
    sizes = {}
    for name, rounds in [
        ("baseline", 2),
        ("forward", 1),
        ("backward", 1),
        ("mined", 2),
        ("packed", 1),
        ("kit", 1),
        ("distribution", 1),
        ("bundles", 1),
        ("desk-matrix", 1),
        ("alpha3-forward", 1),
        ("alpha3-backward", 1),
    ]:
        records = list(validated_rows(root / f"{name}.csv", rounds))
        check(len(records) == sum(1 for _ in schedule(rounds)), f"incomplete {name}")
        for row in records:
            offers.add(row["offer_id"])
            exits.add(row["exit_sha256"])
            key = tuple(row[k] for k in ("profile", "mode", "exits", "outcome"))
            size = int(row["exit_vbytes"])
            if row["outcome"] == "timeout":
                # The offline CLI uses height 120. By the timeout rows in a full
                # node pass, the deadlines require two signed-magnitude bytes.
                height = (
                    120
                    if name
                    in (
                        "baseline",
                        "forward",
                        "backward",
                        "alpha3-forward",
                        "alpha3-backward",
                    )
                    else 128
                )
                pair = key[:2]
                check(
                    size == deadlines[(*pair, height)][2],
                    f"wrong timeout size for {key} in {name}",
                )
                size = deadlines[(*pair, 128)][2]  # show the mined form
            check(sizes.setdefault(key, size) == size, f"size changed for {key}")
        runs[name] = records
    total = sum(map(len, runs.values()))
    check(len(offers) == len(exits) == total, "duplicate loan or settlement")
    ids = set()
    for name in ("mined", "packed", "kit", "distribution", "bundles", "desk-matrix"):
        report = (root / f"{name}.log").read_text()
        check("Tests successful" in report, f"incomplete {name} node test")
        confirmed = re.findall(
            r"Confirmed ([0-9a-f]{64}) -> ([0-9a-f]{64}), ([-a-z0-9]+) \(([0-9]+) vB\)",
            report,
        )
        for row, (source, txid, label, vbytes) in zip(
            runs[name], confirmed, strict=True
        ):
            check(
                (row["outcome"], row["exit_vbytes"]) == (label, vbytes),
                "node record differs",
            )
            for value in (source, txid):
                check(value not in ids, "duplicate transaction")
                ids.add(value)
    return runs, sizes, offers


def signing_runs(root, offers):
    timings = defaultdict(list)
    combinations = Counter()
    for row in rows(root / "workers.csv"):
        mode, exits, workers, trial = (
            row["mode"],
            int(row["exits"]),
            int(row["worker_limit"]),
            int(row["round"]),
        )
        limit = CAPACITY[mode]
        check(exits in {13, 52, 5 * limit + 2}, "wrong menu")
        check(
            int(row["recipients"]) == (10 if exits <= 52 else limit), "wrong recipients"
        )
        check(workers in {1, 8} and 1 <= trial <= 3, "unexpected signing run")
        check(
            digest(row["offer_id"]) and row["offer_id"] not in offers,
            "reused signing offer",
        )
        offers.add(row["offer_id"])
        combinations[mode, exits, workers, trial] += 1
        timings[mode, exits, workers].append(int(row["demo_us"]))
    check(
        len(combinations) == 54 and max(combinations.values()) == 1,
        "missing timing run",
    )
    return timings


def histories(root, name, updates, repetitions):
    loans = rows(root / f"{name}.csv")
    total = repetitions * 6
    report = (root / f"{name}.log").read_text()
    outcomes = [
        "repay",
        "liquidate",
        "cancel",
        *[f"liquidate-{i:02}" for i in range(1, 11)],
    ]
    completions = re.findall(r"Completed loan .*", report)
    check(
        len(completions) == total and "Tests successful" in report,
        f"incomplete {name} report",
    )
    groups = Counter()
    hashes = set()
    for i, row in enumerate(loans):
        mode, profile, trial = row["mode"], row["profile"], int(row["trial"])
        check(
            mode in CAPACITY
            and profile in {"typed", "hash-cover"}
            and 1 <= trial <= repetitions,
            "bad history group",
        )
        expected = outcomes[i % len(outcomes)]
        check(row["outcome"] == expected, f"{name} outcome differs from schedule")
        check(
            completions[i]
            == (
                f"Completed loan {i + 1}/{total}, {profile} {mode}, {updates} renewals, "
                f"{expected}, {int(row['elapsed_ms'])} ms"
            ),
            f"history does not match {name} report",
        )
        groups[mode, profile, trial] += 1
        check(digest(row["history_sha256"]), "bad history digest")
        hashes.add(row["history_sha256"])
        for field, value in {
            "updates": updates,
            "increased": updates // 4,
            "decreased": updates // 4,
            "renewed": updates // 2,
            "old_exits_rejected": updates,
            "old_receipts_rejected": updates,
            "disconnects": (updates + 12) // 13,
            "final_collateral_sats": 10_000_000,
            "final_change_sats": 3_000_000 - 10_000 * updates,
            "paid_sats": 9_990_000,
        }.items():
            check(int(row[field]) == value, f"unexpected renewal value for {field}")
    check(len(groups) == len(loans) == len(hashes) == total, "incomplete renewal run")
    return {
        k: sum(int(row[k]) for row in loans)
        for k in (
            "updates",
            "increased",
            "decreased",
            "renewed",
            "disconnects",
            "old_exits_rejected",
            "old_receipts_rejected",
        )
    } | {"loans": len(loans)}


def menu_summary(records, sizes, times):
    menus = []
    for mode, maximum in CAPACITY.items():
        for exits in [13, 52, 5 * maximum + 2]:
            item = {
                "mode": mode,
                "exits": exits,
                "one_worker_us": median_low(times[mode, exits, 1]),
                "eight_workers_us": median_low(times[mode, exits, 8]),
            }
            for profile in ("typed", "hashcover"):
                group = [
                    r
                    for r in records
                    if r["profile"] == profile
                    and r["mode"] == mode
                    and int(r["exits"]) == exits
                ]
                if group:
                    item[profile] = {
                        "frame_bytes": median_low(
                            [int(r["frame_bytes"]) for r in group]
                        ),
                        "recover_us": median_low([int(r["recover_us"]) for r in group]),
                        "vbytes": {
                            label: v
                            for (p, m, n, label), v in sizes.items()
                            if p == profile and m == mode and int(n) == exits
                        },
                    }
            menus.append(item)
    return menus


def action_sizes(root):
    """Extract the other transaction sizes used by the price calculator."""
    text = (root / "regtest.log").read_text()
    check("Tests successful" in text, "incomplete node test")
    by_profile = {}
    for profile in ("typed", "hash-cover"):

        def match(pattern, profile=profile):
            entries = re.findall(rf"{profile} {pattern}", text)
            check(len(entries) == 1, f"expected one {profile} record for {pattern}")
            return entries[0]

        lock, add = match(r"repay: .*?mined lock/top-up/exit \[(\d+), (\d+),")
        close = match(r"mutual close: (\d+) vB")
        table = {
            "Lock + change": int(lock),
            "Add + change": int(add),
            "Mutual close": int(close),
        }
        for action in ("renewal", "top-up"):
            parent, child, fee, rate = map(
                int,
                match(
                    rf"no-change {action} with lender offline: (\d+) vB parent \(1 sat\) rejected alone, "
                    r"(\d+) vB child \((\d+) sat\), mined together at (\d+) sat/vB"
                ),
            )
            check(
                1 + fee == rate * (parent + child),
                "sponsor fee differs from package size",
            )
            table[f"Sponsored {action}"] = parent + child
        by_profile[profile] = table
    check(
        by_profile["typed"] == by_profile["hash-cover"],
        "chart needs separate action sizes",
    )
    return by_profile["typed"]


def joint_study(root):
    """Verify the separate fixed-body signature experiments and their receipts."""
    experiments = rows(root / "joint.csv")
    report = (root / "joint.log").read_text()
    check("Tests successful" in report, "incomplete joint test")
    digests = set()
    results = {}
    modes = [
        "short-short",
        "long-short",
        "short-long",
        "long-long",
        "changed-long-long",
    ]
    layout = [
        (profile, action, mode, "short" if i % 2 == 0 else "long")
        for profile in ("typed", "hash-cover")
        for action in ("renewal", "add", "add-long-wallet", "close")
        for i, mode in enumerate(modes)
    ]
    lock_sizes = {}
    txids = set()
    for row, (profile, action, mode, lock) in zip(experiments, layout, strict=True):
        check(
            (row["profile"], row["action"], row["mined"], row["lock_mode"])
            == (profile, action, mode, lock),
            "unexpected joint case",
        )
        sizes = [
            int(row[field])
            for field in (
                "lock_short_vb",
                "lock_long_vb",
                "both_short_vb",
                "borrower_long_vb",
                "lender_long_vb",
                "both_long_vb",
                "changed_close_vb",
            )
        ]
        check(
            sizes[:2] == lock_sizes.setdefault(profile, sizes[:2]),
            "inconsistent lock size",
        )
        check(sizes[3] == sizes[4], "mixed joint sizes differ")
        # Each short signature removes 5,229 witness bytes, with rounding to vB.
        check(
            min(sizes) > 0
            and all(
                b - a in (1307, 1308)
                for a, b in (
                    (sizes[0], sizes[1]),
                    (sizes[2], sizes[3]),
                    (sizes[4], sizes[5]),
                )
            ),
            "unexpected signature size delta",
        )
        result = results.setdefault(profile, {})
        group = [sizes[2], sizes[3], sizes[5]]
        check(group == result.setdefault(action, group), "inconsistent joint sizes")
        check(
            f"{profile} {action} mined all choices on fresh loans, vB {sizes}"
            in report,
            "joint log mismatch",
        )
        check(
            bool(row["payout_txid"])
            == (action != "close" and mode != "changed-long-long"),
            "repayment mismatch",
        )
        for field in ("lock_txid", "selected_txid", "payout_txid"):
            txid = row[field]
            if txid:
                check(digest(txid) and txid not in txids, "invalid transaction record")
                txids.add(txid)
        witness = row["selected_wtxid"]
        check(digest(witness) and witness not in digests, "invalid witness record")
        digests.add(witness)
    check(len(txids) == 104 and len(digests) == 40, "missing confirmed joint records")
    for profile, result in results.items():
        result["lock"] = lock_sizes[profile]
        for a, b in zip(result["add"], result["add-long-wallet"], strict=True):
            check(b - a in (1307, 1308), "unexpected wallet size delta")
    return results


def backup_drill(root):
    totals = histories(root, "backup-drill", 260, 1)
    loans = rows(root / "backup-drill.csv")
    for row in loans:
        checks = int(row["updates"]) + 1
        check(
            int(row["verified_backups"]) == int(row["missing_part_refusals"]) == checks
            and int(row["stale_pin_refusals"])
            == int(row["stale_coin_refusals"])
            == checks - 1,
            "incomplete backup drill",
        )
    return totals | {
        "verified_backups": sum(int(row["verified_backups"]) for row in loans),
        "largest_backup_bytes": max(int(row["largest_backup_bytes"]) for row in loans),
        "max_fragments": max(int(row["max_fragments"]) for row in loans),
    }


def sponsored_packages(root):
    """Check ancestor sizes, rounded targets, child replacement and unchanged payouts."""
    records = rows(root / "sponsored.csv")
    report = (root / "sponsored.log").read_text()
    check(
        "Tests successful" in report
        and "12 sponsored anchored rollovers confirmed" in report,
        "missing sponsored confirmations",
    )
    table = {}
    ids = set()
    for row in records:
        profile, parent, child = key = tuple(
            row[k] for k in ("profile", "parent_mode", "child_mode")
        )
        replaced = child == "first-use-rbf-stateless"
        check(
            key not in table and row["schema_version"] == "sponsored-v1",
            "unexpected sponsored case",
        )
        check(
            row["parent_rejected_alone"] == row["preflight_exact_match"] == "true"
            and row["rbf_replaced"] == str(replaced).lower(),
            "package preflight",
        )
        check(
            (row["initial_child_txid"] != row["mined_child_txid"]) == replaced,
            "missing child replacement",
        )
        for k in ("lock_txid", "parent_txid", "mined_child_txid", "repay_txid"):
            value = row[k]
            check(digest(value) and value not in ids, "duplicate package transaction")
            ids.add(value)
        parent_size, child_size = (
            int(row["parent_actual_vb"]),
            int(row["actual_child_vb"]),
        )
        size = parent_size + child_size
        rate = 15000 if replaced else 5123
        fee = (size * rate + 999) // 1000
        check(
            (int(row["parent_actual_wu"]) + 3) // 4 == parent_size
            and (int(row["actual_child_wu"]) + 3) // 4 == child_size,
            "vsize rounding",
        )
        for col, expected in {
            "initial_rate_kvb": 5123,
            "final_rate_kvb": rate,
            "parent_fee_sats": 1,
            "anchor_sats": 240,
            "successor_repay_sats": 9989759,
            "excess_fee_sats": 0,
            "actual_pkg_vb": size,
            "planned_pkg_vb": size,
            "node_ancestorsize_vb": size,
            "actual_pkg_fee_sats": fee,
            "planned_pkg_fee_sats": fee,
            "node_ancestor_fee_sats": fee,
            "planned_child_fee_sats": fee - 1,
            "actual_child_fee_sats": fee - 1,
            "parent_est_approved_wu": int(row["parent_actual_wu"]),
            "planned_child_wu": int(row["actual_child_wu"]),
            "planned_child_vb": child_size,
        }.items():
            check(int(row[col]) == expected, f"package mismatch {key} {col}")
        check(
            f"sponsored {profile} {parent} {child}: parent {parent_size} vB" in report,
            "sponsor log mismatch",
        )
        table[key] = size
    check(len(table) == 12, "sponsor matrix")
    result = {}
    for p in ("typed", "hash-cover"):
        sizes = []
        for parent in ("short-short", "stateless-stateless"):
            restored = table[p, parent, "stateless"]
            check(
                table[p, parent, "first-use-rbf-stateless"] == restored,
                "unexpected size after child replacement",
            )
            sizes.extend([table[p, parent, "first-use"], restored])
        result[p] = sizes
    return result


def price_experiment(root):
    """Rebuild the 16-bit partition and check each allowed oracle subset."""
    totals = rows(root / "price.csv")
    numeric = rows(root / "price-variants.csv")
    bands = rows(root / "bands.csv")
    for name in ("price", "bands"):
        check(
            "Tests successful" in (root / f"{name}.log").read_text(),
            f"incomplete {name} run",
        )
    check(
        len(totals) == 2 and len(bands) == 32 and len(numeric) == 272,
        "oracle variant count",
    )
    result = {}
    ranges = {
        "sell": (0, 19999),
        "margin_70_30": (20000, 24999),
        "margin_30_70": (25000, 30000),
        "repay": (30001, 65535),
    }
    subsets = {"0+1", "0+2", "1+2", "0+1+2"}
    for profile in ("typed", "hashcover"):
        (summary,) = [r for r in totals if r["profile"] == profile]
        exact = [r for r in numeric if r["profile"] == profile]
        grouped = [r for r in bands if r["profile"] == profile]
        check(len(exact) == 136 and len(grouped) == 16, "profile coverage")
        check(
            len({r["wtxid"] for r in exact + grouped}) == 152, "duplicate price witness"
        )
        for r in exact + grouped:
            v = int(r["vbytes"] if "vbytes" in r else r["vsize"])
            check(
                v == (int(r["weight"]) + 3) // 4 and digest(r["wtxid"]),
                "price witness size",
            )
        seen = defaultdict(set)
        for r in exact:
            prefix = r["prefix"]
            width = 1 << (16 - len(prefix))
            first = int(prefix, 2) * width
            last = first + width - 1
            check(
                len(prefix) == int(r["prefix_bits"])
                and first == int(r["first"])
                and last == int(r["last"])
                and width == int(r["price_count"]),
                "prefix coverage",
            )
            left, right = ranges[r["band"]]
            check(left <= first <= last <= right, "wrong price band")
            check(
                r["outputs_verified"] == r["mempool_allowed"] == "true"
                and r["estimate_vbytes"] == r["node_vsize"] == r["vsize"],
                "unverified price outcome",
            )
            seen[first, last].add(r["oracles"])
        cursor = 0
        for (first, last), votes in sorted(seen.items()):
            check(
                first == cursor and votes == subsets, "missing value or oracle subset"
            )
            cursor = last + 1
        check(
            len(seen) == 34
            and cursor == 65536
            and int(summary["prices_verified"]) == cursor
            and int(summary["settlements_verified"]) == cursor * len(subsets),
            "price sweep completeness",
        )
        check(
            summary["mined_confirmed_identified"] == "true"
            and summary["mined_wtxid"] in {r["wtxid"] for r in exact},
            "missing numeric confirmation",
        )
        for name, (lo, hi) in ranges.items():
            matches = [r for r in grouped if r["band"] == name]
            check(
                {r["oracles"] for r in matches} == subsets
                and sum(r["mined"] == "true" for r in matches) == 1,
                "missing named band cases",
            )
            check(
                all(
                    r["label"] == f"hdk-band-v1/16/{lo:05}-{hi:05}"
                    and {
                        "claim_eq_ready",
                        "outputs_ok",
                        "est_ok",
                        "mempool_ok",
                    }.issubset(r["checks"].split(";"))
                    for r in matches
                ),
                "incomplete band settlement",
            )
            check(
                len({r["claim_sha256"] for r in matches}) == 1,
                "inconsistent band claim",
            )
        (archive,) = {int(r["archive_bytes"]) for r in grouped}

        def spread(entries, field):
            values = [int(r[field]) for r in entries]
            return [min(values), max(values)]

        result[profile] = {
            "prices": cursor,
            "settlements": cursor * len(subsets),
            "numeric_exits": len(seen),
            "band_exits": len(ranges),
            "numeric_archive_bytes": int(summary["archive_bytes"]),
            "band_archive_bytes": archive,
            "numeric_vbytes": spread(exact, "vsize"),
            "band_vbytes": spread(grouped, "vbytes"),
            "band_claim_bytes": spread(grouped, "claim_bytes"),
        }
    return result


def claim_sweep(root):
    """Only two competing outcomes per loan were mined, on different branches."""
    claims = rows(root / "claims.csv")
    log = (root / "claims.log").read_text()
    check(log.count("Tests successful") == 6, "expected six independent sweeps")
    seen = set()
    result = []
    for mode, n in CAPACITY.items():
        names = {"repay", "cancel"} | {
            f"liquidate-{i:02}-{pct}"
            for i in range(1, n + 1)
            for pct in (55, 70, 85, 95, 100)
        }
        for profile in ("typed", "hashcover"):
            group = [r for r in claims if (r["mode"], r["profile"]) == (mode, profile)]
            payouts = {r["label"]: r["txid"] for r in group}
            check(
                len(group) == len(names) and payouts.keys() == names,
                "missing claim labels",
            )
            (offer,) = {r["offer_id"] for r in group}
            (size,) = {int(r["archive_bytes"]) for r in group}
            check(
                digest(offer) and offer not in seen and 0 < size <= 4 * 1024 * 1024,
                "claim archive mismatch",
            )
            seen.add(offer)
            check(
                len(set(payouts.values())) == len(names) - 1
                and payouts["cancel"] == payouts["repay"],
                "claim transaction IDs",
            )
            check(
                f"{profile} {mode} {len(names)} witnesses accepted, repay changed to cancel at txid {payouts['repay']} across reorg"
                in log,
                "missing branch confirmation",
            )
            for r in group:
                check(
                    int(r["recipients"]) == n
                    and digest(r["txid"])
                    and all(
                        int(r[k]) > 0
                        for k in (
                            "vbytes",
                            "native_us",
                            "portable_us",
                            "issue_us",
                            "redeem_us",
                            "claim_client_us",
                        )
                    ),
                    "claim client coverage",
                )
            lengths = [int(r["claim_bytes"]) for r in group]
            check(0 < min(lengths) <= max(lengths) < size, "invalid claim size")
            result.append(
                {
                    "profile": profile,
                    "mode": mode,
                    "recipients": n,
                    "exits": len(names),
                    "archive_bytes": size,
                    "smallest_claim_bytes": min(lengths),
                    "largest_claim_bytes": max(lengths),
                }
            )
    check(len(claims) == sum(r["exits"] for r in result), "unexpected extra claims")
    for field in ("wtxid", "claim_sha256"):
        values = {r[field] for r in claims}
        check(
            len(values) == len(claims) and all(map(digest, values)),
            f"claim {field} uniqueness",
        )
    return result


def summarize(root):
    runs, sizes, offers = tally_matrices(root)
    times = signing_runs(root, offers)
    menus = menu_summary(runs["mined"], sizes, times)
    return {
        "recovery": {k: len(v) for k, v in runs.items()},
        "renewals": histories(root, "renewals", 52, 8),
        "extended": histories(root, "extended", 260, 1),
        "short": histories(root, "short-renewals", 4, 1),
        "backup_drill": backup_drill(root),
        "sponsored_vbytes": sponsored_packages(root),
        "prices": price_experiment(root),
        "claims": claim_sweep(root),
        "menus": menus,
        "action_vbytes": action_sizes(root),
        "joint_vbytes": joint_study(root),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "directory",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "evidence",
    )
    parser.add_argument(
        "--html", type=Path, help="write an offline fee and archive calculator"
    )
    args = parser.parse_args()
    result = summarize(args.directory)
    if args.html:
        template = Path(__file__).with_name("loan-lab.html").read_text()
        # Menu labels are generated by the validated fixed schedule. Escape <
        # anyway so no JSON label can terminate the script element.
        data = json.dumps(result["menus"], separators=(",", ":")).replace(
            "<", "\\u003c"
        )
        sizes = json.dumps(list(result["action_vbytes"].items()))
        args.html.write_text(
            template.replace("/* JOINT_DATA */{}", json.dumps(result["joint_vbytes"]))
            .replace("/* SPONSOR_DATA */{}", json.dumps(result["sponsored_vbytes"]))
            .replace("/* MENU_DATA */[]", data)
            .replace("/* ACTION_DATA */[]", sizes)
        )
    print(json.dumps(result, indent=2))
