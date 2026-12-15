"""Rehearse recovery from only the claimant's own copy after each confirmation."""

import hashlib
import json
import random
import tempfile
from pathlib import Path

from participants import invoke, save


def shuffle_frames(data, seed):
    """Disorder a raw HDKF stream, including one retransmission."""
    at = 0
    parts = []
    while at < len(data):
        assert data[at : at + 6] == b"HDKF\x01\x01"
        end = at + 82 + int.from_bytes(data[at + 80 : at + 82], "big") + 32
        assert end <= len(data)
        parts.append(data[at:end])
        at = end
    assert len(parts) > 1
    random.Random(seed).shuffle(parts)
    return parts


class Drill:
    def __init__(self):
        self.total = self.largest = self.max_parts = self.recoveries = 0

    def rehearse(
        self, lab, position, side, chain_tx, receipt, expected, successor=None
    ):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            coin = save(root / "observed.hex", chain_tx)
            pin = save(root / "approved.id", position.approved.read_bytes())
            decision = save(root / "receipt.json", receipt)
            # Create the two transports from identical verified bytes.
            pack = ("pack", side / "archive.hdk", coin, "--approved", pin)
            backup = invoke(lab.cli, *pack)
            sha256 = hashlib.sha256(backup).hexdigest()
            chunk = (512, 2048, 8192, 16384)[self.recoveries % 4]
            parts = shuffle_frames(
                invoke(lab.cli, *pack, "--chunk", str(chunk)), sha256
            )
            assert len(parts) == (len(backup) + chunk - 1) // chunk
            assert all(p[38:70].hex() == sha256 for p in parts)
            file = save(root / "recovery.hdkr", backup)
            fragments = save(root / "parts.hdkf", b"".join(parts + parts[:1]))
            verify = ("--approved", pin, "--sha256", sha256)
            summary = json.loads(invoke(lab.cli, "recover", file, coin, *verify))
            assert summary["sha256"] == sha256
            assert summary["offer_id"] == pin.read_text().strip()
            assert summary["chain_state_verified"] is False
            tx = invoke(
                lab.cli,
                "recover",
                fragments,
                coin,
                "--fragments",
                *verify,
                "--receipt",
                decision,
            )
            assert tx.strip() == expected.strip()
            if successor is not None:
                invoke(
                    lab.cli, "recover", file, successor.funding, *verify, reject=True
                )
                invoke(
                    lab.cli,
                    "recover",
                    file,
                    coin,
                    "--approved",
                    successor.approved,
                    reject=True,
                )
            # A duplicate cannot fill a hole. No partial transaction may be printed.
            fragments.write_bytes(b"".join(parts[:-1] + parts[:1]))
            invoke(
                lab.cli,
                "recover",
                fragments,
                coin,
                "--fragments",
                *verify,
                "--receipt",
                decision,
                reject=True,
            )
            self.total += len(backup)
            self.largest = max(self.largest, len(backup))
            self.max_parts = max(self.max_parts, len(parts))
            self.recoveries += 1

    def report(self):
        return {
            "verified_backups": self.recoveries,
            "total_backup_bytes": self.total,
            "largest_backup_bytes": self.largest,
            "max_fragments": self.max_parts,
            "missing_part_refusals": self.recoveries,
            "stale_pin_refusals": self.recoveries - 1,
            "stale_coin_refusals": self.recoveries - 1,
        }
