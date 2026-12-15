"""Generate synthetic offline handoffs via the existing separate HDK processes."""

import json
import os
import subprocess
import sys
from pathlib import Path

from participants import Lab, coin

root = Path(sys.argv[1])
binaries = Path(sys.argv[2])
profile = sys.argv[3]
lab = Lab(binaries, root, profile, recipients=2)
source = coin(os.urandom(32).hex() + ":0", 10_010_000, lab.script)
opened = lab.prepare("open", [source], 10_000_000, 0)
details = json.loads(
    subprocess.check_output(
        [
            "node",
            "--input-type=module",
            "-e",
            'import {inspectFundingTx} from "./dist/node.js";'
            'const tx = await inspectFundingTx(process.argv[1]);'
            'console.log(JSON.stringify([tx.collateralOutpoint.outpoint,'
            'tx.collateralOutput.scriptPubkeyHex]));',
            opened.funding.read_text(),
        ]
    )
)
previous = coin(details[0], 10_000_000, details[1])
reserve = coin(os.urandom(32).hex() + ":1", 2_500_000, lab.script)
for i, amount in enumerate([1_000_000, 2_000_000]):
    coins = [previous, reserve] if i == 0 else [reserve, previous]
    lab.prepare(
        f"option-{i}",
        coins,
        10_000_000 + amount,
        2_490_000 - amount,
        prior=opened,
        mixed=i == 1,
    )
