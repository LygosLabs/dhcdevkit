"""Package a same-toolchain build and verify the standalone CLI without sibling files."""

import json
import os
import subprocess
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

PROJECT = Path(__file__).resolve().parents[1]
DIST = PROJECT / "dist"
FILES = ("dhc-verify.html", "dhc-verify.mjs", "LICENSE", "THIRD_PARTY_NOTICES.txt")


def main():
    destination = DIST / "dhc-verify.zip"
    with TemporaryDirectory(dir=DIST) as work, TemporaryDirectory() as clean:
        archive = Path(work) / destination.name
        with ZipFile(archive, "w") as package:
            for name in (*FILES, "SHA256SUMS"):
                # ZipInfo fixes the timestamp. Only ship the files listed above.
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                package.writestr(
                    info, (DIST / name).read_bytes(), compress_type=ZIP_DEFLATED
                )
        with ZipFile(archive) as package:
            package.extractall(clean)
        root = Path(clean)
        expected = "".join(
            f"{sha256((root / name).read_bytes()).hexdigest()}  {name}\n"
            for name in FILES
        )
        if expected != (root / "SHA256SUMS").read_text():
            raise ValueError("standalone files do not match the build manifest")
        inputs = PROJECT / "walkthrough/initial"
        result = subprocess.check_output(
            [
                "node",
                "dhc-verify.mjs",
                "--require-terms",
                "--require-backups",
                "--policy",
                inputs / "reference.json",
                "--funding",
                inputs / "funding.hex",
                inputs / "offer.hdk",
                inputs / "accept.hdk",
                inputs / "sign.hdk",
                inputs / "borrower.ack",
                inputs / "lender.ack",
            ],
            cwd=clean,
        )
        if json.loads(result)["verdict"] != "match":
            raise ValueError("standalone review failed")
        os.replace(archive, destination)
    print(f"{sha256(destination.read_bytes()).hexdigest()}  {destination.name}")


if __name__ == "__main__":
    main()
