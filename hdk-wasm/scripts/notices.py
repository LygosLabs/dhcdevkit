"""Collect redistribution notices from the cached, locked WebAssembly build."""

import json
import subprocess
import tomllib
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main():
    metadata = subprocess.check_output(
        [
            "cargo",
            "metadata",
            "--offline",
            "--locked",
            "--format-version",
            "1",
            "--filter-platform",
            "wasm32-unknown-unknown",
        ],
        cwd=ROOT,
    )
    packages = sorted(
        (p for p in json.loads(metadata)["packages"] if p["source"]),
        key=lambda p: (p["name"], p["version"]),
    )
    groups = defaultdict(list)

    def notice(name, license_id, text):
        clean = "\n".join(line.rstrip() for line in text.strip().splitlines())
        if not clean or "*/" in clean or "</script" in clean.lower():
            raise ValueError(f"Review the license text for {name} before embedding")
        groups[license_id, clean].append(name)

    # The generated bindings and the runtime ship the same MIT text.
    generator = tomllib.loads((ROOT / "tools/bindgen/Cargo.toml").read_text())[
        "dependencies"
    ]["wasm-bindgen-cli-support"]
    # Preserve the Rust toolchain credits independently of the project copyright.
    mit = (ROOT.parent / "LICENSE").read_text()
    credits = """Copyright (c) The Rust Project Developers
dlmalloc: Copyright (c) 2014 Alex Crichton
hashbrown: Copyright (c) 2016 Amanieu d'Antras"""
    notice(
        "Rust standard library including compiler_builtins, dlmalloc and hashbrown",
        "MIT",
        mit.replace(
            next(s for s in mit.splitlines() if s.startswith("Copyright ")), credits
        ),
    )
    cc0 = next(
        Path(p["manifest_path"]).parent / "LICENSE"
        for p in packages
        if p["name"] == "hex-conservative"
    )
    for pkg in packages:
        src = Path(pkg["manifest_path"]).parent
        name = f"{pkg['name']} {pkg['version']}"
        license_id = pkg["license"]
        if license_id == "CC0-1.0":
            notice(name, license_id, cc0.read_text())
        elif license_id == "MITNFA":
            # hex_lit declares MITNFA without shipping the text. Use the SPDX template.
            author = pkg["authors"][0].split(" <")[0]
            template = Path(__file__).with_name("MITNFA.txt").read_text()
            notice(name, license_id, f"Copyright (c) {author}\n\n{template}")
        elif license_id == "BSD-3-Clause":
            notice(name, license_id, (src / "LICENSE").read_text())
        elif license_id in (
            "MIT",
            "MIT OR Apache-2.0",
            "Unlicense OR MIT",
            "MIT/Apache-2.0",
            "(MIT OR Apache-2.0) AND Unicode-3.0",
        ):
            path = src / "LICENSE-MIT"
            text = (path if path.exists() else src / "LICENSE").read_text()
            notice(name, "MIT", text)
            if pkg["name"] == "wasm-bindgen":
                if generator != "=" + pkg["version"]:
                    raise ValueError(
                        "Review the wasm-bindgen generator version and license"
                    )
                notice("wasm-bindgen-cli-support " + pkg["version"], "MIT", text)
            if "Unicode-3.0" in license_id:
                unicode_text = (src / "LICENSE-UNICODE").read_text()
                notice(name, "Unicode-3.0", unicode_text)
                notice(
                    "Rust core Unicode tables",
                    "Unicode-3.0",
                    unicode_text.replace("1991-2023", "1991-2024"),
                )
        else:
            raise ValueError(f"Review {name} ({license_id}) before redistribution")
        if pkg["name"] == "secp256k1-sys":
            notice(
                f"libsecp256k1 (included in {name})",
                "MIT",
                (src / "depend/secp256k1/COPYING").read_text(),
            )

    print("DHC Dev Kit WebAssembly notices")
    print(
        "\nThese notices cover the verifier and recovery desk, including the build tools"
    )
    print("in the locked WebAssembly dependency graph. Where packages offer a choice")
    print(
        "between the MIT and Apache licenses, this distribution uses the MIT license."
    )
    for (license_id, text), names in groups.items():
        print("\n" + "-" * 72)
        print(license_id, *names, sep="\n")
        print("\n" + text)


if __name__ == "__main__":
    main()
