import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const base = fileURLToPath(new URL("../../", import.meta.url));
const dirs = ["linux-x86_64", "hdk/target/release", "hdk/target/debug"];
export const rustBinDir = process.env.HDK_RUST_BIN_DIR
  ? resolve(process.env.HDK_RUST_BIN_DIR)
  : dirs.map(dir => resolve(base, dir)).find(dir =>
      ["hdk", "hdk-oracle", "hdk-peer"].every(name => existsSync(resolve(dir, name))),
    );
if (!rustBinDir) throw new Error("Build HDK with --bins or set HDK_RUST_BIN_DIR");
