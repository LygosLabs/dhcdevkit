// A public, throwaway fixture. None of these outputs can receive real funds.
import {execFileSync} from "node:child_process";
import {createHash} from "node:crypto";
import {readFileSync, writeFileSync, mkdtempSync, rmSync} from "node:fs";
import {resolve, join} from "node:path";
import {tmpdir} from "node:os";
import assert from "node:assert/strict";

const cli = resolve(process.env.HDK_BIN_DIR || "../hdk/target/release", "hdk");
const root = mkdtempSync(join(tmpdir(), "hdk-sample-"));
const folder = join(root, "trial");
const run = (...args) => execFileSync(cli,args,{cwd:folder});
const read = file => readFileSync(join(folder, file), "utf8").trim();
const digest = bytes => createHash("sha256").update(bytes).digest("hex");
try {
  execFileSync(cli,["demo",folder,"--lots","--simulate-all","--profile","hashcover","--workers","4"]);
  const approval = ["archive.hdk","funding.hex","--approved","approved.id"];
  const bundle = run("pack",...approval);
  const sample = {id:read("approved.id"), fundingTx:read("funding.hex"),
    bundle:bundle.toString("base64"), choices:[]};
  const receipts=read("simulation.jsonl").split("\n").map(line=>JSON.parse(line));
  for(const label of ["liquidate-07-85","liquidate-07-100","repay","cancel"]){
    const receipt=receipts.find(item=>item.label===label);
    assert.ok(receipt);
    const claim=run("claim",...approval,label);
    const pin=digest(claim);
    writeFileSync(join(folder,"claim.hdkc"),claim);
    writeFileSync(join(folder,"decision.json"),JSON.stringify(receipt));
    const full=run("settle","archive.hdk","funding.hex","decision.json");
    assert.deepEqual(run("redeem","claim.hdkc","funding.hex","--sha256",pin,
      "--receipt","decision.json"),full);
    sample.choices.push({label,receipt,pin,claim:claim.toString("base64"),
      settlementSha256:digest(Buffer.from(full.toString().trim(),"hex"))});
  }
  writeFileSync("sample.json",JSON.stringify(sample)+"\n");
} finally {
  rmSync(root,{recursive:true,force:true});
}
