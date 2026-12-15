// Run from HDK's disposable regtest fixture. The chain runner checks these
// bytes against the native settlement and confirms the corresponding spend.
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {createHash} from "node:crypto";
import {mkdtempSync,readFileSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {fileURLToPath} from "node:url";
import {setup} from "./harness.mjs";

const [approvedId]=process.argv.slice(2);
assert.match(approvedId,/^[a-f0-9]{64}$/);
const portable=fileURLToPath(new URL("../hdk-wasm/scripts/recovery.mjs",import.meta.url));
const expected=execFileSync(process.execPath,[portable,approvedId],{encoding:"utf8"}).trim();
const receipt=readFileSync("receipt.json");
const funding=readFileSync("funding.hex");
const decision=JSON.parse(receipt);
const dir=mkdtempSync(join(tmpdir(),"hdk-recovery-window-"));
try {
  const approved=join(dir,"approved.id");
  writeFileSync(approved,approvedId,{flag:"wx"});
  const pack=(action,...rest)=>execFileSync(join(process.env.HDK_BIN_DIR,"hdk"),
    [action,"archive.hdk","funding.hex","--approved",approved,...rest],
    {maxBuffer:6*1024*1024});
  const {el,status,proof,verify,attach}=setup();
  el("local").onclick();
  const check=async(bytes,pin)=>{
    attach({bytes,pin,funding});
    await verify();
    assert.equal(status(),"verified",el("status").textContent);
    assert.equal(el("export").hidden,true);
    el("clear").onclick();
    attach({bytes,pin,funding,receipt});
    await verify();
    assert.equal(status(),"verified",el("status").textContent);
    assert.equal(el("export").hidden,false);
    assert.equal(proof("Approved offer"),approvedId);
    assert.equal(proof("Signed transaction"),expected);
    assert.equal(el("label").textContent,decision.label??"Timeout");
    assert.ok(!el("rows").textContent.includes("Liquidator"));
  };
  await check(pack("pack"),approvedId);
  if(decision.kind==="event") {
    const bytes=pack("claim",decision.label);
    // The synthetic issuer supplies a digest in place of authenticated delivery.
    const pin=createHash("sha256").update(bytes).digest("hex");
    await check(bytes,pin);
  }
  process.stdout.write(proof("Signed transaction"));
} finally {
  rmSync(dir,{recursive:true,force:true});
}
