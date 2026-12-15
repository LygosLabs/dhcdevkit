import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {setImmediate as tick} from "node:timers/promises";
import {setup,samples} from "./harness.mjs";

const sample=samples.choices[0];
const sha256 = tx => createHash("sha256").update(Buffer.from(tx,"hex")).digest("hex");
test("each sample matches the native settlement bytes in either format",()=>{
  const {el,select,status,proof}=setup();
  assert.equal(el("size").textContent,"553 vB");
  const byId=new Map();
  for (const format of ["claim","bundle"]){
    select("format",format);
    for(const [i,choice] of samples.choices.entries()){
      select("outcome",i);
      assert.equal(status(),"verified",el("status").textContent);
      assert.equal(el("label").textContent,choice.label);
      assert.equal(sha256(proof("Signed transaction")),choice.settlementSha256);
      assert.equal(el("export").hidden,false);
      byId.set(choice.label,[proof("Transaction ID"),proof("Witness transaction ID")]);
    }
  }
  assert.equal(byId.get("repay")[0],byId.get("cancel")[0]);
  assert.notEqual(byId.get("repay")[1],byId.get("cancel")[1]);
});

test("local files allow independent verification before the receipt arrives",async()=>{
  const {el,status,proof,load,verify}=setup();
  el("local").onclick();
  for(const format of ["claim","bundle"]){
    load(format);
    const receipt=el("receipt").files;
    el("receipt").files=[];
    await verify();
    assert.equal(status(),"verified",el("status").textContent);
    assert.equal(el("export").hidden,true);
    assert.equal(el("download").hidden,true);
    assert.equal(el("payouts").hidden,format==="bundle");
    el("receipt").files=receipt;
    await verify();
    assert.equal(status(),"verified",el("status").textContent);
    assert.equal(sha256(proof("Signed transaction")),sample.settlementSha256);
    assert.ok(!el("rows").textContent.includes("Liquidator"));
    el("clear").onclick();
    assert.equal(el("review").hidden,true);
    assert.equal(el("proof").textContent,"");
    assert.equal(el("pin").value,"");
  }
});

test("wrong receipt, pin, file and stale reads cannot leave an old export",async()=>{
  const {el,status,send,load,verify}=setup();
  el("local").onclick();
  for(const bad of [
    ()=>{el("receipt").files=[new File([JSON.stringify(samples.choices[1].receipt)],"receipt.json")];},
    ()=>{el("pin").value="00".repeat(32);},
    ()=>{el("file").files=[new File(["bad"],"test.hdkc")];},
    ()=>{el("funding").files=[new File(["00"],"funding.hex")];},
  ]){
    load("claim");
    await verify();
    assert.equal(status(),"verified");
    bad();
    await verify();
    assert.equal(status(),"error");
    assert.equal(el("review").hidden,true);
    assert.equal(el("export").onclick,null);
    assert.equal(el("proof").textContent,"");
  }
  load("bundle");
  send("files","submit");
  el("clear").onclick();
  await tick();
  assert.equal(status(),"idle");
  assert.equal(el("review").hidden,true);
});
