import {createVerifierSync} from "../hdk-wasm/dist/browser.js";

const el = id => document.getElementById(id);
const from64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const write = (id, value) => {el(id).textContent = value;};
const money = x => x.toLocaleString("en-US") + " sats";
const make = (kind, value) => {
  const node = document.createElement(kind);
  if (value != null) node.textContent = value;
  return node;
};
const insert = (id, ...nodes) => {
  const target = el(id);
  target.textContent="";
  for (const item of nodes) target.appendChild(item);
};
const stat = (data, key, value) => data.push(make("dt",key),make("dd",value));
const sample = JSON.parse(el("fixtures").textContent);
let verifier, generation=0;
function message(kind, text) {
  el("status").setAttribute("data-kind", kind);
  write("status",text);
}
function save(name, content) {
  const link = make("a");
  link.href = URL.createObjectURL(new Blob([content], {type:"application/octet-stream"}));
  link.download = name;
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}
function reset() {
  generation++;
  el("review").hidden=true;
  el("inputs").hidden=true;
  el("export").onclick=null;
  el("proof").parentElement.open=false;
  for (const id of ["inputs","proof","rows","split","evidence","label","locked","fee","size"]) insert(id);
  message("idle","Select the file, its trusted verification value and the observed funding transaction.");
}
function preview({bytes, pin, fundingTx, receipt, example}) {
  const magic = String.fromCharCode(...bytes.subarray(0,4));
  if(magic !== "HDKC" && magic !== "HDKR") throw Error("Expected an HDKC claim or HDKR backup.");
  const isClaim = magic==="HDKC";
  const anchor = {fundingTx};
  // Supply the independently authenticated pin. A digest embedded in the
  // file or an unverified offer ID is not an independent source of approval.
  const opened = isClaim ? verifier.verifyClaim(bytes,pin,anchor)
      : verifier.verifyRecoveryBundle(bytes,pin,anchor);
  const tx = !receipt ? null : isClaim
      ? verifier.settleClaim(bytes,pin,anchor,receipt)
      : verifier.settleRecoveryBundle(bytes,pin,anchor,receipt);
  const locked = opened.matchedCoin.valueSats;
  const outputs = tx?.outputs ?? opened.outputs;
  const fee = tx?.feeSats ?? opened.feeSats ?? opened.contract.exitFeeSats;
  const label = isClaim ? opened.label : tx ? tx.outcomeLabel ?? "Timeout" : "";
  const proof = [];
  stat(proof,"Approved offer",opened.offerId);
  stat(proof,"Oracle event",isClaim?opened.eventId:opened.contract.eventId);
  stat(proof,"Collateral outpoint",isClaim?opened.prevout.outpoint:opened.matchedOutpoint.outpoint);
  stat(proof,isClaim?"Claim SHA-256":"Backup SHA-256",isClaim?opened.claimSha256:opened.bundleSha256);
  const lockTime = tx?.lockTime ?? (isClaim ? opened.lockTime : opened.contract.outcomeTime);
  if(lockTime >= 500000000) stat(proof,"Requires median time past above",String(lockTime));
  if(!isClaim && !tx && opened.contract.refundTime != null)
    stat(proof,"Refund after median time past",String(opened.contract.refundTime));
  if(tx || isClaim) stat(proof,"Transaction ID",tx?.txid ?? opened.unsignedTxid);
  if(tx) {
    stat(proof,"Witness transaction ID",tx.wtxid);
    stat(proof,"Signed transaction",tx.txHex);
  }
  insert("proof",...proof);
  el("payouts").hidden=!outputs;
  write("locked",locked.toLocaleString("en-US"));
  write("fee",money(fee));
  write("size",tx?tx.vbytes.toLocaleString("en-US")+" vB":"Pending");
  write("label",label);
  if(outputs) {
    const net=locked-fee;
    if(net<=0n || outputs.reduce((sum,o)=>sum+o.valueSats,0n)!==net) throw Error("Unbalanced payout.");
    const bars=[],rows=[];
    for(const [i,output] of outputs.entries()) {
      const bar=make("div");
      bar.style.flexGrow=String(output.valueSats);
      bars.push(bar);
      // Only the synthetic example has a locally authenticated recipient list.
      let name="Output "+i;
      if (example) name=label.startsWith("liquidate") && i===0 ? "Liquidator 07" : "Borrower";
      const line=make("div"),item=make("div");
      line.className="output";
      line.appendChild(make("span",name));
      line.appendChild(make("b",money(output.valueSats)));
      item.appendChild(line);
      item.appendChild(make("code",output.scriptPubkeyHex));
      rows.push(item);
    }
    insert("split",...bars);
    insert("rows",...rows);
  }
  insert("evidence",
      make("span", isClaim ? "1 signed exit" : opened.contract.exitCount+" signed exits"),
      make("span",bytes.length.toLocaleString("en-US")+" bytes received"),
      make("span", tx ? (lockTime > 0 ? "Check maturity" : "Receipt verified") : "Waiting for receipt"));
  el("export").hidden=!tx;
  if(tx) el("export").onclick=()=>save("regtest-"+tx.txid+".hex",tx.txHex+"\n");
  el("download").hidden=!example;
  if(example) {
    const files=[[isClaim?"claim.hdkc":"recovery.hdkr",bytes],["funding.hex",fundingTx],["receipt.json",receipt],
        [isClaim?"claim.sha256":"approved.id",pin]];
    insert("inputs",...files.map(([name,data])=>{
      const button=make("button",name);
      button.onclick=()=>save(name,data);
      return button;
    }));
  }
  el("review").hidden=false;
  message("verified",tx?"Signatures and settlement verified against the supplied coin.":
      "Signatures verified against the supplied coin. No settlement assembled.");
}
function fail(error) {
  reset();
  message("error", "Could not verify. "+(error.message || String(error)).slice(0,250));
}
function demonstrate() {
  reset();
  try {
    const option=sample.choices[Number(el("outcome").value)];
    const one=el("format").value==="claim";
    preview({bytes:from64(one?option.claim:sample.bundle),pin:one?option.pin:sample.id,
      fundingTx:sample.fundingTx,receipt:JSON.stringify(option.receipt),example:true});
  } catch(error) { fail(error); }
}
function bounded(id,limit) {
  const file=el(id).files[0];
  if(!file || !file.size || file.size>limit) throw Error("Missing or oversized "+id+" file.");
  return file;
}
async function openFiles(event) {
  event.preventDefault();
  reset();
  const attempt=generation;
  try {
    const pin=el("pin").value.trim().toLowerCase();
    if(!/^[a-f0-9]{64}$/.test(pin)) throw Error("Use a 64-character hexadecimal verification value.");
    message("idle","Checking the selected files…");
    const [file, fundingTx, receipt]=await Promise.all([
        bounded("file",5242958).arrayBuffer(),bounded("funding",2*1024*1024+2).text(),
        el("receipt").files.length ? bounded("receipt",4*1024*1024).text() : null,
    ]);
    if (attempt!==generation) return;
    if(receipt!==null && !receipt.trim()) throw Error("The selected receipt is empty.");
    preview({bytes:new Uint8Array(file),pin,fundingTx:fundingTx.trim(),receipt,example:false});
  } catch(error){if(attempt===generation) fail(error);}
}
function switchMode(local) {
  el("local").setAttribute("aria-pressed",String(local));
  el("sample").setAttribute("aria-pressed",String(!local));
  el("files").hidden=!local;
  el("demo").hidden=el("hint").hidden=local;
  el("files").reset();
  if(local) reset();
  else demonstrate();
}
try {
  verifier=createVerifierSync(from64(el("wasm").textContent));
  for(const id of ["format","outcome"]) el(id).addEventListener("change",demonstrate);
  el("files").addEventListener("input",reset);
  el("files").addEventListener("change",reset);
  el("files").addEventListener("submit",openFiles);
  el("clear").onclick=()=>switchMode(true);
  el("local").onclick=()=>switchMode(true);
  el("sample").onclick=()=>switchMode(false);
  el("download").onclick=()=>{el("inputs").hidden=!el("inputs").hidden;};
  demonstrate();
} catch(error){fail(error);}
