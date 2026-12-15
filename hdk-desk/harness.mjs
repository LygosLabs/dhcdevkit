// Load the actual single-file build, including its embedded WebAssembly.
// Domino supplies a DOM. The file controls below carry real Node File objects.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";
import {setImmediate as tick} from "node:timers/promises";
import domino from "domino";

const html=readFileSync(new URL("./dist/recovery-desk.html",import.meta.url),"utf8");
export const samples=JSON.parse(readFileSync(new URL("./sample.json",import.meta.url),"utf8"));
export function setup() {
  const win=domino.createWindow(html);
  const document=win.document;
  const el=id=>document.getElementById(id);
  const send=(id,type)=>el(id).dispatchEvent(new win.Event(type,{cancelable:true,bubbles:true}));
  // Domino does not implement native select/file value controls or form.reset.
  for(const id of ["format","outcome"]) Object.defineProperty(el(id),"value",{
    writable:true,value:el(id).querySelector("option").value,
  });
  for(const id of ["file","funding","receipt"]) Object.defineProperty(el(id),"files",{
    writable:true,value:[],
  });
  el("files").reset=()=>{
    for(const id of ["file","funding","receipt"]) el(id).files=[];
    el("pin").value="";
  };
  const select = (id,value)=>{el(id).value=String(value);send(id,"change");};
  const proof = key=>Array.from(el("proof").querySelectorAll("dt"))
      .find(node=>node.textContent===key)?.nextElementSibling.textContent;
  const status = () => el("status").getAttribute("data-kind");
  const verify = async()=>{
    send("files","submit");
    await tick();
    assert.notEqual(status(),"idle");
  };
  const attach = ({bytes,pin,funding,receipt})=>{
    el("file").files=[new File([bytes],"input.bin")];
    el("pin").value=pin;
    el("funding").files=[new File([funding],"funding.hex")];
    el("receipt").files=receipt?[new File([receipt],"receipt.json")]:[];
    send("files","change");
  };
  const load = (format,choice=samples.choices[0])=>{
    const claim=format==="claim";
    attach({
      bytes:Buffer.from(claim?choice.claim:samples.bundle,"base64"),
      pin:claim?choice.pin:samples.id,
      funding:samples.fundingTx,
      receipt:JSON.stringify(choice.receipt)
    });
  };
  // There is no fetch, socket, storage or network API in this context.
  runInNewContext(document.querySelector("script:not([id])").textContent,
      {document,atob,URL,TextEncoder,TextDecoder,WebAssembly,Uint8Array,ArrayBuffer,DataView});
  return {el,select,status,send,proof,load,attach,verify};
}
