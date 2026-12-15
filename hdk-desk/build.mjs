import {readFileSync,writeFileSync,mkdirSync} from "node:fs";
import {build} from "esbuild";
import assert from "node:assert/strict";

const wasm=readFileSync("../hdk-wasm/dist/wasm/hdk_wasm_bg.wasm").toString("base64");
const samples=readFileSync("sample.json","utf8").trim();
const result=await build({
  entryPoints:["app.js"], bundle:true, platform:"browser", write:false, format:"iife",
  target:"es2022", minify:true, legalComments:"inline",
  define:{"import.meta.url":JSON.stringify("file:///offline/")},
});
const js=result.outputFiles[0].text;
assert.ok(!js.toLowerCase().includes("</script"));
let html=readFileSync("index.html","utf8")
  .replace("<!-- STYLE -->",()=>"<style>"+readFileSync("style.css","utf8")+"</style>")
  .replace("<!-- WASM -->",()=>wasm)
  .replace("<!-- SAMPLES -->",()=>samples.replaceAll("<","\\u003c"))
  .replace("<!-- APP -->",()=>"<script>"+js+"</script>");
assert.ok(!html.includes("<!-- "));
mkdirSync("dist",{recursive:true});
writeFileSync("dist/recovery-desk.html",html);
console.log("Built offline recovery desk",Buffer.byteLength(html),"bytes");
