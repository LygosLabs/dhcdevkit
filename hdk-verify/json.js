import { parseStrictJson, MAX_FRAME_SIZE } from "../hdk-js/dist/index.js";

function jsonValue(value) {
  if (Array.isArray(value)) return value.map(jsonValue);
  if (value === null || typeof value === "string") return value;
  if (value.kind === "object")
    return Object.fromEntries(value.entries.map(([k, v]) => [k, jsonValue(v)]));
  if (value.kind === "int" && Number.isSafeInteger(Number(value.value))) return Number(value.value);
  throw new Error("Use exact decimal strings for satoshis and integers for counts.");
}
export function readRecord(bytes) {
  return jsonValue(parseStrictJson(bytes, { maxBytes: MAX_FRAME_SIZE, maxDepth: 16 }));
}
