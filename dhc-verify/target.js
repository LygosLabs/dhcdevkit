// Target-specific script compatibility rules.
// Bare P2MR scriptPubKeys and addresses reveal only a Merkle root, so hidden
// leaves behind payout, change, backup, or unverified wallet roots cannot be
// verified offline.
import { hexToBytes, parseCanonicalFundingTx } from "../hdk-js/dist/index.js";

export const TARGETS = Object.freeze(["hashstone"]);

export const HASHSTONE_LIMITS =
  "Hashstone checks HashCover (0xc0) contracts, supplied predecessors and disclosed script versions for known funding inputs. Bare P2MR script roots and addresses hide payout, change and backup paths. Check the wallet descriptor independently. Offline review cannot establish active node consensus or policy rules.";

export function parseTarget(value) {
  if (value === undefined) return null;
  if (typeof value !== "string" || !TARGETS.includes(value)) {
    throw new Error(
      "Unsupported target: " + String(value) + ". Supported targets: " + TARGETS.join(", ") + ".",
    );
  }
  return value;
}

export function checkContractProfile(target, profile, subject = "contract") {
  if (!target || profile === "hash-cover") return;
  const found = profile === "typed" ? "Typed (0xc2)" : "unsupported profile " + String(profile);
  throw new Error(`Target ${target} requires HashCover (0xc0) scripts. The ${subject} uses ${found}.`);
}

// A P2MR control block has one header byte and a mandatory low bit. A
// Taproot script path also carries a 32-byte internal key. Both allow
// at most 128 Merkle siblings. --observed only checks the disclosed format.
function checkPath(target, script, witness, label) {
  const p2mr = /^5220[0-9a-f]{64}$/.test(script);
  if (!p2mr && !/^5120[0-9a-f]{64}$/.test(script)) return;
  if (!witness.length || (!p2mr && witness.length === 1)) return;
  const control = witness.at(-1);
  if (witness.length >= 2 && control[0] === 0x50) {
    throw new Error(`Target ${target} rejects non-standard annex on ${label}.`);
  }
  const path = control.length - (p2mr ? 1 : 33);
  if (witness.length < 2 || path < 0 || path > 128 * 32 || path % 32 || (p2mr && !(control[0] & 1))) {
    throw new Error(`Malformed ${p2mr ? "P2MR" : "Taproot"} witness on ${label}.`);
  }
  const version = control[0] & 0xfe;
  if (version === 0xc0) return;
  const found = version === 0xc2 ? "Typed (0xc2)" : "unsupported leaf version 0x" + version.toString(16).padStart(2, "0");
  throw new Error(`Target ${target} requires HashCover (0xc0) scripts. The ${label} uses ${found}.`);
}

function knownInputScripts(offer) {
  if (offer.funding) return offer.funding.inputs.map((i) => i.output.script_pubkey);
  const scripts = [null];
  if (offer.terms.reserve) scripts.push(offer.terms.reserve.output.script_pubkey);
  return scripts;
}

export async function checkFundingWitnesses(target, fundingTxHex, expectedTxid, offer, label) {
  if (!target) return;
  const tx = await parseCanonicalFundingTx(hexToBytes(fundingTxHex));
  if (tx.txid !== expectedTxid) return;
  const scripts = knownInputScripts(offer);
  for (let i = 0; i < tx.inputs.length; i++) {
    checkPath(target, scripts[i], tx.inputs[i].witness, label + " input " + i);
  }
}

export function targetReport(target, predecessorsChecked, fundingWitnessesVerified) {
  if (!target) return null;
  return {
    name: target,
    requiredProfile: "hash-cover",
    requiredLeafVersion: "0xc0",
    contractChecked: true,
    predecessorsChecked,
    fundingWitnessesVerified: Boolean(fundingWitnessesVerified),
    bareScriptRootsChecked: false,
    nodeRulesChecked: false,
  };
}
