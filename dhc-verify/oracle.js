import { readRecord } from "./json.js";

// verifyOffer authenticates every signature against its own event, public key
// and commitment map. Require independent pins before any optional lookup.
export async function checkAnnouncements(offer, policy, mismatches, options) {
  const { announcements, lookupAnnouncements } = options;
  if (announcements === undefined && lookupAnnouncements === undefined) return;
  if (announcements !== undefined && lookupAnnouncements !== undefined)
    throw new Error("Choose announcement files or local oracle lookups, never both.");
  for (const key of ["oracleKeys", "eventId", "threshold"]) {
    if (!Object.hasOwn(policy, key) || mismatches.includes(key))
      throw new Error("Announcement review requires matching independent " + key + ".");
  }
  const signed = [offer.announcement, ...(offer.policy?.additional ?? []).map(([, a]) => a)];
  const records = lookupAnnouncements
    ? await lookupAnnouncements(policy.oracleKeys, policy.eventId)
    : announcements;
  if (!Array.isArray(records) || records.length !== signed.length)
    throw new Error("Provide one announcement for every oracle in the policy.");
  // Files may arrive in any order. A URL is explicitly paired with a pinned key.
  const pending = new Map(signed.map((a, index) => [a.signature, index]));
  for (const [index, bytes] of records.entries()) {
    const a = readRecord(bytes);
    const position = pending.get(a?.signature);
    const c = a?.commitments;
    if (
      position === undefined ||
      (lookupAnnouncements && position !== index) ||
      Object.keys(a).length !== 2 ||
      !c ||
      typeof c !== "object" ||
      Array.isArray(c) ||
      Object.keys(c).length !== signed[position].commitments.size
    )
      throw new Error("Missing, duplicate or different signed announcement.");
    for (const [label, digest] of signed[position].commitments) {
      if (
        !Object.hasOwn(c, label) ||
        !Array.isArray(c[label]) ||
        c[label].length !== digest.length ||
        digest.some((v, i) => c[label][i] !== v)
      )
        throw new Error("Oracle announcement commitments differ from the signed offer.");
    }
    pending.delete(a.signature);
  }
  return { source: lookupAnnouncements ? "loopback" : "files", matched: records.length };
}
