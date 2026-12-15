// Each step receives a concrete set of public messages. The verifier itself
// runs exactly as it does for files supplied by the user.
export const stages = [
  [
    "Offer",
    "Inspect the oracle, event, collateral and every payout. Your offer ID is still unpinned. Neither party has signed its exits yet.",
  ],
  [
    "Accept",
    "The lender has signed all exits. Check every payout, independently approve the exact offer and save its ID before signing.",
  ],
  [
    "Sign",
    "The saved ID now matches both signed batches. Both backup acknowledgments and separate wallet approval are still pending.",
  ],
  [
    "Backups",
    "Both parties signed acknowledgments for the same archive. The signatures cannot prove how long either copy will survive.",
  ],
  [
    "Funding",
    "The wallet input is signed. This offline example uses a synthetic coin and has no chain confirmation.",
  ],
  [
    "Lender approval",
    "A new contract increases collateral by 2,000,000 sats. The lender has approved spending the old lock. The borrower can still review the update.",
  ],
  [
    "Signed top-up",
    "The old contract’s joint signatures and the borrower’s extra wallet input verify against the successor agreement.",
  ],
  [
    "Split settlement",
    "The oracle opening selects liquidator 7. Compare both output amounts and the full settlement witness with the proposed transaction.",
  ],
];

export const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

export function walkthrough(step) {
  const initial = (file) => bytes(WALKTHROUGH["initial/" + file]);
  const current = step < 5 ? initial : (file) => bytes(WALKTHROUGH["topup/" + file]);
  const frames =
    step < 5
      ? ["offer.hdk", "accept.hdk", "sign.hdk"].slice(0, step + 1).map(initial)
      : [current("archive.hdk")];
  const options = {};
  if (step >= 3) {
    frames.push(current("borrower.ack"), current("lender.ack"));
    options.requireBackups = true;
  }
  if (step === 4 || step >= 6) options.funding = current("funding.hex");
  if (step >= 5) {
    options.previous = [
      { archive: initial("archive.hdk"), id: initial("approved.id"), funding: initial("funding.hex") },
    ];
    options.lenderPsbt = current("lender.psbt");
  }
  if (step === 7) {
    options.receipt = current("receipt.json");
    options.exit = current("exit.hex");
  }
  const policy = JSON.parse(new TextDecoder().decode(current("reference.json")));
  if (step < 2) delete policy.offerId;
  options.requireTerms = true;
  return { frames, options, policy };
}
