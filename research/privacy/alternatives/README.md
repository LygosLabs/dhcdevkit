# Could a different oracle keep the opening off chain?

This is a design review and a [size calculator](calc_sizes.py). No encrypted-exit implementation is included. A **new mathematical assumption** and a **new trusted party** are separate design decisions.

## Code-based encryption

HQC and Classic McEliece use error-correcting codes. They avoid lattices. [NIST selected HQC for standardization](https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption). That selection says nothing about the safety of composing it with a DHC.

One research design would have the existing oracle commit to an additional, independently verifiable encryption key for each outcome. Parties would each commit to a fresh secret in a private exit and encrypt the material needed to open that exit under the outcome key. Releasing the outcome would enable decryption. The private exit would show those fresh secrets rather than the public oracle opening. The public hashlock could remain as a fallback paying the same outputs.

This proposal has three unresolved requirements.

1. **Early settlement must be impossible.** Both parties need confidence that the other cannot use the extra branch early. A party that learns enough to use it early can take a different outcome. A fallback does nothing to prevent this. A key deterministically derived from an opening would need a separate analysis of the joint distribution, binding to the event, failures and key reuse.
2. **The data must be verifiable before funding.** A bad ciphertext or inconsistent announcement could force the fallback. The parties might need a proof of correct encryption or an interactive check. No such protocol has been implemented or verified here.
3. **The public exit remains publishable.** Even an honest private construction cannot prevent a holder of the public exit from publishing the opening. A cooperative close already achieves a limited form of this benefit with less complexity.

The oracle could retain the same operator and broadcast model, but the extra key and encryption scheme change the protocol and its safety assumptions. This is a poor default for a hash-only design.

## What the byte counts mean

With 52 named outcomes, one encryption key per outcome and one encapsulation per party per outcome, the raw overhead is as follows. Parameters come from the [HQC specification, section 4](https://pqc-hqc.org/doc/hqc_specifications_2026_10_12.pdf#page=44) and [Classic McEliece implementation sizes](https://classic.mceliece.org/impl.html).

| Scheme | Single public key | 52 public keys | 104 ciphertexts |
| --- | ---: | ---: | ---: |
| HQC-1 | 2,241 B | 116,532 B | 461,032 B |
| Classic McEliece 348864 | 261,120 B | 13,578,240 B | 9,984 B |

The counts exclude payload encryption, authenticated metadata, all framing and proofs. The calculator models two-output Typed spends at maximum balanced depth and includes the additional public fallback leaves. It estimates 554 vB for the existing public branch and 587 vB for a private branch with two fresh hashlocks plus a public fallback. These are hypothetical sizes. No encoding, signing procedure, node acceptance or security proof follows from the estimates. Comparisons against the 4 MiB frame ceiling apply only to the listed components.

Run `python3 -I calc_sizes.py` or add `--json`. The additional interactive rows count combinations and ciphertexts under explicit model parameters. They do not establish security levels for any protocol.

## Other options

* A transparent zero-knowledge proof could hide an opening if the spending rules could verify the relevant proof. The current [HDK scripts](../../../hdk/src/contract/events.rs) verify hash preimages directly. An off-chain proof alone cannot satisfy that on-chain condition.
* Classical Schnorr adaptor signatures explain the privacy of conventional DLC settlement. They rely on elliptic-curve discrete logarithms and change the intended post-quantum security properties.
* Private delivery and optimistic challenges move the burden to the oracle or a monitor. See the [tested counterexamples](../hash-only/README.md).

The practical recommendation is to reduce metadata leaks and preserve the unilateral fallback. See the [combined findings](../README.md).
