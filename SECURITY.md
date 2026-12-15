# Reporting a security issue

Please report sensitive findings privately. In this repository on GitHub, open **Security** and choose **Report a vulnerability**. If the button is unavailable, open an issue asking for a private contact channel. Leave technical details out of that request.

Include the revision, the component, the behavior you expected and what you observed. A minimal example using disposable test data helps maintainers reproduce the issue. Explain which assumptions the example relies on and who could be affected. Please allow time for private review and coordinate disclosure with the maintainers.

Keep wallet backups, real contract archives, unreleased oracle openings, signing seeds and access credentials out of reports. Use synthetic keys and isolated regtest nodes. Do not test on anyone else's services or funds.

## Scope

The SDK, message formats, verifier, wallet adapters, reference oracle and examples are experimental. We focus fixes on the current development branch. There is no production release or mainnet deployment supported by this project.

An offline verification result cannot establish that a funding coin exists or remains unspent. A valid oracle announcement proves control of a signing key. The parties still need to authenticate that key and decide whether the oracle covers their agreement. See the [design](hdk/DESIGN.md) and [privacy findings](research/privacy/README.md).
