# @r0computer/sigstore

Verifies Sigstore bundles in the browser: the short-lived signing certificate and its chain, the signed certificate
timestamps, the transparency-log entry and its inclusion proof, signed timestamps, and an identity policy (who signed,
from which build workflow).

r0 uses it to check that the code a sealed server runs was built and signed from a known public release.

## Install

```sh
npm install @r0computer/sigstore
```

## Quick start

```js
import { SigstoreVerifier, TrustedRootProvider } from '@r0computer/sigstore';

const verifier = new SigstoreVerifier();
await verifier.loadSigstoreRootWithTUF(new TrustedRootProvider()); // fetch and verify the public trust root

const ok = await verifier.verifyArtifact(
  'https://github.com/org/repo/.github/workflows/release.yml@refs/tags/v1.2.3', // expected signer identity
  'https://token.actions.githubusercontent.com',                                // expected OIDC issuer
  bundle,                                                                        // the Sigstore bundle (JSON)
  artifactBytes,
);
```

## API

- `SigstoreVerifier`: `loadSigstoreRoot(trustedRoot)` or `loadSigstoreRootWithTUF(provider)`, then
  `verifyArtifact(identity, issuer, bundle, data, isDigestOnly?)`, `verifyArtifactPolicy(policy, bundle, data)` or
  `verifyDsse(bundle, policy)`.
- Policies: `AllOf`, `AnyOf`, `Identity` and the build-provenance certificate extension matchers.
- `TrustedRootProvider`: fetches the trust root through a TUF client (`@r0computer/tuf`).
- Timestamps: `verifyBundleTimestamp`, `verifyRFC3161Timestamp`.
- Errors: `VerificationError` and its subclasses for certificate, signature, log, timestamp and policy failures.

## Security notes

- Always pin the identity and issuer (or a policy). A valid signature from an unexpected signer proves nothing.
- Verification throws on failure; do not catch and ignore errors.

## Licence

Apache-2.0 (see LICENSE). Modified by r0, 2026; the original copyright notices are kept.
