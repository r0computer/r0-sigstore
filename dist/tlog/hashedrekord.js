// Modified by r0, 2026
/*
 * HashedRekord transparency log entry verification
 *
 * Based on sigstore-js:
 * https://github.com/sigstore/sigstore-js/blob/main/packages/verify/src/tlog/hashedrekord.ts
 *
 * Key differences from sigstore-js:
 * - Browser-compatible: uses Uint8Array instead of Buffer for binary data
 * - Direct bundle field comparison instead of SignatureContent abstraction
 * - Adds verifyHashedRekordV002Body() - new functionality (reference only supports v0.0.1)
 */
import { base64ToUint8Array, digest, hexToUint8Array, uint8ArrayEqual } from "@r0computer/crypto";
import { preAuthEncoding } from "../dsse.js";
import { getHashAlgorithm } from "../interfaces.js";
import { assertLoggedCertificate } from "./body.js";
export async function verifyHashedRekordBody(entry, bundle, cert) {
    const hashedRekordEntry = entry;
    switch (hashedRekordEntry.apiVersion) {
        case "0.0.1":
            return verifyHashedRekordV001Body(hashedRekordEntry, bundle, cert);
        case "0.0.2":
            return verifyHashedRekordV002Body(hashedRekordEntry, bundle, cert);
        default:
            throw new Error(`Unsupported hashedrekord version: ${hashedRekordEntry.apiVersion}`);
    }
}
function verifyHashedRekordV001Body(entry, bundle, cert) {
    const spec = entry.spec;
    if (!bundle.messageSignature) {
        throw new Error("Bundle missing messageSignature for hashedrekord entry");
    }
    assertLoggedCertificate(cert, spec.signature?.publicKey?.content, true);
    const tlogSig = spec.signature.content || "";
    const tlogSigBytes = base64ToUint8Array(tlogSig);
    const bundleSigBytes = base64ToUint8Array(bundle.messageSignature.signature);
    if (!uint8ArrayEqual(tlogSigBytes, bundleSigBytes)) {
        throw new Error("Signature mismatch between TLog entry and bundle");
    }
    const tlogDigest = spec.data.hash?.value || "";
    const tlogDigestBytes = hexToUint8Array(tlogDigest);
    const bundleDigestBytes = base64ToUint8Array(bundle.messageSignature.messageDigest.digest);
    if (!uint8ArrayEqual(tlogDigestBytes, bundleDigestBytes)) {
        throw new Error("Digest mismatch between TLog entry and bundle");
    }
}
// New functionality for HashedRekord v0.0.2 (not in sigstore-js reference, which only supports v0.0.1)
// Rekor v2 logs DSSE bundles as hashedrekord too: the entry then holds the envelope signature and the
// hash of the envelope's PAE (same reconstruction as sigstore-go's verify/tlog.go).
async function verifyHashedRekordV002Body(entry, bundle, cert) {
    const spec = entry.spec.hashedRekordV002;
    assertLoggedCertificate(cert, spec?.signature?.verifier?.x509Certificate?.rawBytes, false);
    let bundleSigB64;
    let bundleDigestBytes;
    if (bundle.messageSignature) {
        bundleSigB64 = bundle.messageSignature.signature;
        bundleDigestBytes = base64ToUint8Array(bundle.messageSignature.messageDigest.digest);
    }
    else if (bundle.dsseEnvelope) {
        const env = bundle.dsseEnvelope;
        bundleSigB64 = env.signatures[0].sig;
        const pae = preAuthEncoding(env.payloadType, base64ToUint8Array(env.payload));
        bundleDigestBytes = await digest(getHashAlgorithm(spec.data.algorithm), pae);
    }
    else {
        throw new Error("Bundle missing messageSignature or dsseEnvelope for hashedrekord v0.0.2 entry");
    }
    // NOTE: HashedRekord v0.0.2 uses single base64 encoding (unlike intoto which is double-encoded)
    // Verified against Sigstore conformance test suite bundles
    const tlogSigBytes = base64ToUint8Array(spec.signature.content || "");
    if (!uint8ArrayEqual(tlogSigBytes, base64ToUint8Array(bundleSigB64))) {
        throw new Error("Signature mismatch between TLog entry and bundle (v0.0.2)");
    }
    const tlogDigestBytes = base64ToUint8Array(spec.data.digest || "");
    if (!uint8ArrayEqual(tlogDigestBytes, bundleDigestBytes)) {
        throw new Error("Digest mismatch between TLog entry and bundle (v0.0.2)");
    }
}
