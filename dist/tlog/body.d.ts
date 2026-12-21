import type { SigstoreBundle, TLogEntry } from "../bundle.js";
import { X509Certificate } from "../x509/cert.js";
export interface RekorEntry {
    apiVersion: string;
    kind: string;
    spec: unknown;
}
export declare function verifyTLogBody(entry: TLogEntry, bundle: SigstoreBundle, cert: X509Certificate): Promise<void>;
export declare function assertLoggedCertificate(cert: X509Certificate, encoded: unknown, pem: boolean): void;
