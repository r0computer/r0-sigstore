import type { SigstoreBundle } from "../bundle.js";
import type { X509Certificate } from "../x509/cert.js";
import { type RekorEntry } from "./body.js";
export declare function verifyHashedRekordBody(entry: RekorEntry, bundle: SigstoreBundle, cert: X509Certificate): Promise<void>;
