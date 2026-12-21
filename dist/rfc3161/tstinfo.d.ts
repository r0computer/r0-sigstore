// Modified by r0, 2026
import { ASN1Obj } from "@r0computer/crypto";
export declare class TSTInfo {
    root: ASN1Obj;
    constructor(asn1: ASN1Obj);
    get version(): bigint;
    get genTime(): Date;
    get messageImprintHashAlgorithm(): string;
    get messageImprintHashedMessage(): Uint8Array;
    get raw(): Uint8Array;
    verify(data: Uint8Array): Promise<void>;
    private get messageImprintObj();
}
