/**
 * Base class for all verification errors
 * Provides structured error handling with error codes
 */
export declare class VerificationError extends Error {
    code: string;
    constructor(code: string, message: string);
}
/**
 * Error thrown when timestamp verification fails
 */
export declare class TimestampError extends VerificationError {
    constructor(message: string);
}
/**
 * Error thrown when certificate verification fails
 */
export declare class CertificateError extends VerificationError {
    constructor(message: string);
}
/**
 * Error thrown when transparency log verification fails
 */
export declare class TLogError extends VerificationError {
    constructor(message: string);
}
/**
 * Error thrown when signature verification fails
 */
export declare class SignatureError extends VerificationError {
    constructor(message: string);
}
/**
 * Error thrown when policy verification fails
 */
export declare class PolicyError extends VerificationError {
    constructor(message: string);
}
