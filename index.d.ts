// Type definitions for openssl-native
// Project: https://github.com/tahayucegok/openssl-nodejs
// Definitions by: Taha Yucegok

/// <reference types="node" />

declare module 'openssl-native' {
  /**
   * Supported hash algorithms
   */
  export type HashAlgorithm = 
    | 'sha1' | 'sha224' | 'sha256' | 'sha384' | 'sha512'
    | 'sha3-256' | 'sha3-384' | 'sha3-512'
    | 'md5' | 'blake2b512' | 'blake2s256';

  /**
   * Supported cipher algorithms
   */
  export type CipherAlgorithm = 
    | 'aes-128-cbc' | 'aes-192-cbc' | 'aes-256-cbc'
    | 'aes-128-gcm' | 'aes-192-gcm' | 'aes-256-gcm'
    | 'aes-128-ctr' | 'aes-192-ctr' | 'aes-256-ctr'
    | 'aes-128-ecb' | 'aes-192-ecb' | 'aes-256-ecb'
    | 'chacha20' | 'chacha20-poly1305';

  /**
   * Supported elliptic curves
   */
  export type EllipticCurve = 'prime256v1' | 'secp384r1' | 'secp521r1';

  /**
   * RSA/EC key pair
   */
  export interface KeyPair {
    publicKey: string;
    privateKey: string;
  }

  /**
   * Encrypted data with auth tag (for GCM mode)
   */
  export interface EncryptedData {
    ciphertext: Buffer;
    authTag: Buffer;
  }

  /**
   * OpenSSL version info
   */
  export interface VersionInfo {
    version: string;
    versionNumber: number;
  }

  // Hash Functions
  /**
   * Hash data with specified algorithm
   * @param algorithm - Hash algorithm to use
   * @param data - Data to hash
   * @returns Hash digest
   */
  export function hash(algorithm: HashAlgorithm, data: Buffer): Buffer;

  /**
   * Create a hash instance for streaming
   * @param algorithm - Hash algorithm to use
   * @returns Hash instance
   */
  export function createHash(algorithm: HashAlgorithm): Hash;

  export class Hash {
    /**
     * Update hash with data
     * @param data - Data to add to hash
     * @returns this for chaining
     */
    update(data: Buffer): this;

    /**
     * Finalize hash and return digest
     * @returns Hash digest
     */
    digest(): Buffer;
  }

  // Cipher Functions
  /**
   * Encrypt data
   * @param algorithm - Cipher algorithm to use
   * @param key - Encryption key
   * @param iv - Initialization vector
   * @param plaintext - Data to encrypt
   * @param authTag - Authentication tag (for decryption with authenticated ciphers)
   * @param aad - Additional authenticated data
   * @returns Encrypted data (Buffer for non-authenticated, object with ciphertext and authTag for GCM)
   */
  export function encrypt(
    algorithm: CipherAlgorithm,
    key: Buffer,
    iv: Buffer,
    plaintext: Buffer,
    authTag?: Buffer,
    aad?: Buffer
  ): Buffer | EncryptedData;

  /**
   * Decrypt data
   * @param algorithm - Cipher algorithm to use
   * @param key - Decryption key
   * @param iv - Initialization vector
   * @param ciphertext - Data to decrypt
   * @param authTag - Authentication tag (required for authenticated ciphers)
   * @param aad - Additional authenticated data
   * @returns Decrypted data
   */
  export function decrypt(
    algorithm: CipherAlgorithm,
    key: Buffer,
    iv: Buffer,
    ciphertext: Buffer,
    authTag?: Buffer,
    aad?: Buffer
  ): Buffer;

  export class Cipher {
    constructor(mode: 'encrypt' | 'decrypt', algorithm: CipherAlgorithm, key: Buffer, iv: Buffer);

    /**
     * Update cipher with data
     * @param data - Data to process
     * @returns Processed data
     */
    update(data: Buffer): Buffer;

    /**
     * Finalize cipher operation
     * @returns Final processed data
     */
    final(): Buffer;

    /**
     * Get authentication tag (after encryption with authenticated cipher)
     * @returns Authentication tag
     */
    getAuthTag(): Buffer;

    /**
     * Set authentication tag (before decryption with authenticated cipher)
     * @param tag - Authentication tag
     * @returns this for chaining
     */
    setAuthTag(tag: Buffer): this;

    /**
     * Set additional authenticated data
     * @param aad - Additional authenticated data
     * @returns this for chaining
     */
    setAAD(aad: Buffer): this;
  }

  // RSA Functions
  /**
   * Generate RSA key pair
   * @param bits - Key size in bits (minimum 2048)
   * @returns RSA key pair
   */
  export function generateRSAKeyPair(bits?: number): KeyPair;

  /**
   * Encrypt data with RSA public key
   * @param data - Data to encrypt
   * @param publicKey - RSA public key in PEM format
   * @returns Encrypted data
   */
  export function rsaPublicEncrypt(data: Buffer, publicKey: string): Buffer;

  /**
   * Decrypt data with RSA private key
   * @param data - Data to decrypt
   * @param privateKey - RSA private key in PEM format
   * @returns Decrypted data
   */
  export function rsaPrivateDecrypt(data: Buffer, privateKey: string): Buffer;

  /**
   * Sign data with RSA private key
   * @param data - Data to sign
   * @param privateKey - RSA private key in PEM format
   * @param digest - Hash algorithm for signing
   * @returns Signature
   */
  export function rsaSign(data: Buffer, privateKey: string, digest: HashAlgorithm): Buffer;

  /**
   * Verify RSA signature
   * @param data - Original data
   * @param signature - Signature to verify
   * @param publicKey - RSA public key in PEM format
   * @param digest - Hash algorithm used for signing
   * @returns true if signature is valid
   */
  export function rsaVerify(data: Buffer, signature: Buffer, publicKey: string, digest: HashAlgorithm): boolean;

  // Elliptic Curve Functions
  /**
   * Generate EC key pair
   * @param curve - Elliptic curve name
   * @returns EC key pair
   */
  export function generateECKeyPair(curve?: EllipticCurve): KeyPair;

  /**
   * Sign data with ECDSA
   * @param data - Data to sign
   * @param privateKey - EC private key in PEM format
   * @returns Signature
   */
  export function ecdsaSign(data: Buffer, privateKey: string): Buffer;

  /**
   * Verify ECDSA signature
   * @param data - Original data
   * @param signature - Signature to verify
   * @param publicKey - EC public key in PEM format
   * @returns true if signature is valid
   */
  export function ecdsaVerify(data: Buffer, signature: Buffer, publicKey: string): boolean;

  /**
   * Compute ECDH shared secret
   * @param privateKey - Your EC private key in PEM format
   * @param publicKey - Peer's EC public key in PEM format
   * @returns Shared secret
   */
  export function ecdhComputeSecret(privateKey: string, publicKey: string): Buffer;

  // HMAC Functions
  /**
   * Compute HMAC
   * @param algorithm - Hash algorithm to use
   * @param key - HMAC key
   * @param data - Data to authenticate
   * @returns HMAC digest
   */
  export function hmac(algorithm: HashAlgorithm, key: Buffer, data: Buffer): Buffer;

  export class HMAC {
    constructor(algorithm: HashAlgorithm, key: Buffer);

    /**
     * Update HMAC with data
     * @param data - Data to add
     * @returns this for chaining
     */
    update(data: Buffer): this;

    /**
     * Finalize HMAC and return digest
     * @returns HMAC digest
     */
    digest(): Buffer;
  }

  // Random Functions
  /**
   * Generate cryptographically secure random bytes
   * @param size - Number of bytes to generate
   * @returns Random bytes
   */
  export function randomBytes(size: number): Buffer;

  /**
   * Generate random integer
   * @param min - Minimum value (inclusive)
   * @param max - Maximum value (exclusive)
   * @returns Random integer
   */
  export function randomInt(max: number): number;
  export function randomInt(min: number, max: number): number;

  /**
   * Generate random UUID v4
   * @returns UUID string
   */
  export function randomUUID(): string;

  // Key Derivation Functions
  /**
   * Derive key using PBKDF2
   * @param password - Password
   * @param salt - Salt
   * @param iterations - Number of iterations
   * @param keylen - Desired key length
   * @param digest - Hash algorithm to use
   * @returns Derived key
   */
  export function pbkdf2(
    password: Buffer,
    salt: Buffer,
    iterations: number,
    keylen: number,
    digest: HashAlgorithm
  ): Buffer;

  /**
   * Derive key using scrypt
   * @param password - Password
   * @param salt - Salt
   * @param N - CPU/memory cost parameter (must be power of 2)
   * @param r - Block size parameter
   * @param p - Parallelization parameter
   * @param keylen - Desired key length
   * @returns Derived key
   */
  export function scrypt(
    password: Buffer,
    salt: Buffer,
    N: number,
    r: number,
    p: number,
    keylen: number
  ): Buffer;

  // Certificate Functions
  /**
   * Parse X509 certificate
   * @param pem - Certificate in PEM format
   * @returns Certificate information
   */
  export function parseCertificate(pem: string): {
    subject: string;
    issuer: string;
    serialNumber: string;
    validFrom: string;
    validTo: string;
  };

  /**
   * Verify certificate against CA
   * @param cert - Certificate to verify in PEM format
   * @param caCert - CA certificate in PEM format
   * @returns true if certificate is valid
   */
  export function verifyCertificate(cert: string, caCert: string): boolean;

  /**
   * Get certificate information
   * @param pem - Certificate in PEM format
   * @returns Certificate information
   */
  export function getCertificateInfo(pem: string): {
    subject: string;
    issuer: string;
    serialNumber: string;
    validFrom: string;
    validTo: string;
  };

  // Utility Functions
  /**
   * Get list of available ciphers
   * @returns Array of cipher names
   */
  export function getCiphers(): string[];

  /**
   * Get OpenSSL version information
   * @returns Version information
   */
  export function getVersion(): VersionInfo;
}
