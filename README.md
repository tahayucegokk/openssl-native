# OpenSSL Native

High-performance OpenSSL cryptographic operations for Node.js using native bindings (N-API).

[![npm version](https://img.shields.io/npm/v/@tahayucegok/openssl-native.svg)](https://github.com/tahayucegokkk)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Native C++ bindings to OpenSSL providing:
- Zero-copy buffer operations
- Automatic memory management (RAII)
- TypeScript definitions included
- OpenSSL 3.x EVP API (no deprecated functions)

## Features

**Cryptographic Operations:**
- **Hash**: SHA-256/384/512, SHA3, BLAKE2, MD5
- **Symmetric**: AES (CBC/GCM/CTR), ChaCha20-Poly1305
- **Asymmetric**: RSA (2048-16384 bit), ECDSA, ECDH
- **Key Derivation**: PBKDF2, Scrypt
- **Other**: HMAC, X.509 certificates, secure random

## Installation

```bash
npm install @tahayucegok/openssl-native
```

**Requirements:** Node.js >= 14, OpenSSL 3.x or 1.1.x, C++14 compiler

**Platform setup:**
```bash
# macOS
brew install openssl@3

# Ubuntu/Debian
sudo apt-get install libssl-dev

# Windows - Download from: https://slproweb.com/products/Win32OpenSSL.html
```

## Usage

### Hash

```javascript
const crypto = require('@tahayucegok/openssl-native');

// One-shot hash
const hash = crypto.hash('sha256', Buffer.from('Hello, World!'));
console.log(hash.toString('hex'));

// Streaming hash
const hasher = crypto.createHash('sha256');
hasher.update(Buffer.from('Hello, '));
hasher.update(Buffer.from('World!'));
const result = hasher.digest();
```

### Symmetric Encryption

```javascript
// AES-256-GCM
const key = crypto.randomBytes(32);
const iv = crypto.randomBytes(12);
const plaintext = Buffer.from('Secret message');

const { ciphertext, authTag } = crypto.encrypt('aes-256-gcm', key, iv, plaintext);
const decrypted = crypto.decrypt('aes-256-gcm', key, iv, ciphertext, authTag);
```

### Asymmetric Cryptography

```javascript
// RSA
const { publicKey, privateKey } = crypto.generateRSAKeyPair(2048);

// Encrypt/Decrypt
const encrypted = crypto.rsaPublicEncrypt(Buffer.from('secret'), publicKey);
const decrypted = crypto.rsaPrivateDecrypt(encrypted, privateKey);

// Sign/Verify
const signature = crypto.rsaSign(Buffer.from('document'), privateKey, 'sha256');
const isValid = crypto.rsaVerify(Buffer.from('document'), signature, publicKey, 'sha256');

// Elliptic Curve (ECDSA)
const ecKeys = crypto.generateECKeyPair('prime256v1');
const ecSignature = crypto.ecdsaSign(Buffer.from('message'), ecKeys.privateKey);
const ecValid = crypto.ecdsaVerify(Buffer.from('message'), ecSignature, ecKeys.publicKey);

// ECDH Key Exchange
const alice = crypto.generateECKeyPair('prime256v1');
const bob = crypto.generateECKeyPair('prime256v1');
const sharedSecret = crypto.ecdhComputeSecret(alice.privateKey, bob.publicKey);
```

### Key Derivation

```javascript
// PBKDF2
const password = Buffer.from('user-password');
const salt = crypto.randomBytes(16);
const key = crypto.pbkdf2(password, salt, 100000, 32, 'sha256');

// Scrypt
const key2 = crypto.scrypt(password, salt, 16384, 8, 1, 32);
```

### HMAC

```javascript
const hmacKey = Buffer.from('secret-key');
const message = Buffer.from('Hello, World!');
const mac = crypto.hmac('sha256', hmacKey, message);
```

### Random

```javascript
const bytes = crypto.randomBytes(32);        // Cryptographically secure random bytes
const num = crypto.randomInt(0, 100);        // Random integer in range
const uuid = crypto.randomUUID();            // UUID v4
```

### X.509 Certificates

```javascript
const fs = require('fs');

// Parse certificate
const certPEM = fs.readFileSync('certificate.pem');
const cert = crypto.parseCertificate(certPEM);
console.log(cert.subject, cert.issuer, cert.validFrom, cert.validTo);

// Verify certificate chain
const caCertPEM = fs.readFileSync('ca-cert.pem');
const isValid = crypto.verifyCertificate(certPEM, caCertPEM);
```

## API Reference

### Hash Functions

- `hash(algorithm: string, data: Buffer): Buffer` - One-shot hash
- `createHash(algorithm: string): Hash` - Create streaming hash object
- `Hash.update(data: Buffer): void` - Add data to hash
- `Hash.digest(): Buffer` - Finalize and return hash

**Algorithms**: sha1, sha224, sha256, sha384, sha512, sha3-224, sha3-256, sha3-384, sha3-512, blake2b512, blake2s256, md5

### Symmetric Encryption

- `encrypt(algorithm: string, key: Buffer, iv: Buffer, plaintext: Buffer): Buffer | {ciphertext: Buffer, authTag: Buffer}`
- `decrypt(algorithm: string, key: Buffer, iv: Buffer, ciphertext: Buffer, authTag?: Buffer): Buffer`

**Algorithms**: aes-128-cbc, aes-192-cbc, aes-256-cbc, aes-128-gcm, aes-192-gcm, aes-256-gcm, aes-128-ctr, aes-192-ctr, aes-256-ctr, chacha20, chacha20-poly1305

### Asymmetric Cryptography

**RSA:**
- `generateRSAKeyPair(bits: number): {publicKey: Buffer, privateKey: Buffer}` - Generate RSA key pair (2048-16384 bits)
- `rsaPublicEncrypt(data: Buffer, publicKey: Buffer): Buffer` - Encrypt with public key
- `rsaPrivateDecrypt(data: Buffer, privateKey: Buffer): Buffer` - Decrypt with private key
- `rsaSign(data: Buffer, privateKey: Buffer, digest: string): Buffer` - Sign data
- `rsaVerify(data: Buffer, signature: Buffer, publicKey: Buffer, digest: string): boolean` - Verify signature

**Elliptic Curve:**
- `generateECKeyPair(curve: string): {publicKey: Buffer, privateKey: Buffer}` - Generate EC key pair
- `ecdsaSign(data: Buffer, privateKey: Buffer): Buffer` - ECDSA sign
- `ecdsaVerify(data: Buffer, signature: Buffer, publicKey: Buffer): boolean` - ECDSA verify
- `ecdhComputeSecret(privateKey: Buffer, publicKey: Buffer): Buffer` - ECDH shared secret

**Curves**: prime256v1 (P-256), secp384r1 (P-384), secp521r1 (P-521)

### Key Derivation

- `pbkdf2(password: Buffer, salt: Buffer, iterations: number, keylen: number, digest: string): Buffer`
- `scrypt(password: Buffer, salt: Buffer, N: number, r: number, p: number, keylen: number): Buffer`

### HMAC

- `hmac(algorithm: string, key: Buffer, data: Buffer): Buffer`

### Random

- `randomBytes(size: number): Buffer` - Cryptographically secure random bytes
- `randomInt(min: number, max: number): number` - Random integer in range [min, max)
- `randomUUID(): string` - Generate UUID v4

### X.509 Certificates

- `parseCertificate(pem: Buffer): CertificateInfo` - Parse X.509 certificate
- `verifyCertificate(cert: Buffer, caCert: Buffer): boolean` - Verify certificate chain

### Utility

- `getVersion(): string` - Get OpenSSL version

## Security Best Practices

1. **Key Sizes**: Use minimum 2048-bit RSA, prefer 3072 or 4096-bit
2. **Unique IVs**: Never reuse IVs with the same key
3. **Authenticated Encryption**: Prefer GCM or Poly1305 modes over CBC
4. **Password Storage**: Always use PBKDF2 (100k+ iterations) or Scrypt
5. **Random Generation**: Only use `randomBytes()` for cryptographic keys

## Building from Source

```bash
git clone https://github.com/tahayucegokk/openssl-nodejs.git
cd openssl-nodejs
npm install
npm run build
# Link for local testing
npm link
npm link openssl-native

# Run testsnpm test
```

## Testing

```bash
npm test
```

All cryptographic operations are tested including:
- Hash functions (SHA-256, SHA-512, etc.)
- AES encryption/decryption
- RSA operations
- ECDSA and ECDH
- Key derivation functions
- Memory leak detection

## Performance

Native C++ implementation provides:
- Zero-copy buffer operations
- Hardware acceleration (AES-NI when available)
- Optimized OpenSSL usage

Typical operations on Apple M1 Pro:
- SHA-256 (10KB): ~12 μs
- AES-256-GCM encrypt (10KB): ~24 μs
- RSA-2048 sign: ~833 μs
- ECDSA P-256 sign: ~118 μs

## License

MIT License - see [LICENSE](LICENSE) file

## Contributing

Contributions welcome! Please:
1. Fork the repository
2. Create a feature branch
3. Add tests for new features
4. Ensure all tests pass
5. Submit a pull request

## Support

- **Issues**: [GitHub Issues](https://github.com/tahayucegokk/openssl-nodejs/issues)
- **Discussions**: [GitHub Discussions](https://github.com/tahayucegokk/openssl-nodejs/discussions)

## Author

**Taha Yücegök**
- GitHub: [@tahayucegok](https://github.com/tahayucegokk)
- Email: support@tahayucegok.com
