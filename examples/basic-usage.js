const crypto = require('../openssl-native');

console.log('OpenSSL Native Bindings - Example Usage\n');
console.log('==========================================\n');

// 1. Hashing
console.log('1. Hashing:');
const data = Buffer.from('Hello, World!');
const hash = crypto.hash('sha256', data);
console.log(`   SHA-256: ${hash.toString('hex')}\n`);

// 2. Encryption
console.log('2. AES-256-GCM Encryption:');
const plaintext = Buffer.from('Secret message!');
const key = crypto.randomBytes(32);
const iv = crypto.randomBytes(12);

const encrypted = crypto.encrypt('aes-256-gcm', key, iv, plaintext);
console.log(`   Ciphertext: ${encrypted.ciphertext.toString('hex')}`);
console.log(`   Auth Tag: ${encrypted.authTag.toString('hex')}\n`);

// 3. Decryption
console.log('3. AES-256-GCM Decryption:');
const decrypted = crypto.decrypt('aes-256-gcm', key, iv, encrypted.ciphertext, encrypted.authTag);
console.log(`   Plaintext: ${decrypted.toString()}\n`);

// 4. RSA Key Generation and Encryption
console.log('4. RSA:');
const rsaKeys = crypto.generateRSAKeyPair(2048);
const message = Buffer.from('Hello RSA!');
const rsaEncrypted = crypto.rsaPublicEncrypt(message, rsaKeys.publicKey);
const rsaDecrypted = crypto.rsaPrivateDecrypt(rsaEncrypted, rsaKeys.privateKey);
console.log(`   Original: ${message.toString()}`);
console.log(`   Decrypted: ${rsaDecrypted.toString()}\n`);

// 5. Digital Signature
console.log('5. RSA Digital Signature:');
const signature = crypto.rsaSign(message, rsaKeys.privateKey, 'sha256');
const isValid = crypto.rsaVerify(message, signature, rsaKeys.publicKey, 'sha256');
console.log(`   Signature Valid: ${isValid}\n`);

// 6. HMAC
console.log('6. HMAC:');
const hmacKey = Buffer.from('secret-key');
const hmacResult = crypto.hmac('sha256', hmacKey, data);
console.log(`   HMAC: ${hmacResult.toString('hex')}\n`);

// 7. Random Generation
console.log('7. Random Generation:');
const randomBytes = crypto.randomBytes(16);
const uuid = crypto.randomUUID();
console.log(`   Random Bytes: ${randomBytes.toString('hex')}`);
console.log(`   UUID: ${uuid}\n`);

// 8. Elliptic Curve
console.log('8. Elliptic Curve (ECDH):');
const alice = crypto.generateECKeyPair('prime256v1');
const bob = crypto.generateECKeyPair('prime256v1');
const aliceSecret = crypto.ecdhComputeSecret(alice.privateKey, bob.publicKey);
const bobSecret = crypto.ecdhComputeSecret(bob.privateKey, alice.publicKey);
console.log(`   Secrets Match: ${aliceSecret.equals(bobSecret)}\n`);

// 9. Key Derivation
console.log('9. PBKDF2 Key Derivation:');
const password = Buffer.from('my-password');
const salt = crypto.randomBytes(16);
const derivedKey = crypto.pbkdf2(password, salt, 10000, 32, 'sha256');
console.log(`   Derived Key: ${derivedKey.toString('hex')}\n`);

// 10. Version Info
console.log('10. OpenSSL Version:');
const version = crypto.getVersion();
console.log(`   ${version.version}\n`);

console.log('==========================================');
console.log('All examples completed successfully!');
