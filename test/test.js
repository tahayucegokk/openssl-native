const crypto = require('../openssl-native');

console.log('=== OpenSSL Native Bindings Test ===\n');

// Test 1: OpenSSL Version
console.log('1. OpenSSL Version:');
try {
    const version = crypto.getVersion();
    console.log('  ✓ Version:', version.version);
    console.log('  ✓ Version Number:', version.versionNumber);
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 2: Hash
console.log('\n2. Hash (SHA-256):');
try {
    const data = Buffer.from('Hello, World!');
    const hash = crypto.hash('sha256', data);
    console.log('  ✓ Hash:', hash.toString('hex'));
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 3: Hash Streaming
console.log('\n3. Hash Streaming (SHA-256):');
try {
    const hasher = new crypto.Hash('sha256');
    hasher.update(Buffer.from('Hello, '));
    hasher.update(Buffer.from('World!'));
    const hash = hasher.digest();
    console.log('  ✓ Hash:', hash.toString('hex'));
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 4: HMAC
console.log('\n4. HMAC (SHA-256):');
try {
    const key = Buffer.from('secret-key');
    const data = Buffer.from('Hello, World!');
    const hmac = crypto.hmac('sha256', key, data);
    console.log('  ✓ HMAC:', hmac.toString('hex'));
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 5: Random Bytes
console.log('\n5. Random Bytes:');
try {
    const random = crypto.randomBytes(16);
    console.log('  ✓ Random:', random.toString('hex'));
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 6: Random UUID
console.log('\n6. Random UUID:');
try {
    const uuid = crypto.randomUUID();
    console.log('  ✓ UUID:', uuid);
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 7: AES Encryption/Decryption
console.log('\n7. AES-256-GCM Encryption/Decryption:');
try {
    const plaintext = Buffer.from('Secret message!');
    const key = crypto.randomBytes(32); // 256-bit key
    const iv = crypto.randomBytes(12);  // 96-bit IV for GCM
    
    // Encrypt
    const encrypted = crypto.encrypt('aes-256-gcm', key, iv, plaintext);
    console.log('  ✓ Ciphertext:', encrypted.ciphertext.toString('hex'));
    console.log('  ✓ Auth Tag:', encrypted.authTag.toString('hex'));
    
    // Decrypt
    const decrypted = crypto.decrypt('aes-256-gcm', key, iv, encrypted.ciphertext, encrypted.authTag);
    console.log('  ✓ Decrypted:', decrypted.toString());
    
    if (decrypted.toString() === plaintext.toString()) {
        console.log('  ✓ Encryption/Decryption successful!');
    }
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 8: RSA Key Generation
console.log('\n8. RSA Key Generation:');
try {
    const keyPair = crypto.generateRSAKeyPair(2048);
    console.log('  ✓ Public Key (first 100 chars):', keyPair.publicKey.substring(0, 100) + '...');
    console.log('  ✓ Private Key (first 100 chars):', keyPair.privateKey.substring(0, 100) + '...');
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 9: RSA Encryption/Decryption
console.log('\n9. RSA Encryption/Decryption:');
try {
    const keyPair = crypto.generateRSAKeyPair(2048);
    const message = Buffer.from('Hello RSA!');
    
    const encrypted = crypto.rsaPublicEncrypt(message, keyPair.publicKey);
    console.log('  ✓ Encrypted:', encrypted.toString('hex').substring(0, 50) + '...');
    
    const decrypted = crypto.rsaPrivateDecrypt(encrypted, keyPair.privateKey);
    console.log('  ✓ Decrypted:', decrypted.toString());
    
    if (decrypted.toString() === message.toString()) {
        console.log('  ✓ RSA Encryption/Decryption successful!');
    }
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 10: RSA Sign/Verify
console.log('\n10. RSA Sign/Verify:');
try {
    const keyPair = crypto.generateRSAKeyPair(2048);
    const message = Buffer.from('Sign this message!');
    
    const signature = crypto.rsaSign(message, keyPair.privateKey, 'sha256');
    console.log('  ✓ Signature:', signature.toString('hex').substring(0, 50) + '...');
    
    const isValid = crypto.rsaVerify(message, signature, keyPair.publicKey, 'sha256');
    console.log('  ✓ Signature Valid:', isValid);
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 11: EC Key Generation
console.log('\n11. EC Key Generation (prime256v1):');
try {
    const keyPair = crypto.generateECKeyPair('prime256v1');
    console.log('  ✓ Public Key (first 100 chars):', keyPair.publicKey.substring(0, 100) + '...');
    console.log('  ✓ Private Key (first 100 chars):', keyPair.privateKey.substring(0, 100) + '...');
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 12: ECDSA Sign/Verify
console.log('\n12. ECDSA Sign/Verify:');
try {
    const keyPair = crypto.generateECKeyPair('prime256v1');
    const message = Buffer.from('Sign this with EC!');
    
    const signature = crypto.ecdsaSign(message, keyPair.privateKey);
    console.log('  ✓ Signature:', signature.toString('hex').substring(0, 50) + '...');
    
    const isValid = crypto.ecdsaVerify(message, signature, keyPair.publicKey);
    console.log('  ✓ Signature Valid:', isValid);
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 13: ECDH
console.log('\n13. ECDH Key Exchange:');
try {
    const alice = crypto.generateECKeyPair('prime256v1');
    const bob = crypto.generateECKeyPair('prime256v1');
    
    const aliceSecret = crypto.ecdhComputeSecret(alice.privateKey, bob.publicKey);
    const bobSecret = crypto.ecdhComputeSecret(bob.privateKey, alice.publicKey);
    
    console.log('  ✓ Alice Secret:', aliceSecret.toString('hex'));
    console.log('  ✓ Bob Secret:', bobSecret.toString('hex'));
    
    if (aliceSecret.toString('hex') === bobSecret.toString('hex')) {
        console.log('  ✓ ECDH Key Exchange successful!');
    }
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 14: PBKDF2
console.log('\n14. PBKDF2:');
try {
    const password = Buffer.from('my-password');
    const salt = crypto.randomBytes(16);
    const key = crypto.pbkdf2(password, salt, 10000, 32, 'sha256');
    console.log('  ✓ Derived Key:', key.toString('hex'));
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

// Test 15: Scrypt
console.log('\n15. Scrypt:');
try {
    const password = Buffer.from('my-password');
    const salt = crypto.randomBytes(16);
    const key = crypto.scrypt(password, salt, 16384, 8, 1, 32);
    console.log('  ✓ Derived Key:', key.toString('hex'));
} catch (err) {
    console.error('  ✗ Error:', err.message);
}

console.log('\n=== All Tests Completed ===');
