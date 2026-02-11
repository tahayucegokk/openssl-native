#include "common.h"
#include "utils.h"
#include "hash.h"
#include "cipher.h"
#include "asymmetric.h"
#include "hmac.h"
#include "random.h"
#include "certificate.h"
#include "ssl.h"

// Initialize all OpenSSL functionality and export to Node.js
Napi::Object Init(Napi::Env env, Napi::Object exports) {
    // Initialize OpenSSL
    Utils::InitializeOpenSSL();
    
    // Hash functions
    exports.Set("hash", Napi::Function::New(env, Hash::HashBuffer));
    exports.Set("createHash", Napi::Function::New(env, Hash::CreateHash));
    Hash::HashWorker::Init(env, exports);
    
    // Cipher functions
    exports.Set("encrypt", Napi::Function::New(env, Cipher::Encrypt));
    exports.Set("decrypt", Napi::Function::New(env, Cipher::Decrypt));
    Cipher::CipherWorker::Init(env, exports);
    
    // Asymmetric cryptography
    exports.Set("generateRSAKeyPair", Napi::Function::New(env, Asymmetric::GenerateRSAKeyPair));
    exports.Set("rsaPublicEncrypt", Napi::Function::New(env, Asymmetric::RSAPublicEncrypt));
    exports.Set("rsaPrivateDecrypt", Napi::Function::New(env, Asymmetric::RSAPrivateDecrypt));
    exports.Set("rsaSign", Napi::Function::New(env, Asymmetric::RSASign));
    exports.Set("rsaVerify", Napi::Function::New(env, Asymmetric::RSAVerify));
    
    exports.Set("generateECKeyPair", Napi::Function::New(env, Asymmetric::GenerateECKeyPair));
    exports.Set("ecdsaSign", Napi::Function::New(env, Asymmetric::ECDSASign));
    exports.Set("ecdsaVerify", Napi::Function::New(env, Asymmetric::ECDSAVerify));
    exports.Set("ecdhComputeSecret", Napi::Function::New(env, Asymmetric::ECDHComputeSecret));
    
    // HMAC functions
    exports.Set("hmac", Napi::Function::New(env, HMACOps::ComputeHMAC));
    HMACOps::HMACWorker::Init(env, exports);
    
    // Random functions
    exports.Set("randomBytes", Napi::Function::New(env, Random::RandomBytes));
    exports.Set("randomInt", Napi::Function::New(env, Random::RandomInt));
    exports.Set("randomUUID", Napi::Function::New(env, Random::RandomUUID));
    
    // Certificate functions
    exports.Set("parseCertificate", Napi::Function::New(env, Certificate::ParseCertificate));
    exports.Set("verifyCertificate", Napi::Function::New(env, Certificate::VerifyCertificate));
    exports.Set("getCertificateInfo", Napi::Function::New(env, Certificate::GetCertificateInfo));
    
    // SSL/TLS utilities
    exports.Set("getCiphers", Napi::Function::New(env, SSLUtils::GetCiphers));
    exports.Set("getVersion", Napi::Function::New(env, SSLUtils::GetVersion));
    exports.Set("pbkdf2", Napi::Function::New(env, SSLUtils::PBKDF2));
    exports.Set("scrypt", Napi::Function::New(env, SSLUtils::Scrypt));
    
    return exports;
}

NODE_API_MODULE(openssl_native, Init)
