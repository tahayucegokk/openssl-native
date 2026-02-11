#include "ssl.h"
#include "utils.h"

namespace SSLUtils {

// Get list of available ciphers
Napi::Value GetCiphers(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    Napi::Array result = Napi::Array::New(env);
    uint32_t index = 0;
    
    // List some common ciphers
    const char* ciphers[] = {
        "aes-128-cbc", "aes-192-cbc", "aes-256-cbc",
        "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
        "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
        "chacha20", "chacha20-poly1305",
        nullptr
    };
    
    for (int i = 0; ciphers[i] != nullptr; i++) {
        result[index++] = Napi::String::New(env, ciphers[i]);
    }
    
    return result;
}

// Get OpenSSL version
Napi::Value GetVersion(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    const char* version = OpenSSL_version(OPENSSL_VERSION);
    
    Napi::Object result = Napi::Object::New(env);
    result.Set("version", Napi::String::New(env, version));
    result.Set("versionNumber", Napi::Number::New(env, OPENSSL_VERSION_NUMBER));
    
    return result;
}

// PBKDF2 key derivation
Napi::Value PBKDF2(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Arguments: (password, salt, iterations, keylen, digest)
    if (info.Length() < 5 || 
        !Utils::ValidateBuffer(info[0]) || 
        !Utils::ValidateBuffer(info[1]) ||
        !info[2].IsNumber() ||
        !info[3].IsNumber() ||
        !Utils::ValidateString(info[4])) {
        Napi::TypeError::New(env, "Expected (Buffer password, Buffer salt, Number iterations, Number keylen, String digest)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Buffer<unsigned char> password = info[0].As<Napi::Buffer<unsigned char>>();
    Napi::Buffer<unsigned char> salt = info[1].As<Napi::Buffer<unsigned char>>();
    int iterations = info[2].As<Napi::Number>().Int32Value();
    int keylen = info[3].As<Napi::Number>().Int32Value();
    std::string digestName = info[4].As<Napi::String>().Utf8Value();
    
    // Validation
    if (iterations < 1 || iterations > 10000000) {
        Napi::Error::New(env, "Iterations must be between 1 and 10000000")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (keylen < 1 || keylen > 1024) {
        Napi::Error::New(env, "Key length must be between 1 and 1024")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    const EVP_MD* digest = Utils::GetDigestByName(digestName);
    if (!digest) {
        Napi::Error::New(env, "Unsupported digest algorithm")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::vector<unsigned char> key(keylen);
    
    if (PKCS5_PBKDF2_HMAC(
            reinterpret_cast<const char*>(password.Data()), password.Length(),
            salt.Data(), salt.Length(),
            iterations,
            digest,
            keylen,
            key.data()) != 1) {
        Utils::ThrowOpenSSLError(env, "PBKDF2 derivation failed");
        return env.Null();
    }
    
    return Utils::VectorToBuffer(env, key);
}

// Scrypt key derivation
Napi::Value Scrypt(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Arguments: (password, salt, N, r, p, keylen)
    if (info.Length() < 6 || 
        !Utils::ValidateBuffer(info[0]) || 
        !Utils::ValidateBuffer(info[1]) ||
        !info[2].IsNumber() ||
        !info[3].IsNumber() ||
        !info[4].IsNumber() ||
        !info[5].IsNumber()) {
        Napi::TypeError::New(env, "Expected (Buffer password, Buffer salt, Number N, Number r, Number p, Number keylen)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Buffer<unsigned char> password = info[0].As<Napi::Buffer<unsigned char>>();
    Napi::Buffer<unsigned char> salt = info[1].As<Napi::Buffer<unsigned char>>();
    uint64_t N = info[2].As<Napi::Number>().Int64Value();
    uint64_t r = info[3].As<Napi::Number>().Int64Value();
    uint64_t p = info[4].As<Napi::Number>().Int64Value();
    int keylen = info[5].As<Napi::Number>().Int32Value();
    
    // Validation
    if (N < 2 || (N & (N - 1)) != 0) {
        Napi::Error::New(env, "N must be a power of 2")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (r < 1 || r > 32) {
        Napi::Error::New(env, "r must be between 1 and 32")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (p < 1 || p > 32) {
        Napi::Error::New(env, "p must be between 1 and 32")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (keylen < 1 || keylen > 1024) {
        Napi::Error::New(env, "Key length must be between 1 and 1024")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::vector<unsigned char> key(keylen);
    
    // Use EVP_PBE_scrypt if available (OpenSSL 1.1.0+)
    #if OPENSSL_VERSION_NUMBER >= 0x10100000L
    if (EVP_PBE_scrypt(reinterpret_cast<const char*>(password.Data()), password.Length(),
                       salt.Data(), salt.Length(),
                       N, r, p,
                       0, // maxmem = 0 means use default
                       key.data(), keylen) != 1) {
        Utils::ThrowOpenSSLError(env, "Scrypt derivation failed");
        return env.Null();
    }
    #else
    Napi::Error::New(env, "Scrypt not supported in this OpenSSL version")
        .ThrowAsJavaScriptException();
    return env.Null();
    #endif
    
    return Utils::VectorToBuffer(env, key);
}

} // namespace SSLUtils
