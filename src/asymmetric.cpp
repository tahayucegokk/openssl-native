#include "asymmetric.h"
#include "utils.h"

namespace Asymmetric {

// Generate RSA key pair
Napi::Value GenerateRSAKeyPair(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Default to 2048 bits
    int bits = 2048;
    if (info.Length() > 0 && info[0].IsNumber()) {
        bits = info[0].As<Napi::Number>().Int32Value();
    }
    
    // Security check: minimum 2048 bits recommended
    if (bits < 2048 || bits > 16384) {
        Napi::Error::New(env, "Key size must be between 2048 and 16384 bits")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Generate key
    EVP_PKEY_CTX_ptr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr));
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create key generation context");
        return env.Null();
    }
    
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize key generation");
        return env.Null();
    }
    
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to set key size");
        return env.Null();
    }
    
    EVP_PKEY* pkey_raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &pkey_raw) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to generate key pair");
        return env.Null();
    }
    
    EVP_PKEY_ptr pkey(pkey_raw);
    
    // Export public key
    BIO_ptr pub_bio(BIO_new(BIO_s_mem()));
    if (!pub_bio || PEM_write_bio_PUBKEY(pub_bio.get(), pkey.get()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to export public key");
        return env.Null();
    }
    
    BUF_MEM* pub_mem = nullptr;
    BIO_get_mem_ptr(pub_bio.get(), &pub_mem);
    std::string publicKey(pub_mem->data, pub_mem->length);
    
    // Export private key
    BIO_ptr priv_bio(BIO_new(BIO_s_mem()));
    if (!priv_bio || PEM_write_bio_PrivateKey(priv_bio.get(), pkey.get(), 
                                               nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to export private key");
        return env.Null();
    }
    
    BUF_MEM* priv_mem = nullptr;
    BIO_get_mem_ptr(priv_bio.get(), &priv_mem);
    std::string privateKey(priv_mem->data, priv_mem->length);
    
    Napi::Object result = Napi::Object::New(env);
    result.Set("publicKey", Napi::String::New(env, publicKey));
    result.Set("privateKey", Napi::String::New(env, privateKey));
    
    return result;
}

// RSA public encrypt
Napi::Value RSAPublicEncrypt(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 2 || !Utils::ValidateBuffer(info[0]) || !Utils::ValidateString(info[1])) {
        Napi::TypeError::New(env, "Expected (Buffer data, String publicKey)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Buffer<unsigned char> data = info[0].As<Napi::Buffer<unsigned char>>();
    std::string pubKeyStr = info[1].As<Napi::String>().Utf8Value();
    
    // Load public key
    BIO_ptr bio(BIO_new_mem_buf(pubKeyStr.data(), pubKeyStr.length()));
    EVP_PKEY_ptr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    
    if (!pkey) {
        Utils::ThrowOpenSSLError(env, "Failed to load public key");
        return env.Null();
    }
    
    // Create encryption context
    EVP_PKEY_CTX_ptr ctx(EVP_PKEY_CTX_new(pkey.get(), nullptr));
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create encryption context");
        return env.Null();
    }
    
    if (EVP_PKEY_encrypt_init(ctx.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize encryption");
        return env.Null();
    }
    
    if (EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to set padding");
        return env.Null();
    }
    
    // Determine output size
    size_t outlen = 0;
    if (EVP_PKEY_encrypt(ctx.get(), nullptr, &outlen, data.Data(), data.Length()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to determine output size");
        return env.Null();
    }
    
    std::vector<unsigned char> output(outlen);
    
    if (EVP_PKEY_encrypt(ctx.get(), output.data(), &outlen, 
                        data.Data(), data.Length()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to encrypt");
        return env.Null();
    }
    
    output.resize(outlen);
    return Utils::VectorToBuffer(env, output);
}

// RSA private decrypt
Napi::Value RSAPrivateDecrypt(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 2 || !Utils::ValidateBuffer(info[0]) || !Utils::ValidateString(info[1])) {
        Napi::TypeError::New(env, "Expected (Buffer data, String privateKey)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Buffer<unsigned char> data = info[0].As<Napi::Buffer<unsigned char>>();
    std::string privKeyStr = info[1].As<Napi::String>().Utf8Value();
    
    // Load private key
    BIO_ptr bio(BIO_new_mem_buf(privKeyStr.data(), privKeyStr.length()));
    EVP_PKEY_ptr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    
    if (!pkey) {
        Utils::ThrowOpenSSLError(env, "Failed to load private key");
        return env.Null();
    }
    
    // Create decryption context
    EVP_PKEY_CTX_ptr ctx(EVP_PKEY_CTX_new(pkey.get(), nullptr));
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create decryption context");
        return env.Null();
    }
    
    if (EVP_PKEY_decrypt_init(ctx.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize decryption");
        return env.Null();
    }
    
    if (EVP_PKEY_CTX_set_rsa_padding(ctx.get(), RSA_PKCS1_OAEP_PADDING) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to set padding");
        return env.Null();
    }
    
    // Determine output size
    size_t outlen = 0;
    if (EVP_PKEY_decrypt(ctx.get(), nullptr, &outlen, data.Data(), data.Length()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to determine output size");
        return env.Null();
    }
    
    std::vector<unsigned char> output(outlen);
    
    if (EVP_PKEY_decrypt(ctx.get(), output.data(), &outlen, 
                        data.Data(), data.Length()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to decrypt");
        return env.Null();
    }
    
    output.resize(outlen);
    return Utils::VectorToBuffer(env, output);
}

// RSA sign
Napi::Value RSASign(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 3 || !Utils::ValidateBuffer(info[0]) || 
        !Utils::ValidateString(info[1]) || !Utils::ValidateString(info[2])) {
        Napi::TypeError::New(env, "Expected (Buffer data, String privateKey, String digest)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Buffer<unsigned char> data = info[0].As<Napi::Buffer<unsigned char>>();
    std::string privKeyStr = info[1].As<Napi::String>().Utf8Value();
    std::string digestName = info[2].As<Napi::String>().Utf8Value();
    
    const EVP_MD* md = Utils::GetDigestByName(digestName);
    if (!md) {
        Napi::Error::New(env, "Unsupported digest algorithm")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Load private key
    BIO_ptr bio(BIO_new_mem_buf(privKeyStr.data(), privKeyStr.length()));
    EVP_PKEY_ptr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    
    if (!pkey) {
        Utils::ThrowOpenSSLError(env, "Failed to load private key");
        return env.Null();
    }
    
    // Create signing context
    EVP_MD_CTX_ptr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create signing context");
        return env.Null();
    }
    
    if (EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, pkey.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize signing");
        return env.Null();
    }
    
    if (EVP_DigestSignUpdate(ctx.get(), data.Data(), data.Length()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to update signature");
        return env.Null();
    }
    
    size_t siglen = 0;
    if (EVP_DigestSignFinal(ctx.get(), nullptr, &siglen) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to determine signature size");
        return env.Null();
    }
    
    std::vector<unsigned char> signature(siglen);
    
    if (EVP_DigestSignFinal(ctx.get(), signature.data(), &siglen) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to finalize signature");
        return env.Null();
    }
    
    signature.resize(siglen);
    return Utils::VectorToBuffer(env, signature);
}

// RSA verify
Napi::Value RSAVerify(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 4 || !Utils::ValidateBuffer(info[0]) || 
        !Utils::ValidateBuffer(info[1]) || !Utils::ValidateString(info[2]) ||
        !Utils::ValidateString(info[3])) {
        Napi::TypeError::New(env, "Expected (Buffer data, Buffer signature, String publicKey, String digest)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Buffer<unsigned char> data = info[0].As<Napi::Buffer<unsigned char>>();
    Napi::Buffer<unsigned char> signature = info[1].As<Napi::Buffer<unsigned char>>();
    std::string pubKeyStr = info[2].As<Napi::String>().Utf8Value();
    std::string digestName = info[3].As<Napi::String>().Utf8Value();
    
    const EVP_MD* md = Utils::GetDigestByName(digestName);
    if (!md) {
        Napi::Error::New(env, "Unsupported digest algorithm")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Load public key
    BIO_ptr bio(BIO_new_mem_buf(pubKeyStr.data(), pubKeyStr.length()));
    EVP_PKEY_ptr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    
    if (!pkey) {
        Utils::ThrowOpenSSLError(env, "Failed to load public key");
        return env.Null();
    }
    
    // Create verification context
    EVP_MD_CTX_ptr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create verification context");
        return env.Null();
    }
    
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, md, nullptr, pkey.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize verification");
        return env.Null();
    }
    
    if (EVP_DigestVerifyUpdate(ctx.get(), data.Data(), data.Length()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to update verification");
        return env.Null();
    }
    
    int result = EVP_DigestVerifyFinal(ctx.get(), signature.Data(), signature.Length());
    
    return Napi::Boolean::New(env, result == 1);
}

// Generate EC key pair
Napi::Value GenerateECKeyPair(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Default to prime256v1 (P-256)
    std::string curveName = "prime256v1";
    if (info.Length() > 0 && Utils::ValidateString(info[0])) {
        curveName = info[0].As<Napi::String>().Utf8Value();
    }
    
    // Get curve NID
    int nid = OBJ_txt2nid(curveName.c_str());
    if (nid == NID_undef) {
        Napi::Error::New(env, "Unsupported curve: " + curveName)
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Generate key
    EVP_PKEY_CTX_ptr ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr));
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create key generation context");
        return env.Null();
    }
    
    if (EVP_PKEY_keygen_init(ctx.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize key generation");
        return env.Null();
    }
    
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx.get(), nid) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to set curve");
        return env.Null();
    }
    
    EVP_PKEY* pkey_raw = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &pkey_raw) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to generate key pair");
        return env.Null();
    }
    
    EVP_PKEY_ptr pkey(pkey_raw);
    
    // Export public key
    BIO_ptr pub_bio(BIO_new(BIO_s_mem()));
    if (!pub_bio || PEM_write_bio_PUBKEY(pub_bio.get(), pkey.get()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to export public key");
        return env.Null();
    }
    
    BUF_MEM* pub_mem = nullptr;
    BIO_get_mem_ptr(pub_bio.get(), &pub_mem);
    std::string publicKey(pub_mem->data, pub_mem->length);
    
    // Export private key
    BIO_ptr priv_bio(BIO_new(BIO_s_mem()));
    if (!priv_bio || PEM_write_bio_PrivateKey(priv_bio.get(), pkey.get(), 
                                               nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to export private key");
        return env.Null();
    }
    
    BUF_MEM* priv_mem = nullptr;
    BIO_get_mem_ptr(priv_bio.get(), &priv_mem);
    std::string privateKey(priv_mem->data, priv_mem->length);
    
    Napi::Object result = Napi::Object::New(env);
    result.Set("publicKey", Napi::String::New(env, publicKey));
    result.Set("privateKey", Napi::String::New(env, privateKey));
    
    return result;
}

// ECDSA sign
Napi::Value ECDSASign(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 2 || !Utils::ValidateBuffer(info[0]) || !Utils::ValidateString(info[1])) {
        Napi::TypeError::New(env, "Expected (Buffer data, String privateKey)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Buffer<unsigned char> data = info[0].As<Napi::Buffer<unsigned char>>();
    std::string privKeyStr = info[1].As<Napi::String>().Utf8Value();
    
    // Load private key
    BIO_ptr bio(BIO_new_mem_buf(privKeyStr.data(), privKeyStr.length()));
    EVP_PKEY_ptr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    
    if (!pkey) {
        Utils::ThrowOpenSSLError(env, "Failed to load private key");
        return env.Null();
    }
    
    // Create signing context
    EVP_MD_CTX_ptr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create signing context");
        return env.Null();
    }
    
    if (EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize signing");
        return env.Null();
    }
    
    if (EVP_DigestSignUpdate(ctx.get(), data.Data(), data.Length()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to update signature");
        return env.Null();
    }
    
    size_t siglen = 0;
    if (EVP_DigestSignFinal(ctx.get(), nullptr, &siglen) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to determine signature size");
        return env.Null();
    }
    
    std::vector<unsigned char> signature(siglen);
    
    if (EVP_DigestSignFinal(ctx.get(), signature.data(), &siglen) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to finalize signature");
        return env.Null();
    }
    
    signature.resize(siglen);
    return Utils::VectorToBuffer(env, signature);
}

// ECDSA verify
Napi::Value ECDSAVerify(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 3 || !Utils::ValidateBuffer(info[0]) || 
        !Utils::ValidateBuffer(info[1]) || !Utils::ValidateString(info[2])) {
        Napi::TypeError::New(env, "Expected (Buffer data, Buffer signature, String publicKey)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Buffer<unsigned char> data = info[0].As<Napi::Buffer<unsigned char>>();
    Napi::Buffer<unsigned char> signature = info[1].As<Napi::Buffer<unsigned char>>();
    std::string pubKeyStr = info[2].As<Napi::String>().Utf8Value();
    
    // Load public key
    BIO_ptr bio(BIO_new_mem_buf(pubKeyStr.data(), pubKeyStr.length()));
    EVP_PKEY_ptr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
    
    if (!pkey) {
        Utils::ThrowOpenSSLError(env, "Failed to load public key");
        return env.Null();
    }
    
    // Create verification context
    EVP_MD_CTX_ptr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create verification context");
        return env.Null();
    }
    
    if (EVP_DigestVerifyInit(ctx.get(), nullptr, EVP_sha256(), nullptr, pkey.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize verification");
        return env.Null();
    }
    
    if (EVP_DigestVerifyUpdate(ctx.get(), data.Data(), data.Length()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to update verification");
        return env.Null();
    }
    
    int result = EVP_DigestVerifyFinal(ctx.get(), signature.Data(), signature.Length());
    
    return Napi::Boolean::New(env, result == 1);
}

// ECDH compute shared secret
Napi::Value ECDHComputeSecret(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 2 || !Utils::ValidateString(info[0]) || !Utils::ValidateString(info[1])) {
        Napi::TypeError::New(env, "Expected (String privateKey, String publicKey)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string privKeyStr = info[0].As<Napi::String>().Utf8Value();
    std::string pubKeyStr = info[1].As<Napi::String>().Utf8Value();
    
    // Load private key
    BIO_ptr priv_bio(BIO_new_mem_buf(privKeyStr.data(), privKeyStr.length()));
    EVP_PKEY_ptr priv_key(PEM_read_bio_PrivateKey(priv_bio.get(), nullptr, nullptr, nullptr));
    
    if (!priv_key) {
        Utils::ThrowOpenSSLError(env, "Failed to load private key");
        return env.Null();
    }
    
    // Load public key
    BIO_ptr pub_bio(BIO_new_mem_buf(pubKeyStr.data(), pubKeyStr.length()));
    EVP_PKEY_ptr pub_key(PEM_read_bio_PUBKEY(pub_bio.get(), nullptr, nullptr, nullptr));
    
    if (!pub_key) {
        Utils::ThrowOpenSSLError(env, "Failed to load public key");
        return env.Null();
    }
    
    // Create derivation context
    EVP_PKEY_CTX_ptr ctx(EVP_PKEY_CTX_new(priv_key.get(), nullptr));
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create derivation context");
        return env.Null();
    }
    
    if (EVP_PKEY_derive_init(ctx.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize derivation");
        return env.Null();
    }
    
    if (EVP_PKEY_derive_set_peer(ctx.get(), pub_key.get()) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to set peer key");
        return env.Null();
    }
    
    size_t secretlen = 0;
    if (EVP_PKEY_derive(ctx.get(), nullptr, &secretlen) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to determine secret size");
        return env.Null();
    }
    
    std::vector<unsigned char> secret(secretlen);
    
    if (EVP_PKEY_derive(ctx.get(), secret.data(), &secretlen) <= 0) {
        Utils::ThrowOpenSSLError(env, "Failed to derive secret");
        return env.Null();
    }
    
    secret.resize(secretlen);
    return Utils::VectorToBuffer(env, secret);
}

// Placeholder implementations for key conversion
Napi::Value PublicKeyToPEM(const Napi::CallbackInfo& info) {
    return info.Env().Null();
}

Napi::Value PrivateKeyToPEM(const Napi::CallbackInfo& info) {
    return info.Env().Null();
}

Napi::Value PEMToPublicKey(const Napi::CallbackInfo& info) {
    return info.Env().Null();
}

Napi::Value PEMToPrivateKey(const Napi::CallbackInfo& info) {
    return info.Env().Null();
}

} // namespace Asymmetric
