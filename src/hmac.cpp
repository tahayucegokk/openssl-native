#include "hmac.h"
#include "utils.h"

namespace HMACOps {

// One-shot HMAC function
Napi::Value ComputeHMAC(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Validate arguments: (algorithm, key, data)
    if (info.Length() < 3) {
        Napi::TypeError::New(env, "Expected 3 arguments: algorithm, key, data")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (!Utils::ValidateString(info[0]) || 
        !Utils::ValidateBuffer(info[1]) ||
        !Utils::ValidateBuffer(info[2])) {
        Napi::TypeError::New(env, "Invalid arguments: expected (string, Buffer, Buffer)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string algorithm = info[0].As<Napi::String>().Utf8Value();
    Napi::Buffer<unsigned char> key = info[1].As<Napi::Buffer<unsigned char>>();
    Napi::Buffer<unsigned char> data = info[2].As<Napi::Buffer<unsigned char>>();
    
    // Get digest algorithm
    const EVP_MD* md = Utils::GetDigestByName(algorithm);
    if (!md) {
        Napi::Error::New(env, "Unsupported hash algorithm: " + algorithm)
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Validate sizes
    if (!Utils::ValidateBufferSize(data.Length())) {
        Napi::Error::New(env, "Data size exceeds maximum allowed")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (key.Length() == 0) {
        Napi::Error::New(env, "Key cannot be empty")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Compute HMAC using EVP API (modern approach)
    EVP_MD_CTX_ptr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create HMAC context");
        return env.Null();
    }
    
    EVP_PKEY_ptr pkey(EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, nullptr, 
                                           key.Data(), key.Length()));
    if (!pkey) {
        Utils::ThrowOpenSSLError(env, "Failed to create HMAC key");
        return env.Null();
    }
    
    if (EVP_DigestSignInit(ctx.get(), nullptr, md, nullptr, pkey.get()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize HMAC");
        return env.Null();
    }
    
    if (EVP_DigestSignUpdate(ctx.get(), data.Data(), data.Length()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to update HMAC");
        return env.Null();
    }
    
    size_t hmac_len = 0;
    if (EVP_DigestSignFinal(ctx.get(), nullptr, &hmac_len) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to get HMAC length");
        return env.Null();
    }
    
    std::vector<unsigned char> hmac_value(hmac_len);
    if (EVP_DigestSignFinal(ctx.get(), hmac_value.data(), &hmac_len) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to compute HMAC");
        return env.Null();
    }
    
    return Utils::VectorToBuffer(env, hmac_value);
}

// HMACWorker class implementation
Napi::FunctionReference HMACWorker::constructor;

Napi::Object HMACWorker::Init(Napi::Env env, Napi::Object exports) {
    Napi::Function func = DefineClass(env, "HMAC", {
        InstanceMethod("update", &HMACWorker::Update),
        InstanceMethod("digest", &HMACWorker::Digest)
    });
    
    constructor = Napi::Persistent(func);
    constructor.SuppressDestruct();
    
    exports.Set("HMAC", func);
    return exports;
}

HMACWorker::HMACWorker(const Napi::CallbackInfo& info)
    : Napi::ObjectWrap<HMACWorker>(info), ctx_(nullptr), pkey_(nullptr), finalized_(false) {
    
    Napi::Env env = info.Env();
    
    // Arguments: (algorithm, key)
    if (info.Length() < 2 || !Utils::ValidateString(info[0]) || !Utils::ValidateBuffer(info[1])) {
        Napi::TypeError::New(env, "Expected algorithm name and key buffer")
            .ThrowAsJavaScriptException();
        return;
    }
    
    std::string algorithm = info[0].As<Napi::String>().Utf8Value();
    Napi::Buffer<unsigned char> key = info[1].As<Napi::Buffer<unsigned char>>();
    
    const EVP_MD* md = Utils::GetDigestByName(algorithm);
    if (!md) {
        Napi::Error::New(env, "Unsupported hash algorithm: " + algorithm)
            .ThrowAsJavaScriptException();
        return;
    }
    
    if (key.Length() == 0) {
        Napi::Error::New(env, "Key cannot be empty")
            .ThrowAsJavaScriptException();
        return;
    }
    
    ctx_.reset(EVP_MD_CTX_new());
    if (!ctx_) {
        Utils::ThrowOpenSSLError(env, "Failed to create HMAC context");
        return;
    }
    
    pkey_.reset(EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, nullptr,
                                      key.Data(), key.Length()));
    if (!pkey_) {
        Utils::ThrowOpenSSLError(env, "Failed to create HMAC key");
        ctx_.reset();
        return;
    }
    
    if (EVP_DigestSignInit(ctx_.get(), nullptr, md, nullptr, pkey_.get()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize HMAC");
        ctx_.reset();
        pkey_.reset();
        return;
    }
}

HMACWorker::~HMACWorker() {
    ctx_.reset();
    pkey_.reset();
}

Napi::Value HMACWorker::Update(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (finalized_) {
        Napi::Error::New(env, "HMAC already finalized")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    if (!ctx_) {
        Napi::Error::New(env, "HMAC context not initialized")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    if (info.Length() < 1 || !Utils::ValidateBuffer(info[0])) {
        Napi::TypeError::New(env, "Expected Buffer argument")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    Napi::Buffer<unsigned char> data = info[0].As<Napi::Buffer<unsigned char>>();
    
    if (!Utils::ValidateBufferSize(data.Length())) {
        Napi::Error::New(env, "Buffer size exceeds maximum allowed")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    if (EVP_DigestSignUpdate(ctx_.get(), data.Data(), data.Length()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to update HMAC");
        return env.Undefined();
    }
    
    return info.This();
}

Napi::Value HMACWorker::Digest(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (finalized_) {
        Napi::Error::New(env, "HMAC already finalized")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (!ctx_) {
        Napi::Error::New(env, "HMAC context not initialized")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    size_t hmac_len = 0;
    if (EVP_DigestSignFinal(ctx_.get(), nullptr, &hmac_len) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to get HMAC length");
        return env.Null();
    }
    
    std::vector<unsigned char> hmac_value(hmac_len);
    if (EVP_DigestSignFinal(ctx_.get(), hmac_value.data(), &hmac_len) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to finalize HMAC");
        return env.Null();
    }
    
    finalized_ = true;
    
    return Utils::VectorToBuffer(env, hmac_value);
}

} // namespace HMACOps
