#include "hash.h"
#include "utils.h"

namespace Hash {

// One-shot hash function
Napi::Value HashBuffer(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Validate arguments
    if (info.Length() < 2) {
        Napi::TypeError::New(env, "Expected 2 arguments: algorithm and data")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (!Utils::ValidateString(info[0]) || !Utils::ValidateBuffer(info[1])) {
        Napi::TypeError::New(env, "Invalid arguments: expected (string, Buffer)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string algorithm = info[0].As<Napi::String>().Utf8Value();
    Napi::Buffer<unsigned char> data = info[1].As<Napi::Buffer<unsigned char>>();
    
    // Get digest algorithm
    const EVP_MD* md = Utils::GetDigestByName(algorithm);
    if (!md) {
        Napi::Error::New(env, "Unsupported hash algorithm: " + algorithm)
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Validate buffer size
    if (!Utils::ValidateBufferSize(data.Length())) {
        Napi::Error::New(env, "Buffer size exceeds maximum allowed")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Create context
    EVP_MD_CTX_ptr ctx(EVP_MD_CTX_new());
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create hash context");
        return env.Null();
    }
    
    // Initialize digest
    if (EVP_DigestInit_ex(ctx.get(), md, nullptr) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize hash");
        return env.Null();
    }
    
    // Update with data
    if (EVP_DigestUpdate(ctx.get(), data.Data(), data.Length()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to update hash");
        return env.Null();
    }
    
    // Finalize
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    
    if (EVP_DigestFinal_ex(ctx.get(), hash, &hash_len) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to finalize hash");
        return env.Null();
    }
    
    // Create output buffer
    return Napi::Buffer<unsigned char>::Copy(env, hash, hash_len);
}

// HashWorker class implementation
Napi::FunctionReference HashWorker::constructor;

Napi::Object HashWorker::Init(Napi::Env env, Napi::Object exports) {
    Napi::Function func = DefineClass(env, "Hash", {
        InstanceMethod("update", &HashWorker::Update),
        InstanceMethod("digest", &HashWorker::Digest)
    });
    
    constructor = Napi::Persistent(func);
    constructor.SuppressDestruct();
    
    exports.Set("Hash", func);
    return exports;
}

HashWorker::HashWorker(const Napi::CallbackInfo& info)
    : Napi::ObjectWrap<HashWorker>(info), ctx_(nullptr), finalized_(false) {
    
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !Utils::ValidateString(info[0])) {
        Napi::TypeError::New(env, "Expected algorithm name as string")
            .ThrowAsJavaScriptException();
        return;
    }
    
    std::string algorithm = info[0].As<Napi::String>().Utf8Value();
    
    const EVP_MD* md = Utils::GetDigestByName(algorithm);
    if (!md) {
        Napi::Error::New(env, "Unsupported hash algorithm: " + algorithm)
            .ThrowAsJavaScriptException();
        return;
    }
    
    ctx_.reset(EVP_MD_CTX_new());
    if (!ctx_) {
        Utils::ThrowOpenSSLError(env, "Failed to create hash context");
        return;
    }
    
    if (EVP_DigestInit_ex(ctx_.get(), md, nullptr) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to initialize hash");
        ctx_.reset();
        return;
    }
}

HashWorker::~HashWorker() {
    ctx_.reset();
}

Napi::Value HashWorker::Update(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (finalized_) {
        Napi::Error::New(env, "Hash already finalized")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    if (!ctx_) {
        Napi::Error::New(env, "Hash context not initialized")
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
    
    if (EVP_DigestUpdate(ctx_.get(), data.Data(), data.Length()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to update hash");
        return env.Undefined();
    }
    
    return info.This();
}

Napi::Value HashWorker::Digest(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (finalized_) {
        Napi::Error::New(env, "Hash already finalized")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (!ctx_) {
        Napi::Error::New(env, "Hash context not initialized")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    
    if (EVP_DigestFinal_ex(ctx_.get(), hash, &hash_len) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to finalize hash");
        return env.Null();
    }
    
    finalized_ = true;
    
    return Napi::Buffer<unsigned char>::Copy(env, hash, hash_len);
}

Napi::Value CreateHash(const Napi::CallbackInfo& info) {
    return HashWorker::constructor.New({info[0]});
}

} // namespace Hash
