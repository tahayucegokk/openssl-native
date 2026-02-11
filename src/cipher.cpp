#include "cipher.h"
#include "utils.h"
#include <cstring>

namespace Cipher {

// Helper function for encryption/decryption
static Napi::Value CipherOperation(const Napi::CallbackInfo& info, bool encrypt) {
    Napi::Env env = info.Env();
    
    // Validate arguments: (algorithm, key, iv, data, [authTag], [aad])
    if (info.Length() < 4) {
        Napi::TypeError::New(env, "Expected at least 4 arguments")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (!Utils::ValidateString(info[0]) || 
        !Utils::ValidateBuffer(info[1]) ||
        !Utils::ValidateBuffer(info[2]) ||
        !Utils::ValidateBuffer(info[3])) {
        Napi::TypeError::New(env, "Invalid arguments")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string algorithm = info[0].As<Napi::String>().Utf8Value();
    Napi::Buffer<unsigned char> key = info[1].As<Napi::Buffer<unsigned char>>();
    Napi::Buffer<unsigned char> iv = info[2].As<Napi::Buffer<unsigned char>>();
    Napi::Buffer<unsigned char> data = info[3].As<Napi::Buffer<unsigned char>>();
    
    // Get cipher
    const EVP_CIPHER* cipher = Utils::GetCipherByName(algorithm);
    if (!cipher) {
        Napi::Error::New(env, "Unsupported cipher algorithm: " + algorithm)
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Validate sizes
    if (!Utils::ValidateBufferSize(data.Length())) {
        Napi::Error::New(env, "Data size exceeds maximum allowed")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    int key_len = EVP_CIPHER_key_length(cipher);
    int iv_len = EVP_CIPHER_iv_length(cipher);
    
    if (key.Length() != static_cast<size_t>(key_len)) {
        Napi::Error::New(env, "Invalid key length for algorithm")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (iv_len > 0 && iv.Length() != static_cast<size_t>(iv_len)) {
        Napi::Error::New(env, "Invalid IV length for algorithm")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    // Create context
    EVP_CIPHER_CTX_ptr ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create cipher context");
        return env.Null();
    }
    
    // Initialize
    if (encrypt) {
        if (EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, key.Data(), 
                               iv_len > 0 ? iv.Data() : nullptr) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to initialize encryption");
            return env.Null();
        }
    } else {
        if (EVP_DecryptInit_ex(ctx.get(), cipher, nullptr, key.Data(), 
                               iv_len > 0 ? iv.Data() : nullptr) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to initialize decryption");
            return env.Null();
        }
    }
    
    // Check if authenticated cipher (GCM, CCM, etc.)
    bool is_authenticated = (EVP_CIPHER_mode(cipher) == EVP_CIPH_GCM_MODE ||
                            EVP_CIPHER_mode(cipher) == EVP_CIPH_CCM_MODE);
    
    // Handle AAD if provided and cipher supports it
    if (is_authenticated && info.Length() > 5 && Utils::ValidateBuffer(info[5])) {
        Napi::Buffer<unsigned char> aad = info[5].As<Napi::Buffer<unsigned char>>();
        int outlen;
        if (EVP_CipherUpdate(ctx.get(), nullptr, &outlen, aad.Data(), aad.Length()) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to set AAD");
            return env.Null();
        }
    }
    
    // Handle auth tag for decryption
    if (!encrypt && is_authenticated && info.Length() > 4 && Utils::ValidateBuffer(info[4])) {
        Napi::Buffer<unsigned char> authTag = info[4].As<Napi::Buffer<unsigned char>>();
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 
                                authTag.Length(), authTag.Data()) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to set auth tag");
            return env.Null();
        }
    }
    
    // Allocate output buffer (may need extra space for padding)
    std::vector<unsigned char> output(data.Length() + EVP_CIPHER_block_size(cipher));
    int outlen = 0;
    int total_len = 0;
    
    // Process data
    if (encrypt) {
        if (EVP_EncryptUpdate(ctx.get(), output.data(), &outlen, 
                             data.Data(), data.Length()) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to encrypt data");
            return env.Null();
        }
        total_len = outlen;
        
        if (EVP_EncryptFinal_ex(ctx.get(), output.data() + outlen, &outlen) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to finalize encryption");
            return env.Null();
        }
        total_len += outlen;
    } else {
        if (EVP_DecryptUpdate(ctx.get(), output.data(), &outlen, 
                             data.Data(), data.Length()) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to decrypt data");
            return env.Null();
        }
        total_len = outlen;
        
        if (EVP_DecryptFinal_ex(ctx.get(), output.data() + outlen, &outlen) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to finalize decryption (authentication failed?)");
            return env.Null();
        }
        total_len += outlen;
    }
    
    output.resize(total_len);
    
    // For encryption with authenticated cipher, return both ciphertext and auth tag
    if (encrypt && is_authenticated) {
        unsigned char tag[16];
        if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to get auth tag");
            return env.Null();
        }
        
        Napi::Object result = Napi::Object::New(env);
        result.Set("ciphertext", Utils::VectorToBuffer(env, output));
        result.Set("authTag", Napi::Buffer<unsigned char>::Copy(env, tag, 16));
        return result;
    }
    
    return Utils::VectorToBuffer(env, output);
}

Napi::Value Encrypt(const Napi::CallbackInfo& info) {
    return CipherOperation(info, true);
}

Napi::Value Decrypt(const Napi::CallbackInfo& info) {
    return CipherOperation(info, false);
}

// CipherWorker class implementation
Napi::FunctionReference CipherWorker::constructor;

Napi::Object CipherWorker::Init(Napi::Env env, Napi::Object exports) {
    Napi::Function func = DefineClass(env, "Cipher", {
        InstanceMethod("update", &CipherWorker::Update),
        InstanceMethod("final", &CipherWorker::Final),
        InstanceMethod("getAuthTag", &CipherWorker::GetAuthTag),
        InstanceMethod("setAuthTag", &CipherWorker::SetAuthTag),
        InstanceMethod("setAAD", &CipherWorker::SetAAD)
    });
    
    constructor = Napi::Persistent(func);
    constructor.SuppressDestruct();
    
    exports.Set("Cipher", func);
    return exports;
}

CipherWorker::CipherWorker(const Napi::CallbackInfo& info)
    : Napi::ObjectWrap<CipherWorker>(info), ctx_(nullptr), 
      finalized_(false), is_authenticated_(false) {
    
    Napi::Env env = info.Env();
    
    // Arguments: (mode, algorithm, key, iv)
    if (info.Length() < 4) {
        Napi::TypeError::New(env, "Expected 4 arguments: mode, algorithm, key, iv")
            .ThrowAsJavaScriptException();
        return;
    }
    
    std::string mode = info[0].As<Napi::String>().Utf8Value();
    std::string algorithm = info[1].As<Napi::String>().Utf8Value();
    Napi::Buffer<unsigned char> key = info[2].As<Napi::Buffer<unsigned char>>();
    Napi::Buffer<unsigned char> iv = info[3].As<Napi::Buffer<unsigned char>>();
    
    bool encrypt = (mode == "encrypt");
    
    const EVP_CIPHER* cipher = Utils::GetCipherByName(algorithm);
    if (!cipher) {
        Napi::Error::New(env, "Unsupported cipher algorithm")
            .ThrowAsJavaScriptException();
        return;
    }
    
    is_authenticated_ = (EVP_CIPHER_mode(cipher) == EVP_CIPH_GCM_MODE ||
                        EVP_CIPHER_mode(cipher) == EVP_CIPH_CCM_MODE);
    
    ctx_.reset(EVP_CIPHER_CTX_new());
    if (!ctx_) {
        Utils::ThrowOpenSSLError(env, "Failed to create cipher context");
        return;
    }
    
    int iv_len = EVP_CIPHER_iv_length(cipher);
    
    if (encrypt) {
        if (EVP_EncryptInit_ex(ctx_.get(), cipher, nullptr, key.Data(), 
                               iv_len > 0 ? iv.Data() : nullptr) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to initialize encryption");
            ctx_.reset();
            return;
        }
    } else {
        if (EVP_DecryptInit_ex(ctx_.get(), cipher, nullptr, key.Data(), 
                               iv_len > 0 ? iv.Data() : nullptr) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to initialize decryption");
            ctx_.reset();
            return;
        }
    }
}

CipherWorker::~CipherWorker() {
    ctx_.reset();
}

Napi::Value CipherWorker::Update(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (finalized_) {
        Napi::Error::New(env, "Cipher already finalized")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (!ctx_) {
        Napi::Error::New(env, "Cipher context not initialized")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (info.Length() < 1 || !Utils::ValidateBuffer(info[0])) {
        Napi::TypeError::New(env, "Expected Buffer argument")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    Napi::Buffer<unsigned char> data = info[0].As<Napi::Buffer<unsigned char>>();
    
    if (!Utils::ValidateBufferSize(data.Length())) {
        Napi::Error::New(env, "Buffer size exceeds maximum allowed")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::vector<unsigned char> output(data.Length() + EVP_CIPHER_CTX_block_size(ctx_.get()));
    int outlen = 0;
    
    if (EVP_CipherUpdate(ctx_.get(), output.data(), &outlen, 
                        data.Data(), data.Length()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to update cipher");
        return env.Null();
    }
    
    output.resize(outlen);
    return Utils::VectorToBuffer(env, output);
}

Napi::Value CipherWorker::Final(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (finalized_) {
        Napi::Error::New(env, "Cipher already finalized")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (!ctx_) {
        Napi::Error::New(env, "Cipher context not initialized")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::vector<unsigned char> output(EVP_CIPHER_CTX_block_size(ctx_.get()));
    int outlen = 0;
    
    if (EVP_CipherFinal_ex(ctx_.get(), output.data(), &outlen) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to finalize cipher");
        return env.Null();
    }
    
    finalized_ = true;
    output.resize(outlen);
    return Utils::VectorToBuffer(env, output);
}

Napi::Value CipherWorker::GetAuthTag(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (!finalized_) {
        Napi::Error::New(env, "Must finalize cipher before getting auth tag")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (!is_authenticated_) {
        Napi::Error::New(env, "Cipher mode does not support authentication")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    unsigned char tag[16];
    if (EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to get auth tag");
        return env.Null();
    }
    
    return Napi::Buffer<unsigned char>::Copy(env, tag, 16);
}

Napi::Value CipherWorker::SetAuthTag(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (finalized_) {
        Napi::Error::New(env, "Cannot set auth tag after finalization")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    if (!is_authenticated_) {
        Napi::Error::New(env, "Cipher mode does not support authentication")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    if (info.Length() < 1 || !Utils::ValidateBuffer(info[0])) {
        Napi::TypeError::New(env, "Expected Buffer argument")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    Napi::Buffer<unsigned char> tag = info[0].As<Napi::Buffer<unsigned char>>();
    
    if (EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_GCM_SET_TAG, 
                           tag.Length(), tag.Data()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to set auth tag");
        return env.Undefined();
    }
    
    return info.This();
}

Napi::Value CipherWorker::SetAAD(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (finalized_) {
        Napi::Error::New(env, "Cannot set AAD after finalization")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    if (!is_authenticated_) {
        Napi::Error::New(env, "Cipher mode does not support AAD")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    if (info.Length() < 1 || !Utils::ValidateBuffer(info[0])) {
        Napi::TypeError::New(env, "Expected Buffer argument")
            .ThrowAsJavaScriptException();
        return env.Undefined();
    }
    
    Napi::Buffer<unsigned char> aad = info[0].As<Napi::Buffer<unsigned char>>();
    int outlen;
    
    if (EVP_CipherUpdate(ctx_.get(), nullptr, &outlen, aad.Data(), aad.Length()) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to set AAD");
        return env.Undefined();
    }
    
    return info.This();
}

} // namespace Cipher
