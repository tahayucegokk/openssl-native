#ifndef CIPHER_H
#define CIPHER_H

#include "common.h"

namespace Cipher {

// Encrypt data
Napi::Value Encrypt(const Napi::CallbackInfo& info);

// Decrypt data
Napi::Value Decrypt(const Napi::CallbackInfo& info);

// Cipher class for streaming operations
class CipherWorker : public Napi::ObjectWrap<CipherWorker> {
public:
    static Napi::Object Init(Napi::Env env, Napi::Object exports);
    CipherWorker(const Napi::CallbackInfo& info);
    ~CipherWorker();

private:
    static Napi::FunctionReference constructor;
    
    Napi::Value Update(const Napi::CallbackInfo& info);
    Napi::Value Final(const Napi::CallbackInfo& info);
    Napi::Value GetAuthTag(const Napi::CallbackInfo& info);
    Napi::Value SetAuthTag(const Napi::CallbackInfo& info);
    Napi::Value SetAAD(const Napi::CallbackInfo& info);
    
    EVP_CIPHER_CTX_ptr ctx_;
    bool finalized_;
    bool is_authenticated_;
};

} // namespace Cipher

#endif // CIPHER_H
