#ifndef HASH_H
#define HASH_H

#include "common.h"

namespace Hash {

// Hash a buffer with the specified algorithm
Napi::Value HashBuffer(const Napi::CallbackInfo& info);

// Create a hash instance for streaming
Napi::Value CreateHash(const Napi::CallbackInfo& info);

// Hash class for streaming operations
class HashWorker : public Napi::ObjectWrap<HashWorker> {
public:
    static Napi::Object Init(Napi::Env env, Napi::Object exports);
    static Napi::FunctionReference constructor;
    
    HashWorker(const Napi::CallbackInfo& info);
    ~HashWorker();

private:
    
    Napi::Value Update(const Napi::CallbackInfo& info);
    Napi::Value Digest(const Napi::CallbackInfo& info);
    
    EVP_MD_CTX_ptr ctx_;
    bool finalized_;
};

} // namespace Hash

#endif // HASH_H
