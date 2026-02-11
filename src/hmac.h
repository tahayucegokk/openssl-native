#ifndef HMAC_H
#define HMAC_H

#include "common.h"

namespace HMACOps {

// One-shot HMAC
Napi::Value ComputeHMAC(const Napi::CallbackInfo& info);

// HMAC class for streaming operations
class HMACWorker : public Napi::ObjectWrap<HMACWorker> {
public:
    static Napi::Object Init(Napi::Env env, Napi::Object exports);
    HMACWorker(const Napi::CallbackInfo& info);
    ~HMACWorker();

private:
    static Napi::FunctionReference constructor;
    
    Napi::Value Update(const Napi::CallbackInfo& info);
    Napi::Value Digest(const Napi::CallbackInfo& info);
    
    EVP_MD_CTX_ptr ctx_;
    EVP_PKEY_ptr pkey_;
    bool finalized_;
};

} // namespace HMACOps

#endif // HMAC_H
