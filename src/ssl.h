#ifndef SSL_H
#define SSL_H

#include "common.h"

namespace SSLUtils {

// Get list of available ciphers
Napi::Value GetCiphers(const Napi::CallbackInfo& info);

// Get OpenSSL version
Napi::Value GetVersion(const Napi::CallbackInfo& info);

// PBKDF2 key derivation
Napi::Value PBKDF2(const Napi::CallbackInfo& info);

// Scrypt key derivation
Napi::Value Scrypt(const Napi::CallbackInfo& info);

} // namespace SSLUtils

#endif // SSL_H
