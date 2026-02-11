#ifndef ASYMMETRIC_H
#define ASYMMETRIC_H

#include "common.h"

namespace Asymmetric {

// RSA key generation
Napi::Value GenerateRSAKeyPair(const Napi::CallbackInfo& info);

// RSA encryption/decryption
Napi::Value RSAPublicEncrypt(const Napi::CallbackInfo& info);
Napi::Value RSAPrivateDecrypt(const Napi::CallbackInfo& info);
Napi::Value RSASign(const Napi::CallbackInfo& info);
Napi::Value RSAVerify(const Napi::CallbackInfo& info);

// Elliptic Curve key generation
Napi::Value GenerateECKeyPair(const Napi::CallbackInfo& info);

// ECDSA sign/verify
Napi::Value ECDSASign(const Napi::CallbackInfo& info);
Napi::Value ECDSAVerify(const Napi::CallbackInfo& info);

// ECDH
Napi::Value ECDHComputeSecret(const Napi::CallbackInfo& info);

// Key conversion utilities
Napi::Value PublicKeyToPEM(const Napi::CallbackInfo& info);
Napi::Value PrivateKeyToPEM(const Napi::CallbackInfo& info);
Napi::Value PEMToPublicKey(const Napi::CallbackInfo& info);
Napi::Value PEMToPrivateKey(const Napi::CallbackInfo& info);

} // namespace Asymmetric

#endif // ASYMMETRIC_H
