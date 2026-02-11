#ifndef UTILS_H
#define UTILS_H

#include "common.h"

namespace Utils {

// Input validation functions
bool ValidateBufferSize(size_t size);
bool ValidateKeySize(size_t size);
bool ValidateBuffer(const Napi::Value& value);
bool ValidateString(const Napi::Value& value);

// Buffer conversion helpers
std::vector<unsigned char> BufferToVector(const Napi::Buffer<unsigned char>& buffer);
Napi::Buffer<unsigned char> VectorToBuffer(Napi::Env env, const std::vector<unsigned char>& data);

// Error handling
std::string GetOpenSSLError();
void ThrowOpenSSLError(Napi::Env env, const std::string& prefix = "");

// String utilities
std::string ToLower(const std::string& str);
const EVP_MD* GetDigestByName(const std::string& name);
const EVP_CIPHER* GetCipherByName(const std::string& name);

// Memory utilities
void SecureZero(void* ptr, size_t size);

// Initialization
void InitializeOpenSSL();

} // namespace Utils

#endif // UTILS_H
