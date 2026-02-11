#include "utils.h"
#include <algorithm>
#include <cstring>

namespace Utils {

bool ValidateBufferSize(size_t size) {
    return size > 0 && size <= MAX_BUFFER_SIZE;
}

bool ValidateKeySize(size_t size) {
    return size >= MIN_KEY_SIZE && size <= MAX_KEY_SIZE;
}

bool ValidateBuffer(const Napi::Value& value) {
    return value.IsBuffer();
}

bool ValidateString(const Napi::Value& value) {
    return value.IsString();
}

std::vector<unsigned char> BufferToVector(const Napi::Buffer<unsigned char>& buffer) {
    const unsigned char* data = buffer.Data();
    size_t length = buffer.Length();
    
    if (!ValidateBufferSize(length)) {
        return std::vector<unsigned char>();
    }
    
    return std::vector<unsigned char>(data, data + length);
}

Napi::Buffer<unsigned char> VectorToBuffer(Napi::Env env, const std::vector<unsigned char>& data) {
    if (data.empty() || !ValidateBufferSize(data.size())) {
        return Napi::Buffer<unsigned char>::New(env, 0);
    }
    
    auto buffer = Napi::Buffer<unsigned char>::Copy(env, data.data(), data.size());
    return buffer;
}

std::string GetOpenSSLError() {
    unsigned long err = ERR_get_error();
    if (err == 0) {
        return "Unknown OpenSSL error";
    }
    
    char buf[256];
    ERR_error_string_n(err, buf, sizeof(buf));
    return std::string(buf);
}

void ThrowOpenSSLError(Napi::Env env, const std::string& prefix) {
    std::string error = prefix.empty() ? GetOpenSSLError() : prefix + ": " + GetOpenSSLError();
    Napi::Error::New(env, error).ThrowAsJavaScriptException();
}

std::string ToLower(const std::string& str) {
    std::string result = str;
    std::transform(result.begin(), result.end(), result.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return result;
}

const EVP_MD* GetDigestByName(const std::string& name) {
    std::string lower = ToLower(name);
    
    // Security: Only allow known safe digest algorithms
    if (lower == "sha256") return EVP_sha256();
    if (lower == "sha384") return EVP_sha384();
    if (lower == "sha512") return EVP_sha512();
    if (lower == "sha1") return EVP_sha1();
    if (lower == "sha224") return EVP_sha224();
    if (lower == "sha3-256") return EVP_sha3_256();
    if (lower == "sha3-384") return EVP_sha3_384();
    if (lower == "sha3-512") return EVP_sha3_512();
    if (lower == "md5") return EVP_md5();  // Warning: MD5 is weak
    if (lower == "blake2b512") return EVP_blake2b512();
    if (lower == "blake2s256") return EVP_blake2s256();
    
    return nullptr;
}

const EVP_CIPHER* GetCipherByName(const std::string& name) {
    std::string lower = ToLower(name);
    
    // Security: Only allow known safe cipher algorithms
    // AES
    if (lower == "aes-128-cbc") return EVP_aes_128_cbc();
    if (lower == "aes-192-cbc") return EVP_aes_192_cbc();
    if (lower == "aes-256-cbc") return EVP_aes_256_cbc();
    if (lower == "aes-128-gcm") return EVP_aes_128_gcm();
    if (lower == "aes-192-gcm") return EVP_aes_192_gcm();
    if (lower == "aes-256-gcm") return EVP_aes_256_gcm();
    if (lower == "aes-128-ctr") return EVP_aes_128_ctr();
    if (lower == "aes-192-ctr") return EVP_aes_192_ctr();
    if (lower == "aes-256-ctr") return EVP_aes_256_ctr();
    if (lower == "aes-128-ecb") return EVP_aes_128_ecb();
    if (lower == "aes-192-ecb") return EVP_aes_192_ecb();
    if (lower == "aes-256-ecb") return EVP_aes_256_ecb();
    
    // ChaCha20
    if (lower == "chacha20") return EVP_chacha20();
    if (lower == "chacha20-poly1305") return EVP_chacha20_poly1305();
    
    return nullptr;
}

void SecureZero(void* ptr, size_t size) {
    if (ptr && size > 0) {
        OPENSSL_cleanse(ptr, size);
    }
}

void InitializeOpenSSL() {
    static bool initialized = false;
    if (!initialized) {
        OpenSSL_add_all_algorithms();
        ERR_load_crypto_strings();
        initialized = true;
    }
}

} // namespace Utils
