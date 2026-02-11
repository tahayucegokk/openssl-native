#include "random.h"
#include "utils.h"
#include <sstream>
#include <iomanip>

namespace Random {

// Generate cryptographically secure random bytes
Napi::Value RandomBytes(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !info[0].IsNumber()) {
        Napi::TypeError::New(env, "Expected number of bytes as argument")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    int32_t size = info[0].As<Napi::Number>().Int32Value();
    
    if (size <= 0 || size > MAX_BUFFER_SIZE) {
        Napi::Error::New(env, "Invalid size: must be between 1 and " + 
                        std::to_string(MAX_BUFFER_SIZE))
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::vector<unsigned char> buffer(size);
    
    // Generate random bytes using OpenSSL's CSPRNG
    if (RAND_bytes(buffer.data(), size) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to generate random bytes");
        return env.Null();
    }
    
    return Utils::VectorToBuffer(env, buffer);
}

// Generate random integer
Napi::Value RandomInt(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Arguments: (min, max) or just (max)
    int32_t min = 0;
    int32_t max = 0;
    
    if (info.Length() < 1) {
        Napi::TypeError::New(env, "Expected at least 1 argument")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    if (info.Length() == 1) {
        // randomInt(max)
        if (!info[0].IsNumber()) {
            Napi::TypeError::New(env, "Expected number argument")
                .ThrowAsJavaScriptException();
            return env.Null();
        }
        max = info[0].As<Napi::Number>().Int32Value();
    } else {
        // randomInt(min, max)
        if (!info[0].IsNumber() || !info[1].IsNumber()) {
            Napi::TypeError::New(env, "Expected number arguments")
                .ThrowAsJavaScriptException();
            return env.Null();
        }
        min = info[0].As<Napi::Number>().Int32Value();
        max = info[1].As<Napi::Number>().Int32Value();
    }
    
    if (min >= max) {
        Napi::Error::New(env, "min must be less than max")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    uint32_t range = max - min;
    
    // Generate random number in range using rejection sampling to avoid bias
    uint32_t limit = (UINT32_MAX / range) * range;
    uint32_t value;
    
    do {
        if (RAND_bytes(reinterpret_cast<unsigned char*>(&value), sizeof(value)) != 1) {
            Utils::ThrowOpenSSLError(env, "Failed to generate random integer");
            return env.Null();
        }
    } while (value >= limit);
    
    int32_t result = min + (value % range);
    
    return Napi::Number::New(env, result);
}

// Generate UUID v4 (random)
Napi::Value RandomUUID(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    unsigned char bytes[16];
    
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) {
        Utils::ThrowOpenSSLError(env, "Failed to generate random UUID");
        return env.Null();
    }
    
    // Set version (4) and variant bits according to RFC 4122
    bytes[6] = (bytes[6] & 0x0f) | 0x40;  // Version 4
    bytes[8] = (bytes[8] & 0x3f) | 0x80;  // Variant 10
    
    // Format as UUID string: xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx
    std::ostringstream uuid;
    uuid << std::hex << std::setfill('0');
    
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            uuid << '-';
        }
        uuid << std::setw(2) << static_cast<int>(bytes[i]);
    }
    
    return Napi::String::New(env, uuid.str());
}

} // namespace Random
