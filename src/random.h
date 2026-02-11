#ifndef RANDOM_H
#define RANDOM_H

#include "common.h"

namespace Random {

// Generate random bytes
Napi::Value RandomBytes(const Napi::CallbackInfo& info);

// Generate random values
Napi::Value RandomInt(const Napi::CallbackInfo& info);

// Generate UUID
Napi::Value RandomUUID(const Napi::CallbackInfo& info);

} // namespace Random

#endif // RANDOM_H
