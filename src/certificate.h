#ifndef CERTIFICATE_H
#define CERTIFICATE_H

#include "common.h"

namespace Certificate {

// Parse X509 certificate from PEM
Napi::Value ParseCertificate(const Napi::CallbackInfo& info);

// Verify certificate chain
Napi::Value VerifyCertificate(const Napi::CallbackInfo& info);

// Generate self-signed certificate
Napi::Value GenerateSelfSignedCert(const Napi::CallbackInfo& info);

// Get certificate info
Napi::Value GetCertificateInfo(const Napi::CallbackInfo& info);

// Export certificate to PEM/DER
Napi::Value ExportCertificate(const Napi::CallbackInfo& info);

} // namespace Certificate

#endif // CERTIFICATE_H
