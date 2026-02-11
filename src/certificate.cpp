#include "certificate.h"
#include "utils.h"

namespace Certificate {

// Parse X509 certificate from PEM
Napi::Value ParseCertificate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 1 || !Utils::ValidateString(info[0])) {
        Napi::TypeError::New(env, "Expected PEM string")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string pemStr = info[0].As<Napi::String>().Utf8Value();
    
    BIO_ptr bio(BIO_new_mem_buf(pemStr.data(), pemStr.length()));
    X509_ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    
    if (!cert) {
        Utils::ThrowOpenSSLError(env, "Failed to parse certificate");
        return env.Null();
    }
    
    Napi::Object result = Napi::Object::New(env);
    
    // Get subject
    X509_NAME* subject = X509_get_subject_name(cert.get());
    if (subject) {
        char* subj_str = X509_NAME_oneline(subject, nullptr, 0);
        if (subj_str) {
            result.Set("subject", Napi::String::New(env, subj_str));
            OPENSSL_free(subj_str);
        }
    }
    
    // Get issuer
    X509_NAME* issuer = X509_get_issuer_name(cert.get());
    if (issuer) {
        char* issuer_str = X509_NAME_oneline(issuer, nullptr, 0);
        if (issuer_str) {
            result.Set("issuer", Napi::String::New(env, issuer_str));
            OPENSSL_free(issuer_str);
        }
    }
    
    // Get serial number
    ASN1_INTEGER* serial = X509_get_serialNumber(cert.get());
    if (serial) {
        BIGNUM* bn = ASN1_INTEGER_to_BN(serial, nullptr);
        if (bn) {
            char* serial_str = BN_bn2hex(bn);
            if (serial_str) {
                result.Set("serialNumber", Napi::String::New(env, serial_str));
                OPENSSL_free(serial_str);
            }
            BN_free(bn);
        }
    }
    
    // Get validity period
    const ASN1_TIME* not_before = X509_get0_notBefore(cert.get());
    const ASN1_TIME* not_after = X509_get0_notAfter(cert.get());
    
    if (not_before && not_after) {
        BIO_ptr time_bio(BIO_new(BIO_s_mem()));
        
        ASN1_TIME_print(time_bio.get(), not_before);
        BUF_MEM* before_mem;
        BIO_get_mem_ptr(time_bio.get(), &before_mem);
        result.Set("validFrom", Napi::String::New(env, before_mem->data, before_mem->length));
        
        BIO_reset(time_bio.get());
        
        ASN1_TIME_print(time_bio.get(), not_after);
        BUF_MEM* after_mem;
        BIO_get_mem_ptr(time_bio.get(), &after_mem);
        result.Set("validTo", Napi::String::New(env, after_mem->data, after_mem->length));
    }
    
    return result;
}

// Verify certificate
Napi::Value VerifyCertificate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    if (info.Length() < 2 || !Utils::ValidateString(info[0]) || !Utils::ValidateString(info[1])) {
        Napi::TypeError::New(env, "Expected (String cert, String caCert)")
            .ThrowAsJavaScriptException();
        return env.Null();
    }
    
    std::string certPem = info[0].As<Napi::String>().Utf8Value();
    std::string caCertPem = info[1].As<Napi::String>().Utf8Value();
    
    // Load certificate
    BIO_ptr cert_bio(BIO_new_mem_buf(certPem.data(), certPem.length()));
    X509_ptr cert(PEM_read_bio_X509(cert_bio.get(), nullptr, nullptr, nullptr));
    
    if (!cert) {
        Utils::ThrowOpenSSLError(env, "Failed to load certificate");
        return env.Null();
    }
    
    // Load CA certificate
    BIO_ptr ca_bio(BIO_new_mem_buf(caCertPem.data(), caCertPem.length()));
    X509_ptr ca_cert(PEM_read_bio_X509(ca_bio.get(), nullptr, nullptr, nullptr));
    
    if (!ca_cert) {
        Utils::ThrowOpenSSLError(env, "Failed to load CA certificate");
        return env.Null();
    }
    
    // Create store and add CA
    X509_STORE_ptr store(X509_STORE_new());
    if (!store) {
        Utils::ThrowOpenSSLError(env, "Failed to create certificate store");
        return env.Null();
    }
    
    X509_STORE_add_cert(store.get(), ca_cert.get());
    
    // Create verification context
    X509_STORE_CTX_ptr ctx(X509_STORE_CTX_new());
    if (!ctx) {
        Utils::ThrowOpenSSLError(env, "Failed to create verification context");
        return env.Null();
    }
    
    X509_STORE_CTX_init(ctx.get(), store.get(), cert.get(), nullptr);
    
    int result = X509_verify_cert(ctx.get());
    
    return Napi::Boolean::New(env, result == 1);
}

// Generate self-signed certificate
Napi::Value GenerateSelfSignedCert(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // This is a placeholder - full implementation would be quite extensive
    Napi::Error::New(env, "Not yet implemented")
        .ThrowAsJavaScriptException();
    return env.Null();
}

Napi::Value GetCertificateInfo(const Napi::CallbackInfo& info) {
    return ParseCertificate(info);
}

Napi::Value ExportCertificate(const Napi::CallbackInfo& info) {
    Napi::Env env = info.Env();
    
    // Placeholder
    Napi::Error::New(env, "Not yet implemented")
        .ThrowAsJavaScriptException();
    return env.Null();
}

} // namespace Certificate
