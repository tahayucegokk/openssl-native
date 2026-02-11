#ifndef COMMON_H
#define COMMON_H

#include <napi.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <string>
#include <vector>
#include <memory>

// Security constants
#define MAX_BUFFER_SIZE (100 * 1024 * 1024)  // 100MB max buffer
#define MIN_KEY_SIZE 16
#define MAX_KEY_SIZE 8192

// Smart pointers for automatic cleanup
struct EVP_CIPHER_CTX_Deleter {
    void operator()(EVP_CIPHER_CTX* ctx) const {
        if (ctx) EVP_CIPHER_CTX_free(ctx);
    }
};

struct EVP_MD_CTX_Deleter {
    void operator()(EVP_MD_CTX* ctx) const {
        if (ctx) EVP_MD_CTX_free(ctx);
    }
};

struct EVP_PKEY_Deleter {
    void operator()(EVP_PKEY* pkey) const {
        if (pkey) EVP_PKEY_free(pkey);
    }
};

struct EVP_PKEY_CTX_Deleter {
    void operator()(EVP_PKEY_CTX* ctx) const {
        if (ctx) EVP_PKEY_CTX_free(ctx);
    }
};

struct BIO_Deleter {
    void operator()(BIO* bio) const {
        if (bio) BIO_free(bio);
    }
};

struct X509_Deleter {
    void operator()(X509* x509) const {
        if (x509) X509_free(x509);
    }
};

struct X509_STORE_Deleter {
    void operator()(X509_STORE* store) const {
        if (store) X509_STORE_free(store);
    }
};

struct X509_STORE_CTX_Deleter {
    void operator()(X509_STORE_CTX* ctx) const {
        if (ctx) X509_STORE_CTX_free(ctx);
    }
};

// Type aliases for smart pointers
using EVP_CIPHER_CTX_ptr = std::unique_ptr<EVP_CIPHER_CTX, EVP_CIPHER_CTX_Deleter>;
using EVP_MD_CTX_ptr = std::unique_ptr<EVP_MD_CTX, EVP_MD_CTX_Deleter>;
using EVP_PKEY_ptr = std::unique_ptr<EVP_PKEY, EVP_PKEY_Deleter>;
using EVP_PKEY_CTX_ptr = std::unique_ptr<EVP_PKEY_CTX, EVP_PKEY_CTX_Deleter>;
using BIO_ptr = std::unique_ptr<BIO, BIO_Deleter>;
using X509_ptr = std::unique_ptr<X509, X509_Deleter>;
using X509_STORE_ptr = std::unique_ptr<X509_STORE, X509_STORE_Deleter>;
using X509_STORE_CTX_ptr = std::unique_ptr<X509_STORE_CTX, X509_STORE_CTX_Deleter>;

#endif // COMMON_H
