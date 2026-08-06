#include "Crypto.hpp"
#include "log/Logger.hpp"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/err.h>

#include <fstream>
#include <sstream>
#include <iomanip>

namespace licenseserver {
namespace crypto {

// Static member initialization
void* Crypto::s_PrivateKey = nullptr;
bool Crypto::s_Initialized = false;

bool Crypto::initialize(const std::string& private_key_path) {
    if (s_Initialized) {
        return true;
    }
    
    // Load private key from PEM file
    FILE* fp = fopen(private_key_path.c_str(), "r");
    if (!fp) {
        LOG_ERROR << "[Crypto] Failed to open private key file: " << private_key_path;
        return false;
    }
    
    EVP_PKEY* pkey = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    
    if (!pkey) {
        LOG_ERROR << "[Crypto] Failed to parse private key: " 
                  << ERR_error_string(ERR_get_error(), nullptr);
        return false;
    }
    
    s_PrivateKey = pkey;
    s_Initialized = true;
    
    LOG_INFO << "[Crypto] Initialized with RSA private key";
    return true;
}

void Crypto::shutdown() {
    if (s_PrivateKey) {
        EVP_PKEY_free(static_cast<EVP_PKEY*>(s_PrivateKey));
        s_PrivateKey = nullptr;
    }
    s_Initialized = false;
}

bool Crypto::isInitialized() {
    return s_Initialized;
}

std::string Crypto::HMAC_SHA256(const std::string& key, const std::string& data) {
    unsigned char result[EVP_MAX_MD_SIZE];
    unsigned int result_len = 0;
    
    HMAC(EVP_sha256(),
         key.data(), static_cast<int>(key.size()),
         reinterpret_cast<const unsigned char*>(data.data()), data.size(),
         result, &result_len);
    
    // Convert to hex string
    std::ostringstream oss;
    for (unsigned int i = 0; i < result_len; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(result[i]);
    }
    return oss.str();
}

std::vector<uint8_t> Crypto::sign(const std::string& data) {
    if (!s_Initialized || !s_PrivateKey) {
        LOG_ERROR << "[Crypto] Cannot sign: not initialized";
        return {};
    }
    
    EVP_PKEY* pkey = static_cast<EVP_PKEY*>(s_PrivateKey);
    
    // Create signing context
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return {};
    }
    
    std::vector<uint8_t> signature;
    
    do {
        if (EVP_DigestSignInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) <= 0) {
            break;
        }
        
        if (EVP_DigestSignUpdate(ctx, data.data(), data.size()) <= 0) {
            break;
        }
        
        // Get signature length
        size_t sig_len = 0;
        if (EVP_DigestSignFinal(ctx, nullptr, &sig_len) <= 0) {
            break;
        }
        
        // Allocate and get signature
        signature.resize(sig_len);
        if (EVP_DigestSignFinal(ctx, signature.data(), &sig_len) <= 0) {
            signature.clear();
            break;
        }
        
        signature.resize(sig_len);
    } while (false);
    
    EVP_MD_CTX_free(ctx);
    
    if (signature.empty()) {
        LOG_ERROR << "[Crypto] Signing failed: " 
                  << ERR_error_string(ERR_get_error(), nullptr);
    }
    
    return signature;
}

bool Crypto::verify(const std::string& data, const std::vector<uint8_t>& signature) {
    if (!s_Initialized || !s_PrivateKey) {
        LOG_ERROR << "[Crypto] Cannot verify: not initialized";
        return false;
    }
    
    EVP_PKEY* pkey = static_cast<EVP_PKEY*>(s_PrivateKey);
    
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) {
        return false;
    }
    
    bool valid = false;
    
    do {
        if (EVP_DigestVerifyInit(ctx, nullptr, EVP_sha256(), nullptr, pkey) <= 0) {
            break;
        }
        
        if (EVP_DigestVerifyUpdate(ctx, data.data(), data.size()) <= 0) {
            break;
        }
        
        int rc = EVP_DigestVerifyFinal(ctx, signature.data(), signature.size());
        valid = (rc == 1);
    } while (false);
    
    EVP_MD_CTX_free(ctx);
    return valid;
}

std::string Crypto::generateNonce(size_t length) {
    static const char charset[] = 
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    
    std::vector<unsigned char> random_bytes(length);
    if (RAND_bytes(random_bytes.data(), static_cast<int>(length)) != 1) {
        // Fallback to less secure random if RAND_bytes fails
        LOG_WARN << "[Crypto] Warning: RAND_bytes failed, using fallback";
        for (size_t i = 0; i < length; ++i) {
            random_bytes[i] = static_cast<unsigned char>(rand());
        }
    }
    
    std::string nonce;
    nonce.reserve(length);
    for (size_t i = 0; i < length; ++i) {
        nonce += charset[random_bytes[i] % (sizeof(charset) - 1)];
    }
    
    return nonce;
}

std::vector<uint8_t> Crypto::generateRandomBytes(size_t length) {
    std::vector<uint8_t> bytes(length);
    if (RAND_bytes(bytes.data(), static_cast<int>(length)) != 1) {
        LOG_WARN << "[Crypto] Warning: RAND_bytes failed for generateRandomBytes";
        for (size_t i = 0; i < length; ++i) {
            bytes[i] = static_cast<uint8_t>(rand());
        }
    }
    return bytes;
}

} // namespace crypto
} // namespace licenseserver
