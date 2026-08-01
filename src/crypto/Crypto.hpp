#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <memory>

namespace licenseserver {
namespace crypto {

/**
 * Cryptographic utilities using OpenSSL.
 * - HMAC-SHA256 for license proof verification
 * - RSA-2048 signing for server authentication
 */
class Crypto {
public:
    // Initialize OpenSSL and load RSA private key
    static bool initialize(const std::string& private_key_path);
    
    // Cleanup OpenSSL resources
    static void shutdown();
    
    // Check if initialized
    static bool isInitialized();
    
    /**
     * Compute HMAC-SHA256
     * @param key     HMAC key (license_key / shared secret)
     * @param data    Data to authenticate
     * @return        Hex-encoded HMAC result (64 chars) or empty on error
     */
    static std::string HMAC_SHA256(const std::string& key, const std::string& data);
    
    /**
     * Sign data with RSA-2048 private key (PKCS#1 v1.5 with SHA-256)
     * @param data    Data to sign
     * @return        Raw signature bytes (256 bytes for RSA-2048)
     */
    static std::vector<uint8_t> sign(const std::string& data);
    
    /**
     * Verify RSA-2048 signature (PKCS#1 v1.5 with SHA-256)
     * @param data       Data that was signed
     * @param signature  Signature to verify (256 bytes for RSA-2048)
     * @return           true if signature is valid
     */
    static bool verify(const std::string& data, const std::vector<uint8_t>& signature);
    
    /**
     * Generate cryptographically secure random nonce
     * @param length  Length of nonce in characters
     * @return        Random alphanumeric string
     */
    static std::string generateNonce(size_t length = 32);

private:
    static void* s_PrivateKey;  // EVP_PKEY*
    static bool s_Initialized;
};

} // namespace crypto
} // namespace licenseserver
