#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include "packet/PacketBuffer.hpp"

namespace licenseserver {
namespace token {

// ============================================================================
// JWT-Like Binary Token Structure
// ============================================================================
// Layout: [HEADER (3 bytes)] [PAYLOAD (variable)] [SIGNATURE (256 bytes)]
//
// HEADER:
//   version   (uint8_t)  - Token format version (currently 1)
//   algorithm (uint8_t)  - Signing algorithm (1 = RSA-SHA256)
//   flags     (uint8_t)  - Token flags (bit 0 = integrity_verified)
//
// PAYLOAD:
//   nonce      (32 bytes)        - Cryptographic random for uniqueness
//   license_id (length-prefixed) - License identifier string
//   issued_at  (uint64_t)        - Unix timestamp of token creation
//   expires_at (uint64_t)        - Unix timestamp of token expiration
//
// SIGNATURE:
//   RSA_SIGN(SHA256(header + payload)) - 256 bytes (RSA-2048)
// ============================================================================

static constexpr uint8_t TOKEN_VERSION = 1;
static constexpr size_t  NONCE_SIZE = 32;
static constexpr size_t  RSA_SIGNATURE_SIZE = 256;  // RSA-2048

enum class TokenAlgorithm : uint8_t {
    RSA_SHA256 = 1
};

enum class TokenFlags : uint8_t {
    None              = 0,
    IntegrityVerified = (1 << 0),  // Integrity check was performed and passed
};

inline TokenFlags operator|(TokenFlags a, TokenFlags b) {
    return static_cast<TokenFlags>(static_cast<uint8_t>(a) | static_cast<uint8_t>(b));
}

inline bool hasFlag(TokenFlags flags, TokenFlags flag) {
    return (static_cast<uint8_t>(flags) & static_cast<uint8_t>(flag)) != 0;
}

struct TokenHeader {
    uint8_t version = TOKEN_VERSION;
    TokenAlgorithm algorithm = TokenAlgorithm::RSA_SHA256;
    TokenFlags flags = TokenFlags::None;
};

struct TokenPayload {
    std::vector<uint8_t> nonce;   // 32 bytes random
    std::string license_id;
    uint64_t issued_at = 0;
    uint64_t expires_at = 0;
};

// Complete parsed token
struct Token {
    TokenHeader header;
    TokenPayload payload;
    std::vector<uint8_t> signature;  // RSA signature (256 bytes)
};

enum class TokenVerifyResult : uint8_t {
    Valid = 0,
    InvalidFormat = 1,      // Token cannot be parsed
    InvalidSignature = 2,   // RSA signature verification failed
    Expired = 3,            // Token has expired
    InvalidVersion = 4,     // Unknown token version
};

class TokenBuilder {
public:
    /**
     * Build a signed JWT-like token
     * @param license_id     License identifier
     * @param validity_secs  Token validity period in seconds
     * @param flags          Token flags (e.g., IntegrityVerified)
     * @return               Complete token as raw bytes (header + payload + signature)
     *                       Empty vector on failure
     */
    static std::vector<uint8_t> build(
        const std::string& license_id,
        int64_t validity_secs,
        TokenFlags flags = TokenFlags::None
    );
    
    /**
     * Verify and parse a JWT-like token
     * Game servers use this to validate tokens offline with the public key.
     * @param token_bytes  Raw token bytes to verify
     * @param out_token    Parsed token output (valid only if result is Valid)
     * @return             Verification result
     */
    static TokenVerifyResult verify(
        const std::vector<uint8_t>& token_bytes,
        Token& out_token
    );
    
    /**
     * Serialize header + payload into signable bytes
     */
    static std::vector<uint8_t> serializeHeaderPayload(
        const TokenHeader& header,
        const TokenPayload& payload
    );
    
    /**
     * Parse token bytes into components without signature verification
     */
    static bool parse(
        const std::vector<uint8_t>& token_bytes,
        Token& out_token
    );
};

} // namespace token
} // namespace licenseserver
