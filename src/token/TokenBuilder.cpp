#include "TokenBuilder.hpp"
#include "crypto/Crypto.hpp"
#include "log/Logger.hpp"

#include <chrono>

namespace licenseserver {
namespace token {

std::vector<uint8_t> TokenBuilder::serializeHeaderPayload(
    const TokenHeader& header,
    const TokenPayload& payload
) {
    packet::PacketBuffer buffer;
    
    // Header (3 bytes)
    buffer.write<uint8_t>(header.version);
    buffer.write<uint8_t>(static_cast<uint8_t>(header.algorithm));
    buffer.write<uint8_t>(static_cast<uint8_t>(header.flags));
    
    // Payload
    buffer.writeBytes(payload.nonce);                    // 32 bytes (fixed)
    buffer.writeString(payload.license_id);              // length-prefixed string
    buffer.write<uint64_t>(payload.issued_at);           // 8 bytes
    buffer.write<uint64_t>(payload.expires_at);          // 8 bytes
    
    return buffer.buffer();
}

std::vector<uint8_t> TokenBuilder::build(
    const std::string& license_id,
    int64_t validity_secs,
    TokenFlags flags
) {
    // Generate timestamp
    int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    // Build header
    TokenHeader header;
    header.version = TOKEN_VERSION;
    header.algorithm = TokenAlgorithm::RSA_SHA256;
    header.flags = flags;
    
    // Build payload
    TokenPayload payload;
    payload.nonce = []{
        std::string nonce_str = crypto::Crypto::generateNonce(NONCE_SIZE);
        return std::vector<uint8_t>(nonce_str.begin(), nonce_str.end());
    }();
    payload.license_id = license_id;
    payload.issued_at = static_cast<uint64_t>(now);
    payload.expires_at = static_cast<uint64_t>(now + validity_secs);
    
    // Serialize header + payload
    std::vector<uint8_t> header_payload = serializeHeaderPayload(header, payload);
    
    // Sign with RSA
    std::string sign_data(header_payload.begin(), header_payload.end());
    std::vector<uint8_t> signature = crypto::Crypto::sign(sign_data);
    
    if (signature.empty()) {
        LOG_ERROR << "[TokenBuilder] RSA signing failed";
        return {};
    }
    
    // Combine: header_payload + signature
    std::vector<uint8_t> token;
    token.reserve(header_payload.size() + signature.size());
    token.insert(token.end(), header_payload.begin(), header_payload.end());
    token.insert(token.end(), signature.begin(), signature.end());
    
    LOG_INFO << "[TokenBuilder] Token built: " << token.size() << " bytes"
             << " (payload=" << header_payload.size() 
             << ", sig=" << signature.size() << ")"
             << " license_id=" << license_id
             << " expires_at=" << payload.expires_at;
    
    return token;
}

bool TokenBuilder::parse(
    const std::vector<uint8_t>& token_bytes,
    Token& out_token
) {
    // Minimum size: header(3) + nonce(32) + license_id_len(2) + min_string(0) 
    //             + issued_at(8) + expires_at(8) + signature(256) = 309 bytes minimum
    static constexpr size_t MIN_TOKEN_SIZE = 3 + NONCE_SIZE + 2 + 8 + 8 + RSA_SIGNATURE_SIZE;
    
    if (token_bytes.size() < MIN_TOKEN_SIZE) {
        return false;
    }
    
    // The signature is always the last RSA_SIGNATURE_SIZE bytes
    size_t header_payload_size = token_bytes.size() - RSA_SIGNATURE_SIZE;
    
    try {
        // Parse header + payload
        packet::PacketBuffer buffer(
            token_bytes.data(), 
            header_payload_size
        );
        
        // Header
        out_token.header.version = buffer.read<uint8_t>();
        out_token.header.algorithm = static_cast<TokenAlgorithm>(buffer.read<uint8_t>());
        out_token.header.flags = static_cast<TokenFlags>(buffer.read<uint8_t>());
        
        // Payload
        out_token.payload.nonce = buffer.readBytes(NONCE_SIZE);
        out_token.payload.license_id = buffer.readString();
        out_token.payload.issued_at = buffer.read<uint64_t>();
        out_token.payload.expires_at = buffer.read<uint64_t>();
        
        // Signature (last 256 bytes)
        out_token.signature.assign(
            token_bytes.begin() + header_payload_size,
            token_bytes.end()
        );
        
        return true;
    } catch (...) {
        return false;
    }
}

TokenVerifyResult TokenBuilder::verify(
    const std::vector<uint8_t>& token_bytes,
    Token& out_token
) {
    // Parse
    if (!parse(token_bytes, out_token)) {
        return TokenVerifyResult::InvalidFormat;
    }
    
    // Version check
    if (out_token.header.version != TOKEN_VERSION) {
        return TokenVerifyResult::InvalidVersion;
    }
    
    // Extract header+payload portion for signature verification
    size_t header_payload_size = token_bytes.size() - RSA_SIGNATURE_SIZE;
    std::string sign_data(
        token_bytes.begin(), 
        token_bytes.begin() + header_payload_size
    );
    
    // Verify RSA signature
    if (!crypto::Crypto::verify(sign_data, out_token.signature)) {
        return TokenVerifyResult::InvalidSignature;
    }
    
    // Check expiration
    int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    if (now > static_cast<int64_t>(out_token.payload.expires_at)) {
        return TokenVerifyResult::Expired;
    }
    
    return TokenVerifyResult::Valid;
}

} // namespace token
} // namespace licenseserver
