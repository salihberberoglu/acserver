#pragma once

#include "packet/PacketBase.hpp"
#include "packet/PacketRegistry.hpp"
#include "network/Connection.hpp"

#include <string>
#include <vector>

namespace licenseserver {
namespace packet {

// ============================================================================
// Token Request Packet - Client -> License Server (Phase 3)
// ============================================================================
// Client sends license_proof + license_signature and integrity_proof + 
// integrity_signature. Server verifies both RSA signatures to confirm
// the proofs were genuinely issued, then generates a session token.
// ============================================================================

class TokenRequestPacket : public PacketBase {
public:
    DEFINE_PACKET_OPCODE(Opcode::TOKEN_REQUEST)
    
    static constexpr size_t RSA_SIGNATURE_SIZE = 256;  // RSA-2048
    
    std::string license_id;
    std::string license_proof;
    std::vector<uint8_t> license_signature;     // RSA sig of license_proof|expires_at
    uint64_t license_expires_at = 0;            // Bound into license_signature
    bool has_integrity = false;                 // Whether integrity data is present
    std::string integrity_proof;
    std::vector<uint8_t> integrity_signature;   // RSA sig of integrity_proof|issued_at
    uint64_t integrity_issued_at = 0;           // Bound into integrity_signature
    uint64_t timestamp = 0;
    
    void serialize(PacketBuffer& buffer) const override {
        buffer.writeString(license_id);
        buffer.writeString(license_proof);
        buffer.writeBytes(license_signature);
        buffer.write<uint64_t>(license_expires_at);
        buffer.write<bool>(has_integrity);
        if (has_integrity) {
            buffer.writeString(integrity_proof);
            buffer.writeBytes(integrity_signature);
            buffer.write<uint64_t>(integrity_issued_at);
        }
        buffer.write<uint64_t>(timestamp);
    }
    
    void deserialize(PacketBuffer& buffer) override {
        license_id = buffer.readString();
        license_proof = buffer.readString();
        license_signature = buffer.readBytes(RSA_SIGNATURE_SIZE);
        license_expires_at = buffer.read<uint64_t>();
        has_integrity = buffer.read<bool>();
        if (has_integrity) {
            integrity_proof = buffer.readString();
            integrity_signature = buffer.readBytes(RSA_SIGNATURE_SIZE);
            integrity_issued_at = buffer.read<uint64_t>();
        }
        timestamp = buffer.read<uint64_t>();
    }
    
    void process(std::shared_ptr<network::Connection> connection) override;
};

// ============================================================================
// Token Response Packet - License Server -> Client
// ============================================================================
// Returns RSA-signed session token that can be verified by game servers.
// token_data = session_id|license_id|issued_at|expires_at
// token_signature = RSA_SIGN(token_data)
// ============================================================================

class TokenResponsePacket : public PacketBase {
public:
    DEFINE_PACKET_OPCODE(Opcode::TOKEN_RESPONSE)
    
    enum class Result : uint8_t {
        Success = 0,
        InvalidProof = 1,      // RSA signature verification failed
        ReplayAttack = 2,      // Timestamp out of range
        ServerError = 3
    };
    
    static constexpr size_t RSA_SIGNATURE_SIZE = 256;  // RSA-2048
    
    Result result = Result::ServerError;
    std::vector<uint8_t> token_data;            // Serialized token payload
    std::vector<uint8_t> token_signature;        // RSA_SIGN(token_data)
    
    void serialize(PacketBuffer& buffer) const override {
        buffer.write<uint8_t>(static_cast<uint8_t>(result));
        // Write token_data with length prefix
        buffer.write<uint16_t>(static_cast<uint16_t>(token_data.size()));
        buffer.writeBytes(token_data);
        // Write signature (fixed 256 bytes, only if success)
        if (result == Result::Success) {
            buffer.writeBytes(token_signature);
        }
    }
    
    void deserialize(PacketBuffer& buffer) override {
        result = static_cast<Result>(buffer.read<uint8_t>());
        uint16_t data_len = buffer.read<uint16_t>();
        token_data = buffer.readBytes(data_len);
        if (result == Result::Success) {
            token_signature = buffer.readBytes(RSA_SIGNATURE_SIZE);
        }
    }
    
    void process(std::shared_ptr<network::Connection> connection) override {
        // Response packet - no processing needed
    }
    
    bool isSuccess() const { return result == Result::Success; }
};

} // namespace packet
} // namespace licenseserver
