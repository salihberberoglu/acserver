#pragma once

#include "packet/PacketBase.hpp"
#include "packet/PacketRegistry.hpp"
#include "network/Connection.hpp"

#include <string>
#include <vector>

namespace licenseserver {
namespace packet {

// ============================================================================
// Integrity Request Packet - Client -> License Server (Phase 2)
// ============================================================================
// Client sends license_id + dir_hash for integrity verification
// Server validates dir_hash against expected value for this license's server
// ============================================================================

class IntegrityRequestPacket : public PacketBase {
public:
    DEFINE_PACKET_OPCODE(Opcode::INTEGRITY_REQUEST)
    
    std::string license_id;     // License identifier
    uint64_t timestamp = 0;     // Current timestamp (replay protection)
    std::string dir_hash;       // xxHash64 of game files
    
    void serialize(PacketBuffer& buffer) const override {
        buffer.writeString(license_id);
        buffer.write<uint64_t>(timestamp);
        buffer.writeString(dir_hash);
    }
    
    void deserialize(PacketBuffer& buffer) override {
        license_id = buffer.readString();
        timestamp = buffer.read<uint64_t>();
        dir_hash = buffer.readString();
    }
    
    void process(std::shared_ptr<network::Connection> connection) override;
};

// ============================================================================
// Integrity Response Packet - License Server -> Client
// ============================================================================
// On success, returns integrity_proof for Phase 3 token request
// ============================================================================

class IntegrityResponsePacket : public PacketBase {
public:
    DEFINE_PACKET_OPCODE(Opcode::INTEGRITY_RESPONSE)
    
    enum class Result : uint8_t {
        Success = 0,
        InvalidLicense = 1,    // License not found
        HashMismatch = 2,      // dir_hash doesn't match expected
        ReplayAttack = 3,      // Timestamp out of range
        ServerError = 4
    };
    
    static constexpr size_t RSA_SIGNATURE_SIZE = 256;  // RSA-2048
    
    Result result = Result::ServerError;
    uint64_t issued_at = 0;                            // When proof was issued
    std::string integrity_proof;                       // Proof for Phase 3
    std::vector<uint8_t> integrity_signature;           // RSA_SIGN(integrity_proof|issued_at)
    
    void serialize(PacketBuffer& buffer) const override {
        buffer.write<uint8_t>(static_cast<uint8_t>(result));
        buffer.write<uint64_t>(issued_at);
        buffer.writeString(integrity_proof);
        if (result == Result::Success) {
            buffer.writeBytes(integrity_signature);
        }
    }
    
    void deserialize(PacketBuffer& buffer) override {
        result = static_cast<Result>(buffer.read<uint8_t>());
        issued_at = buffer.read<uint64_t>();
        integrity_proof = buffer.readString();
        if (result == Result::Success) {
            integrity_signature = buffer.readBytes(RSA_SIGNATURE_SIZE);
        }
    }
    
    void process(std::shared_ptr<network::Connection> connection) override {
        // Response packet - no processing needed
    }
    
    bool isSuccess() const { return result == Result::Success; }
};

} // namespace packet
} // namespace licenseserver
