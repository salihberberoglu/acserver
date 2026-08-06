#pragma once

#include "packet/PacketBase.hpp"
#include "packet/PacketRegistry.hpp"
#include "network/Connection.hpp"

#include <string>
#include <vector>

namespace licenseserver {
namespace packet {

// ============================================================================
// License Request Packet - Client -> License Server
// ============================================================================
// Single request handles:
//   1. License validation (license_id + exe_hash)
//   2. Integrity check (dir_hash, optional)
//   3. JWT-like token generation
//
// One connection = one request = one response (REST-like, stateless)
// ============================================================================

class LicenseRequestPacket : public PacketBase {
public:
    DEFINE_PACKET_OPCODE(Opcode::LICENSE_REQUEST)
    
    std::string license_id;
    std::string exe_hash;
    std::string dir_hash;              // Optional: empty if integrity check not needed
    uint64_t client_timestamp = 0;
    
    void serialize(PacketBuffer& buffer) const override {
        buffer.writeString(license_id);
        buffer.writeString(exe_hash);
        buffer.writeString(dir_hash);
        buffer.write<uint64_t>(client_timestamp);
    }
    
    void deserialize(PacketBuffer& buffer) override {
        license_id = buffer.readString();
        exe_hash = buffer.readString();
        dir_hash = buffer.readString();
        client_timestamp = buffer.read<uint64_t>();
    }
    
    void process(std::shared_ptr<network::Connection> connection) override;
};

// ============================================================================
// License Response Packet - License Server -> Client
// ============================================================================
// On success, returns a JWT-like signed token that can be verified
// offline by game servers using only the public key.
//
// Token format: [HEADER(3)] [PAYLOAD(variable)] [RSA_SIGNATURE(256)]
// ============================================================================

class LicenseResponsePacket : public PacketBase {
public:
    DEFINE_PACKET_OPCODE(Opcode::LICENSE_RESPONSE)
    
    enum class Result : uint8_t {
        Success = 0,
        InvalidLicense = 1,
        Expired = 2,
        ServerError = 3,
        ReplayAttack = 4,
        HashMismatch = 5,       // dir_hash integrity check failed
    };
    
    Result result = Result::ServerError;
    std::vector<uint8_t> token;        // JWT-like token bytes (only on Success)
    
    void serialize(PacketBuffer& buffer) const override {
        buffer.write<uint8_t>(static_cast<uint8_t>(result));
        if (result == Result::Success) {
            buffer.write<uint16_t>(static_cast<uint16_t>(token.size()));
            buffer.writeBytes(token);
        }
    }
    
    void deserialize(PacketBuffer& buffer) override {
        result = static_cast<Result>(buffer.read<uint8_t>());
        if (result == Result::Success) {
            uint16_t token_len = buffer.read<uint16_t>();
            token = buffer.readBytes(token_len);
        }
    }
    
    void process(std::shared_ptr<network::Connection> /*connection*/) override {
        // Response packet - no server-side processing
    }
    
    bool isSuccess() const { return result == Result::Success; }
};

} // namespace packet
} // namespace licenseserver
