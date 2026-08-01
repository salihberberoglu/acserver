#pragma once

#include "packet/PacketBase.hpp"
#include "packet/PacketRegistry.hpp"
#include "network/Connection.hpp"

#include <string>
#include <vector>

namespace licenseserver {
namespace packet {

// ============================================================================
// License Request Packet - Client -> License Server (via Game Server relay)
// ============================================================================
// Server validates by:
//   1. Looking up license_key from database using license_id
//   2. Checking timestamp is within acceptable range (replay protection)
// ============================================================================

class LicenseRequestPacket : public PacketBase {
public:
    DEFINE_PACKET_OPCODE(Opcode::LICENSE_REQUEST)
    
    std::string license_id;
    std::string exe_hash;
    uint64_t client_timestamp;
    
    void serialize(PacketBuffer& buffer) const override {
        buffer.writeString(license_id);
        buffer.writeString(exe_hash);
        buffer.write<uint64_t>(client_timestamp);
    }
    
    void deserialize(PacketBuffer& buffer) override {
        license_id = buffer.readString();
        exe_hash = buffer.readString();
        client_timestamp = buffer.read<uint64_t>();
    }
    
    void process(std::shared_ptr<network::Connection> connection) override;
};

// ============================================================================
// License Response Packet - License Server -> Client
// ============================================================================
// Server authenticates itself with RSA signature on license_proof.
// Client verifies signature using embedded public key.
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
    };
    
    static constexpr size_t RSA_SIGNATURE_SIZE = 256;  // RSA-2048
    
    Result result = Result::ServerError;
    bool is_required_dirhash = false;
    uint64_t issued_at = 0;
    uint64_t expires_at = 0;
    std::string license_proof;
    std::vector<uint8_t> license_signature;  // RSA_SIGN(license_proof)
    
    void serialize(PacketBuffer& buffer) const override {
        buffer.write<uint8_t>(static_cast<uint8_t>(result));
        buffer.write<bool>(is_required_dirhash);
        buffer.write<uint64_t>(issued_at);
        buffer.write<uint64_t>(expires_at);
        buffer.writeString(license_proof);
        if (result == Result::Success) {
            buffer.writeBytes(license_signature);
        }
    }
    
    void deserialize(PacketBuffer& buffer) override {
        result = static_cast<Result>(buffer.read<uint8_t>());
        is_required_dirhash = buffer.read<bool>();
        issued_at = buffer.read<uint64_t>();
        expires_at = buffer.read<uint64_t>();
        license_proof = buffer.readString();
        if (result == Result::Success) {
            license_signature = buffer.readBytes(RSA_SIGNATURE_SIZE);
        }
    }
    
    void process(std::shared_ptr<network::Connection> connection) override {
    }
    
    bool isSuccess() const { return result == Result::Success; }
};

} // namespace packet
} // namespace licenseserver
