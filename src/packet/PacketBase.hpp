#pragma once

#include <cstdint>
#include <memory>
#include "PacketBuffer.hpp"

namespace licenseserver {

// Forward declarations
namespace network {
    class Connection;
}

namespace packet {

// Packet opcodes - add new opcodes here for modular expansion
enum class Opcode : uint16_t {
    // Client-LicenseServer packets (0x0100 - 0x01FF) - HMAC-based auth (MUST MATCH CLIENT)
    LICENSE_REQUEST         = 0x0100,  // Client -> LicenseServer
    LICENSE_RESPONSE        = 0x0101,  // LicenseServer -> Client
    
    // Integrity packets (0x0200 - 0x02FF)
    INTEGRITY_REQUEST       = 0x0200,  // Client -> LicenseServer
    INTEGRITY_RESPONSE      = 0x0201,  // LicenseServer -> Client
    
    // Token packets (0x0300 - 0x03FF)
    TOKEN_REQUEST           = 0x0300,
    TOKEN_RESPONSE          = 0x0301,
    
    // Game Server specific (0x0400 - 0x04FF)
    SERVER_REGISTER     = 0x0400,
    SERVER_STATUS       = 0x0401,
    CLIENT_VALIDATE_REQ = 0x0402,
    CLIENT_VALIDATE_RES = 0x0403,

    MAX_OPCODE          = 0xFFFF
};

// Packet header structure
struct PacketHeader {
    uint16_t opcode;
    uint16_t size;  // Size of payload (excluding header)
    
    static constexpr size_t HEADER_SIZE = 4;
};

class PacketBase {
public:
    virtual ~PacketBase() = default;
    virtual Opcode getOpcode() const = 0;
    virtual void serialize(PacketBuffer& buffer) const = 0;
    virtual void deserialize(PacketBuffer& buffer) = 0;
    virtual void process(std::shared_ptr<network::Connection> connection) = 0;
    PacketBuffer buildPacket() const {
        PacketBuffer payload;
        serialize(payload);
        PacketBuffer packet;
        packet.write<uint16_t>(static_cast<uint16_t>(getOpcode()));
        packet.write<uint16_t>(static_cast<uint16_t>(payload.size()));
        packet.writeBytes(payload.buffer());
        return packet;
    }
};

#define DEFINE_PACKET_OPCODE(opcode_value) \
    Opcode getOpcode() const override { return opcode_value; }

} // namespace packet
} // namespace licenseserver
