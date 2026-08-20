#include "packets/License.hpp"
#include "database/Database.hpp"
#include "crypto/Crypto.hpp"
#include "token/TokenBuilder.hpp"
#include "log/Logger.hpp"
#include <chrono>
#include <cmath>
#include <sstream>
#include <iomanip>

namespace licenseserver {
namespace packet {

void registerAllPackets() {
    auto& registry = PacketRegistry::instance();
    registry.registerPacket<LicenseRequestPacket>();
    registry.registerPacket<LicenseResponsePacket>();
}

// ============================================================================
// LicenseRequestPacket::process - Unified license validation + JWT token
// ============================================================================
// Single request handles everything:
//   Phase 1: License lookup + validation
//   Phase 2: Integrity check (if dir_hash provided)
//   Phase 3: JWT-like token generation
//
// One connection = one request = one response (stateless, REST-like)
// ============================================================================
void LicenseRequestPacket::process(std::shared_ptr<network::Connection> connection) {
    
    LicenseResponsePacket response;
    
    std::string remote_ip = connection->getRemoteIP();
    if (remote_ip.empty()) 
    {
        LOG_ERROR << "[LicenseRequest] Failed to get remote IP";
        response.result = static_cast<uint8_t>(LicenseResponsePacket::Result::ServerError);
        connection->send(response);
        return;
    }
    auto& db = database::Database::instance();

    // ================================================================
    // PHASE 1: License Validation
    // ================================================================
    struct LicenseData 
    {
        std::string license_id;
        std::string exe_hash;
        std::string dir_hash;
        bool required_dirhash;
        int64_t expires_in;
        bool found;
    } license;

    db.executeWithConnection([&](database::DatabaseConnection& conn) -> bool {
        std::string query = "SELECT license_id, exe_hash, dir_hash, required_dirhash, "
                           "UNIX_TIMESTAMP(expires_in) as exp_ts "
                           "FROM licenses WHERE license_id = '" + license_id + "'";
        MYSQL_RES* result = conn.query(query);
        if (!result) {
            return false;
        }
        
        MYSQL_ROW row = mysql_fetch_row(result);
        if (row) {
            license.license_id = row[0] ? row[0] : "";
            license.exe_hash = row[1] ? row[1] : "";
            license.dir_hash = row[2] ? row[2] : "";
            license.required_dirhash = row[3] ? std::stoi(row[3]) : 0;
            license.expires_in = row[4] ? std::stoll(row[4]) : 0;
            license.found = true;
        }
        mysql_free_result(result);
        return true;
    });
    
    if (!license.found) {
        LOG_INFO << "[LicenseRequest] License not found: " << license_id;
        response.result = static_cast<uint8_t>(LicenseResponsePacket::Result::InvalidLicense);
        connection->send(response);
        return;
    }

    if (license.exe_hash != exe_hash) {
        LOG_INFO << "[LicenseRequest] Invalid exe_hash for license: " << license_id;
        response.result = static_cast<uint8_t>(LicenseResponsePacket::Result::InvalidLicense);
        connection->send(response);
        return;
    }

    int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    if (now > license.expires_in) {
        LOG_INFO << "[LicenseRequest] License expired: " << license_id;
        response.result = static_cast<uint8_t>(LicenseResponsePacket::Result::Expired);
        connection->send(response);
        return;
    }
    
    // Timestamp Window Check (30 seconds window for replay protection)
    constexpr int64_t TIMESTAMP_WINDOW = 30;
    int64_t time_diff = std::abs(now - static_cast<int64_t>(client_timestamp));
    
    if (time_diff > TIMESTAMP_WINDOW) {
        LOG_INFO << "[LicenseRequest] Timestamp out of range (diff=" << time_diff << "s): " 
                 << license_id;
        response.result = static_cast<uint8_t>(LicenseResponsePacket::Result::ReplayAttack);
        connection->send(response);
        return;
    }
    
    LOG_INFO << "[LicenseRequest] License validated: " << license_id 
             << " from IP: " << remote_ip;
    
    // ================================================================
    // PHASE 2: Integrity Check (if required and dir_hash provided)
    // ================================================================
    token::TokenFlags token_flags = token::TokenFlags::None;
    
    if (license.required_dirhash) {
        if (dir_hash.empty()) {
            LOG_INFO << "[LicenseRequest] Integrity required but dir_hash not provided: " 
                     << license_id;
            response.result = static_cast<uint8_t>(LicenseResponsePacket::Result::RequireDirHash);
            connection->send(response);
            return;
        }
        
        if (license.dir_hash != dir_hash) {
            LOG_INFO << "[LicenseRequest] Hash mismatch for license: " << license_id;
            LOG_INFO << "[LicenseRequest]   Expected: " << license.dir_hash;
            LOG_INFO << "[LicenseRequest]   Received: " << dir_hash;
            response.result = static_cast<uint8_t>(LicenseResponsePacket::Result::HashMismatch);
            connection->send(response);
            return;
        }
        
        LOG_INFO << "[LicenseRequest] Integrity check passed for: " << license_id;
        token_flags = token_flags | token::TokenFlags::IntegrityVerified;
    }
    
    // ================================================================
    // PHASE 3: JWT-Like Token Generation
    // ================================================================
    constexpr int64_t TOKEN_VALIDITY = 3600;  // 1 hour
    
    std::vector<uint8_t> token_bytes = token::TokenBuilder::build(
        license_id, 
        TOKEN_VALIDITY, 
        token_flags
    );
    
    if (token_bytes.empty()) {
        LOG_ERROR << "[LicenseRequest] Token generation failed for: " << license_id;
        response.result = static_cast<uint8_t>(LicenseResponsePacket::Result::ServerError);
        connection->send(response);
        return;
    }
    
    // ================================================================
    // SUCCESS - Send JWT token
    // ================================================================
    response.result = static_cast<uint8_t>(LicenseResponsePacket::Result::Success);
    response.token = std::move(token_bytes);
    
    LOG_INFO << "[LicenseRequest] SUCCESS for license: " << license_id 
             << " from IP: " << remote_ip;
    LOG_INFO << "[LicenseRequest]   token_size: " << response.token.size() << " bytes";
    LOG_INFO << "[LicenseRequest]   integrity_verified: " 
             << token::hasFlag(token_flags, token::TokenFlags::IntegrityVerified);
    
    connection->send(response);
}

} // namespace packet
} // namespace licenseserver
