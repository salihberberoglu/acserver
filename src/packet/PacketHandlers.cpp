#include "packets/License.hpp"
#include "packets/Integrity.hpp"
#include "packets/Token.hpp"
#include "database/Database.hpp"
#include "crypto/Crypto.hpp"
#include "log/Logger.hpp"
#include <chrono>
#include <cmath>
#include <sstream>
#include <iomanip>

namespace licenseserver {
namespace packet {

const std::string SECRET_KEY = "xrrdUws9rYILVtwkcHBAaroAh39IsWDW";

void registerAllPackets() {
    auto& registry = PacketRegistry::instance();
    registry.registerPacket<LicenseRequestPacket>();
    registry.registerPacket<LicenseResponsePacket>();
    registry.registerPacket<IntegrityRequestPacket>();
    registry.registerPacket<IntegrityResponsePacket>();
    registry.registerPacket<TokenRequestPacket>();
    registry.registerPacket<TokenResponsePacket>();
}



// ============================================================================
// LicenseRequestPacket::process - HMAC-based license verification
// ============================================================================
// Implements the 2-phase validation:
//   Phase 1: O(1) license lookup by license_id
//   Phase 2: Timestamp window check (replay protection)
// On success: Returns HMAC proof + RSA signature of proof
void LicenseRequestPacket::process(std::shared_ptr<network::Connection> connection) {
    
    LicenseResponsePacket response;
    
    std::string remote_ip = connection->getRemoteIP();
    if (remote_ip.empty()) 
    {
        LOG_ERROR << "[LicenseRequest] Failed to get remote IP";
        response.result = LicenseResponsePacket::Result::ServerError;
        connection->send(response);
        return;
    }
    auto& db = database::Database::instance();

    struct LicenseData 
    {
        std::string license_id;
        std::string exe_hash;
        bool required_dirhash = false;
        int64_t expires_in = 0;
        bool found = false;
    } license;
    // PHASE 1: O(1) license lookup by license_id
    db.executeWithConnection([&](database::DatabaseConnection& conn) -> bool {
        std::string query = "SELECT license_id, exe_hash, required_dirhash, "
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
            license.required_dirhash = row[2] ? std::stoi(row[2]) : 0;
            license.expires_in = row[3] ? std::stoll(row[3]) : 0;
            license.found = true;
        }
        mysql_free_result(result);
        return true;
    });
    
    if (!license.found) {
        LOG_INFO << "[LicenseRequest] License not found: " << license_id;
        response.result = LicenseResponsePacket::Result::InvalidLicense;
        connection->send(response);
        return;
    }

    if (license.exe_hash != exe_hash) {
        LOG_INFO << "[LicenseRequest] Invalid exe_hash for license: " << license_id;
        response.result = LicenseResponsePacket::Result::InvalidLicense;
        connection->send(response);
        return;
    }

    int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    if (now > license.expires_in) {
        LOG_INFO << "[LicenseRequest] License expired: " << license_id;
        response.result = LicenseResponsePacket::Result::Expired;
        connection->send(response);
        return;
    }
    
    // PHASE 2: Timestamp Window Check (30 seconds window for replay protection)
    constexpr int64_t TIMESTAMP_WINDOW = 30;  // 30 seconds
    int64_t time_diff = std::abs(now - static_cast<int64_t>(client_timestamp));
    
    if (time_diff > TIMESTAMP_WINDOW) {
        LOG_INFO << "[LicenseRequest] Timestamp out of range (diff=" << time_diff << "s): " 
                 << license_id;
        response.result = LicenseResponsePacket::Result::ReplayAttack;
        connection->send(response);
        return;
    }
    
    // ================================================================
    // VALIDATION SUCCESS - Build response
    // ================================================================
    constexpr int64_t LICENSE_PERIOD = 600;
    response.result = LicenseResponsePacket::Result::Success;
    response.is_required_dirhash = license.required_dirhash;
    response.issued_at = static_cast<uint64_t>(now);
    response.expires_at = static_cast<uint64_t>(now) + LICENSE_PERIOD;

    // Generate license_proof: HMAC of key fields
    std::string payload =
        std::to_string(static_cast<int>(response.result)) +
        license_id +
        license.exe_hash +
        std::to_string(license.required_dirhash) +
        std::to_string(response.issued_at) +
        std::to_string(response.expires_at);
    response.license_proof = crypto::Crypto::HMAC_SHA256(SECRET_KEY, payload);
    
    // RSA sign: license_proof|expires_at (binds expiration to signature)
    std::string sign_payload = response.license_proof + "|" + std::to_string(response.expires_at);
    response.license_signature = crypto::Crypto::sign(sign_payload);
    
    if (response.license_signature.empty()) {
        LOG_ERROR << "[LicenseRequest] ERROR: RSA signing failed";
        response.result = LicenseResponsePacket::Result::ServerError;
        connection->send(response);
        return;
    }
    
    LOG_INFO << "[LicenseRequest] SUCCESS for license: " << license_id 
             << " from IP: " << remote_ip;
    LOG_INFO << "[LicenseRequest]   issued_at: " << response.issued_at;
    LOG_INFO << "[LicenseRequest]   expires_at: " << response.expires_at;
    LOG_INFO << "[LicenseRequest]   is_required_dirhash: " << response.is_required_dirhash;
    LOG_INFO << "[LicenseRequest]   license_proof: " << response.license_proof;
    LOG_INFO << "[LicenseRequest]   license_signature: " << response.license_signature.size() << " bytes";
    connection->send(response);
}

// ============================================================================
// IntegrityRequestPacket::process - File integrity verification (Phase 2)
// ============================================================================
// Validates dir_hash against expected value for this license's server
void IntegrityRequestPacket::process(std::shared_ptr<network::Connection> connection) {
    LOG_INFO << "[IntegrityRequest] Processing request from " << connection->getRemoteIP() 
             << " for license_id: " << license_id;
    
    IntegrityResponsePacket response;
    
    auto& db = database::Database::instance();
    
    // Get expected dir_hash for this license
    struct LicenseData {
        std::string dir_hash;
        bool found = false;
    } license;
    
    db.executeWithConnection([&](database::DatabaseConnection& conn) -> bool {
        std::string query = "SELECT dir_hash FROM licenses WHERE license_id = '" + license_id + "'";
        MYSQL_RES* result = conn.query(query);
        if (!result) {
            return false;
        }
        
        MYSQL_ROW row = mysql_fetch_row(result);
        if (row) {
            license.dir_hash = row[0] ? row[0] : "";
            license.found = true;
        }
        mysql_free_result(result);
        return true;
    });
    
    if (!license.found) {
        LOG_INFO << "[IntegrityRequest] License not found: " << license_id;
        response.result = IntegrityResponsePacket::Result::InvalidLicense;
        connection->send(response);
        return;
    }
    
    // Timestamp validation (30 seconds window)
    int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    constexpr int64_t TIMESTAMP_WINDOW = 30;
    int64_t time_diff = std::abs(now - static_cast<int64_t>(timestamp));
    
    if (time_diff > TIMESTAMP_WINDOW) {
        LOG_INFO << "[IntegrityRequest] Timestamp out of range (diff=" << time_diff << "s): " 
                 << license_id;
        response.result = IntegrityResponsePacket::Result::ReplayAttack;
        connection->send(response);
        return;
    }
    
    // Compare dir_hash
    if (license.dir_hash != dir_hash) {
        LOG_INFO << "[IntegrityRequest] Hash mismatch for license: " << license_id;
        LOG_INFO << "[IntegrityRequest]   Expected: " << license.dir_hash;
        LOG_INFO << "[IntegrityRequest]   Received: " << dir_hash;
        response.result = IntegrityResponsePacket::Result::HashMismatch;
        connection->send(response);
        return;
    }
    
    // ================================================================
    // VALIDATION SUCCESS - Generate integrity_proof + RSA signature
    // ================================================================
    constexpr int64_t INTEGRITY_VALIDITY = 120;  // 2 minutes
    uint64_t issued_at = static_cast<uint64_t>(now);
    
    std::string payload = license_id + dir_hash + std::to_string(now);
    response.result = IntegrityResponsePacket::Result::Success;
    response.issued_at = issued_at;
    response.integrity_proof = crypto::Crypto::HMAC_SHA256(SECRET_KEY, payload);
    
    // RSA sign: integrity_proof|issued_at (binds timestamp to signature)
    std::string sign_payload = response.integrity_proof + "|" + std::to_string(issued_at);
    response.integrity_signature = crypto::Crypto::sign(sign_payload);
    
    if (response.integrity_signature.empty()) {
        LOG_ERROR << "[IntegrityRequest] ERROR: RSA signing failed";
        response.result = IntegrityResponsePacket::Result::ServerError;
        connection->send(response);
        return;
    }
    
    LOG_INFO << "[IntegrityRequest] SUCCESS for license: " << license_id;
    LOG_INFO << "[IntegrityRequest]   dir_hash: " << dir_hash;
    LOG_INFO << "[IntegrityRequest]   integrity_proof: " << response.integrity_proof;
    LOG_INFO << "[IntegrityRequest]   integrity_signature: " << response.integrity_signature.size() << " bytes";
    
    connection->send(response);
}

// ============================================================================
// TokenRequestPacket::process - Token generation (Phase 3)
// ============================================================================
// Verifies RSA signatures on license_proof and integrity_proof, then
// generates an RSA-signed session token.
void TokenRequestPacket::process(std::shared_ptr<network::Connection> connection) {
    LOG_INFO << "[TokenRequest] Processing request from " << connection->getRemoteIP()
             << " for license_id: " << license_id;
    
    TokenResponsePacket response;
    
    // STEP 1: Verify RSA signature on license_proof|license_expires_at
    std::string license_sign_payload = license_proof + "|" + std::to_string(license_expires_at);
    if (!crypto::Crypto::verify(license_sign_payload, license_signature)) {
        LOG_INFO << "[TokenRequest] REJECTED: Invalid license_proof signature for: " 
                 << license_id;
        response.result = TokenResponsePacket::Result::InvalidProof;
        connection->send(response);
        return;
    }
    LOG_INFO << "[TokenRequest] license_proof RSA signature verified OK";
    
    // STEP 1b: Check license_expires_at hasn't passed
    int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    if (now > static_cast<int64_t>(license_expires_at)) {
        LOG_INFO << "[TokenRequest] REJECTED: License proof expired for: " 
                 << license_id;
        response.result = TokenResponsePacket::Result::InvalidProof;
        connection->send(response);
        return;
    }
    LOG_INFO << "[TokenRequest] license_expires_at check passed (" << license_expires_at << " > " << now << ")";
    
    // STEP 2: Verify RSA signature on integrity_proof|integrity_issued_at (only if integrity was performed)
    if (has_integrity) {
        std::string integrity_sign_payload = integrity_proof + "|" + std::to_string(integrity_issued_at);
        if (!crypto::Crypto::verify(integrity_sign_payload, integrity_signature)) {
            LOG_INFO << "[TokenRequest] REJECTED: Invalid integrity_proof signature for: " 
                     << license_id;
            response.result = TokenResponsePacket::Result::InvalidProof;
            connection->send(response);
            return;
        }
        LOG_INFO << "[TokenRequest] integrity_proof RSA signature verified OK";
        
        // STEP 2b: Check integrity_issued_at is within acceptable window (2 minutes)
        constexpr int64_t INTEGRITY_PROOF_WINDOW = 120;  // 2 minutes
        if (now - static_cast<int64_t>(integrity_issued_at) > INTEGRITY_PROOF_WINDOW) {
            LOG_INFO << "[TokenRequest] REJECTED: Integrity proof expired for: " 
                     << license_id;
            response.result = TokenResponsePacket::Result::InvalidProof;
            connection->send(response);
            return;
        }
        LOG_INFO << "[TokenRequest] integrity_issued_at check passed";
    } else {
        LOG_INFO << "[TokenRequest] Integrity not required, skipping integrity verification";
    }
    
    // STEP 3: Timestamp validation (30 seconds window)
    constexpr int64_t TIMESTAMP_WINDOW = 30;
    int64_t time_diff = std::abs(now - static_cast<int64_t>(timestamp));
    
    if (time_diff > TIMESTAMP_WINDOW) {
        LOG_INFO << "[TokenRequest] Timestamp out of range (diff=" << time_diff << "s): " 
                 << license_id;
        response.result = TokenResponsePacket::Result::ReplayAttack;
        connection->send(response);
        return;
    }
    
    // ================================================================
    // ALL VERIFICATIONS PASSED - Generate session token
    // ================================================================
    
    // Generate unique session_id
    std::string session_id = crypto::Crypto::generateNonce(32);
    
    // Token validity period (1 hour)
    constexpr int64_t TOKEN_VALIDITY = 3600;
    uint64_t issued_at = static_cast<uint64_t>(now);
    uint64_t expires_at = issued_at + TOKEN_VALIDITY;
    
    // Build token payload as binary data
    // Format: session_id(32) | license_id(len-prefixed) | issued_at(8) | expires_at(8)
    PacketBuffer tokenBuffer;
    tokenBuffer.writeString(session_id);
    tokenBuffer.writeString(license_id);
    tokenBuffer.write<uint64_t>(issued_at);
    tokenBuffer.write<uint64_t>(expires_at);
    
    response.token_data = tokenBuffer.buffer();
    
    // Convert token_data to string for signing
    std::string token_str(response.token_data.begin(), response.token_data.end());
    response.token_signature = crypto::Crypto::sign(token_str);
    
    if (response.token_signature.empty()) {
        LOG_ERROR << "[TokenRequest] ERROR: RSA signing of token failed";
        response.result = TokenResponsePacket::Result::ServerError;
        connection->send(response);
        return;
    }
    
    response.result = TokenResponsePacket::Result::Success;
    
    LOG_INFO << "[TokenRequest] SUCCESS for license: " << license_id;
    LOG_INFO << "[TokenRequest]   session_id: " << session_id;
    LOG_INFO << "[TokenRequest]   issued_at: " << issued_at;
    LOG_INFO << "[TokenRequest]   expires_at: " << expires_at;
    LOG_INFO << "[TokenRequest]   token_data: " << response.token_data.size() << " bytes";
    LOG_INFO << "[TokenRequest]   token_signature: " << response.token_signature.size() << " bytes";
    
    connection->send(response);
}

} // namespace packet
} // namespace licenseserver
