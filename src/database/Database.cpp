#include "Database.hpp"
#include "log/Logger.hpp"
#include <chrono>

namespace licenseserver {
namespace database {

// DatabaseConnection implementation
DatabaseConnection::DatabaseConnection() {
    mysql_ = mysql_init(nullptr);
}

DatabaseConnection::~DatabaseConnection() {
    disconnect();
    if (mysql_) {
        mysql_close(mysql_);
        mysql_ = nullptr;
    }
}

bool DatabaseConnection::connect(const DatabaseConfig& config) {
    if (!mysql_) {
        mysql_ = mysql_init(nullptr);
        if (!mysql_) {
            return false;
        }
    }
    
    // Set connection timeout
    unsigned int timeout = 10;
    mysql_options(mysql_, MYSQL_OPT_CONNECT_TIMEOUT, &timeout);
    
    // Enable auto-reconnect
    bool reconnect = true;
    mysql_options(mysql_, MYSQL_OPT_RECONNECT, &reconnect);
    
    // Connect
    if (!mysql_real_connect(mysql_,
                           config.host.c_str(),
                           config.user.c_str(),
                           config.password.c_str(),
                           config.database.c_str(),
                           config.port,
                           nullptr,
                           0)) {
        LOG_ERROR << "[Database] Connection failed: " << mysql_error(mysql_);
        return false;
    }
    
    // Set UTF8
    mysql_set_character_set(mysql_, "utf8mb4");
    
    connected_ = true;
    return true;
}

void DatabaseConnection::disconnect() {
    connected_ = false;
}

bool DatabaseConnection::execute(const std::string& query) {
    if (!connected_ || !mysql_) {
        return false;
    }
    
    if (mysql_query(mysql_, query.c_str()) != 0) {
        LOG_ERROR << "[Database] Query error: " << mysql_error(mysql_);
        return false;
    }
    
    return true;
}

MYSQL_RES* DatabaseConnection::query(const std::string& query_str) {
    if (!connected_ || !mysql_) {
        return nullptr;
    }
    
    if (mysql_query(mysql_, query_str.c_str()) != 0) {
        LOG_ERROR << "[Database] Query error: " << mysql_error(mysql_);
        return nullptr;
    }
    
    return mysql_store_result(mysql_);
}

const char* DatabaseConnection::getLastError() const {
    return mysql_ ? mysql_error(mysql_) : "MySQL not initialized";
}

// Database implementation
Database& Database::instance() {
    static Database instance;
    return instance;
}

bool Database::initialize(const DatabaseConfig& config) {
    if (initialized_) {
        return true;
    }
    
    config_ = config;
    
    LOG_INFO << "[Database] Initializing connection pool (size: " 
             << config.pool_size << ")...";
    
    // Create connection pool
    for (uint32_t i = 0; i < config.pool_size; ++i) {
        auto conn = std::make_shared<DatabaseConnection>();
        if (!conn->connect(config)) {
            LOG_ERROR << "[Database] Failed to create connection " << (i + 1);
            shutdown();
            return false;
        }
        pool_.push(conn);
    }
    
    initialized_ = true;
    LOG_INFO << "[Database] Connection pool initialized successfully";
    return true;
}

void Database::shutdown() {
    std::lock_guard<std::mutex> lock(pool_mutex_);
    
    while (!pool_.empty()) {
        pool_.pop();
    }
    
    initialized_ = false;
    LOG_INFO << "[Database] Shutdown complete";
}

std::shared_ptr<DatabaseConnection> Database::getConnection() {
    std::unique_lock<std::mutex> lock(pool_mutex_);
    
    // Wait until a connection is available (with timeout)
    auto timeout = std::chrono::seconds(30);
    if (!pool_cv_.wait_for(lock, timeout, [this] { return !pool_.empty(); })) {
        LOG_ERROR << "[Database] Timeout waiting for connection";
        return nullptr;
    }
    
    auto conn = pool_.front();
    pool_.pop();
    
    // Verify connection is still valid 
    if (!conn->isConnected()) {
        // Try to reconnect
        if (!conn->connect(config_)) {
            LOG_ERROR << "[Database] Failed to reconnect";
            return nullptr;
        }
    }
    
    return conn;
}

void Database::releaseConnection(std::shared_ptr<DatabaseConnection> conn) {
    if (!conn) return;
    
    {
        std::lock_guard<std::mutex> lock(pool_mutex_);
        pool_.push(conn);
    }
    pool_cv_.notify_one();
}

} // namespace database
} // namespace licenseserver
