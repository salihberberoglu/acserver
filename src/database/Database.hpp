#pragma once

#include <string>
#include <memory>
#include <mutex>
#include <condition_variable>
#include <queue>
#include <functional>
#include <stdexcept>
#include <mysql.h>

namespace licenseserver {
namespace database {

struct DatabaseConfig {
    std::string host;
    uint16_t port;
    std::string user;
    std::string password;
       std::string database;
    uint32_t pool_size;
};

class DatabaseConnection {
public:
    DatabaseConnection();
    ~DatabaseConnection();
    
    bool connect(const DatabaseConfig& config);
    void disconnect();
    bool isConnected() const { return connected_; }
    
    // Execute query (returns true on success)
    bool execute(const std::string& query);
    
    // Execute query and get result
    MYSQL_RES* query(const std::string& query);
    
    // Get last error
    const char* getLastError() const;
    
    // Get underlying connection
    MYSQL* getHandle() { return mysql_; }

private:
    MYSQL* mysql_ = nullptr;
    bool connected_ = false;
};

class Database {
public:
    // Singleton access
    static Database& instance();
    
    // Initialize with config
    bool initialize(const DatabaseConfig& config);
    
    // Shutdown
    void shutdown();
    
    // Get a connection from pool (blocking)
    std::shared_ptr<DatabaseConnection> getConnection();
    
    // Return connection to pool
    void releaseConnection(std::shared_ptr<DatabaseConnection> conn);
    
    // Execute a query with automatic connection handling
    template<typename Func>
    auto executeWithConnection(Func&& func) -> decltype(func(std::declval<DatabaseConnection&>())) {
        auto conn = getConnection();
        if (!conn) {
            throw std::runtime_error("No database connection available");
        }
        
        try {
            auto result = func(*conn);
            releaseConnection(conn);
            return result;
        } catch (...) {
            releaseConnection(conn);
            throw;
        }
    }
    
    // Check if initialized
    bool isInitialized() const { return initialized_; }

private:
    Database() = default;
    ~Database() = default;
    
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    std::queue<std::shared_ptr<DatabaseConnection>> pool_;
    std::mutex pool_mutex_;
    std::condition_variable pool_cv_;
    DatabaseConfig config_;
    bool initialized_ = false;
};

// RAII helper for connection
class ScopedConnection {
public:
    explicit ScopedConnection(Database& db) 
        : db_(db), conn_(db.getConnection()) {}
    
    ~ScopedConnection() {
        if (conn_) {
            db_.releaseConnection(conn_);
        }
    }
    
    DatabaseConnection* operator->() { return conn_.get(); }
    DatabaseConnection& operator*() { return *conn_; }
    bool valid() const { return conn_ != nullptr && conn_->isConnected(); }

private:
    Database& db_;
    std::shared_ptr<DatabaseConnection> conn_;
};

} // namespace database
} // namespace licenseserver
