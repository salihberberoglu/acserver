#include <iostream>
#include <fstream>
#include <csignal>
#include <thread>
#include <asio.hpp>
#include <nlohmann/json.hpp>

#include "network/Server.hpp"
#include "database/Database.hpp"
#include "packet/PacketRegistry.hpp"
#include "crypto/Crypto.hpp"
#include "log/Logger.hpp"

using json = nlohmann::json;

namespace licenseserver {
namespace packet {
    // Forward declaration
    void registerAllPackets();
}
}

namespace {
    std::unique_ptr<licenseserver::network::Server> g_server;
    asio::io_context* g_io_context = nullptr;
    
    void signalHandler(int signal) {
        LOG_INFO << "[Main] Received signal " << signal << ", shutting down...";
        if (g_server) {
            g_server->stop();
        }
        if (g_io_context) {
            g_io_context->stop();
        }
    }
}

struct ServerConfig {
    std::string bind_address = "0.0.0.0";
    uint16_t port = 7890;
    uint32_t thread_count = 4;
    std::string private_key_path = "config/private_key.pem";
    
    // TLS configuration
    bool tls_enabled = true;
    std::string tls_cert_file = "config/server.crt";
    std::string tls_key_file = "config/server.key";
    
    // Logging configuration
    std::string log_directory = "logs";
    bool log_console_output = true;
    
    licenseserver::database::DatabaseConfig database;
};

bool loadConfig(const std::string& filename, ServerConfig& config) {
    std::ifstream file(filename);
    if (!file.is_open()) {
        std::cerr << "[Config] Failed to open config file: " << filename << std::endl;
        return false;
    }
    
    try {
        json j;
        file >> j;
        
        // Server settings
        if (j.contains("server")) {
            auto& server = j["server"];
            if (server.contains("bind_address")) config.bind_address = server["bind_address"];
            if (server.contains("port")) config.port = server["port"];
            if (server.contains("thread_count")) config.thread_count = server["thread_count"];
        }
        
        // TLS settings
        if (j.contains("tls")) {
            auto& tls = j["tls"];
            if (tls.contains("enabled")) config.tls_enabled = tls["enabled"];
            if (tls.contains("cert_file")) config.tls_cert_file = tls["cert_file"];
            if (tls.contains("key_file")) config.tls_key_file = tls["key_file"];
        }
        
        // Database settings
        if (j.contains("database")) {
            auto& db = j["database"];
            if (db.contains("host")) config.database.host = db["host"];
            if (db.contains("port")) config.database.port = db["port"];
            if (db.contains("user")) config.database.user = db["user"];
            if (db.contains("password")) config.database.password = db["password"];
            if (db.contains("database")) config.database.database = db["database"];
            if (db.contains("pool_size")) config.database.pool_size = db["pool_size"];
        }
        
        // Logging settings
        if (j.contains("logging")) {
            auto& logging = j["logging"];
            if (logging.contains("directory")) config.log_directory = logging["directory"];
            if (logging.contains("console_output")) config.log_console_output = logging["console_output"];
        }
        
        return true;
    } catch (const std::exception& e) {
        std::cerr << "[Config] Parse error: " << e.what() << std::endl;
        return false;
    }
}

int main(int argc, char* argv[]) {
    // Load configuration first (before logger init)
    std::string config_file = "config/config.json";
    if (argc > 1) {
        config_file = argv[1];
    }
    
    ServerConfig config;
    if (!loadConfig(config_file, config)) {
        std::cout << "[Main] Using default configuration" << std::endl;
    }
    
    // Initialize logger
    auto& logger = licenseserver::log::Logger::instance();
    if (!logger.initialize(config.log_directory, config.log_console_output)) {
        std::cerr << "[Main] Failed to initialize logger" << std::endl;
        return 1;
    }
    
    LOG_INFO << "========================================";
    LOG_INFO << "  License Server v1.0.0";
    LOG_INFO << "  Anti-Cheat License Verification";
    LOG_INFO << "========================================";
    
    // Register signal handlers
    std::signal(SIGINT, signalHandler);
    std::signal(SIGTERM, signalHandler);
    
    // Initialize packet registry
    licenseserver::packet::registerAllPackets();
    
    // Initialize crypto module (RSA signing)
    LOG_INFO << "[Main] Loading RSA private key...";
    if (!licenseserver::crypto::Crypto::initialize(config.private_key_path)) {
        LOG_ERROR << "[Main] Failed to initialize crypto module";
        LOG_ERROR << "[Main] Ensure private_key.pem exists in config/";
        logger.shutdown();
        return 1;
    }
    
    // Initialize database
    LOG_INFO << "[Main] Connecting to database...";
    auto& db = licenseserver::database::Database::instance();
    if (!db.initialize(config.database)) {
        LOG_ERROR << "[Main] Failed to initialize database connection";
        licenseserver::crypto::Crypto::shutdown();
        logger.shutdown();
        return 1;
    }
    
    // Create io_context and server
    asio::io_context io_context;
    g_io_context = &io_context;
    
    try {
        g_server = std::make_unique<licenseserver::network::Server>(
            io_context, config.port, 
            config.tls_cert_file, config.tls_key_file);
        g_server->start();
        
        LOG_INFO << "[Main] Server started on port " << config.port;
        LOG_INFO << "[Main] Press Ctrl+C to stop";
        
        // Run with multiple threads
        std::vector<std::thread> threads;
        for (uint32_t i = 0; i < config.thread_count - 1; ++i) {
            threads.emplace_back([&io_context]() {
                io_context.run();
            });
        }
        
        // Main thread also runs io_context
        io_context.run();
        
        // Wait for all threads
        for (auto& t : threads) {
            if (t.joinable()) {
                t.join();
            }
        }
        
    } catch (const std::exception& e) {
        LOG_ERROR << "[Main] Fatal error: " << e.what();
        return 1;
    }
    
    // Cleanup
    g_server.reset();
    db.shutdown();
    licenseserver::crypto::Crypto::shutdown();
    
    LOG_INFO << "[Main] Server shutdown complete";
    logger.shutdown();
    return 0;
}
