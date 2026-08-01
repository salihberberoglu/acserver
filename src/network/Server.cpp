#include "Server.hpp"
#include "Connection.hpp"
#include "packet/PacketBase.hpp"
#include "log/Logger.hpp"

namespace licenseserver {
namespace network {

Server::Server(asio::io_context& io_context, uint16_t port,
               const std::string& cert_file, const std::string& key_file)
    : io_context_(io_context)
    , acceptor_(io_context, asio::ip::tcp::endpoint(asio::ip::tcp::v4(), port))
    , ssl_context_(asio::ssl::context::tlsv12_server)
    , port_(port)
{
    // Enable address reuse
    acceptor_.set_option(asio::socket_base::reuse_address(true));
    
    // Configure SSL context
    ssl_context_.set_options(
        asio::ssl::context::default_workarounds |
        asio::ssl::context::no_sslv2 |
        asio::ssl::context::no_sslv3 |
        asio::ssl::context::no_tlsv1 |
        asio::ssl::context::no_tlsv1_1 |
        asio::ssl::context::single_dh_use
    );
    
    // Load certificate chain
    asio::error_code ec;
    ssl_context_.use_certificate_chain_file(cert_file, ec);
    if (ec) {
        LOG_ERROR << "[Server] Failed to load certificate: " << cert_file 
                  << " - " << ec.message();
        throw std::runtime_error("Failed to load TLS certificate");
    }
    
    // Load private key
    ssl_context_.use_private_key_file(key_file, asio::ssl::context::pem, ec);
    if (ec) {
        LOG_ERROR << "[Server] Failed to load private key: " << key_file 
                  << " - " << ec.message();
        throw std::runtime_error("Failed to load TLS private key");
    }
    
    LOG_INFO << "[Server] TLS configured with certificate: " << cert_file;
}

Server::~Server() {
    stop();
}

void Server::start() {
    if (running_) return;
    
    running_ = true;
    LOG_INFO << "[Server] TLS enabled, starting on port " << port_;
    doAccept();
}

void Server::stop() {
    if (!running_) return;
    
    running_ = false;
    
    asio::error_code ec;
    acceptor_.close(ec);
    
    LOG_INFO << "[Server] Stopped";
}

void Server::doAccept() {
    if (!running_) return;
    
    acceptor_.async_accept(
        [this](std::error_code ec, asio::ip::tcp::socket socket) {
            if (ec) {
                if (ec != asio::error::operation_aborted) {
                    LOG_ERROR << "[Server] Accept error: " << ec.message();
                }
            } else {
                // Create connection - it manages its own lifetime via shared_from_this()
                auto connection = std::make_shared<Connection>(std::move(socket), *this, ssl_context_);
                connection->start();
            }
            doAccept();
        });
}

} // namespace network
} // namespace licenseserver
