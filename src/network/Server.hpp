#pragma once

#include <memory>
#include <thread>
#include <vector>
#include <asio.hpp>
#include <asio/ssl.hpp>

namespace licenseserver {

namespace packet {
class PacketBase;
}

namespace network {

class Connection;

class Server {
public:
    Server(asio::io_context& io_context, uint16_t port,
           const std::string& cert_file, const std::string& key_file);
    ~Server();
    void start();
    void stop();
    asio::io_context& getIoContext() { return io_context_; }
    asio::ssl::context& getSslContext() { return ssl_context_; }

private:
    void doAccept();

    asio::io_context& io_context_;
    asio::ip::tcp::acceptor acceptor_;
    asio::ssl::context ssl_context_;
    uint16_t port_;
    bool running_ = false;
};

} // namespace network
} // namespace licenseserver
