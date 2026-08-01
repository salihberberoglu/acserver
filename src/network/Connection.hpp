#pragma once

#include <memory>
#include <array>
#include <atomic>
#include <asio.hpp>
#include <asio/ssl.hpp>
#include "packet/PacketBase.hpp"
#include "packet/PacketBuffer.hpp"

namespace licenseserver {
namespace network {

class Server;

class Connection : public std::enable_shared_from_this<Connection> {
public:
    static constexpr size_t BUFFER_SIZE = 8192;
    static constexpr size_t MAX_PACKET_SIZE = 65535;
    static constexpr uint32_t CONNECTION_TIMEOUT_SEC = 10;  // Max time for handshake + request
    
    using SslSocket = asio::ssl::stream<asio::ip::tcp::socket>;

    Connection(asio::ip::tcp::socket socket, Server& server, asio::ssl::context& ssl_context);
    ~Connection();
    void start();
    void stop();
    void send(const packet::PacketBase& packet);
    void send(packet::PacketBuffer buffer);
    
    // Getters
    std::string getRemoteAddress() const;
    std::string getRemoteIP() const;

private:
    void doHandshake();
    void doReadHeader();
    void doReadBody(uint16_t opcode, uint16_t size);
    void doWrite(std::shared_ptr<packet::PacketBuffer> buffer);
    void processPacket(uint16_t opcode, packet::PacketBuffer& buffer);
    void startTimeout();
    void cancelTimeout();

    SslSocket ssl_socket_;
    Server& server_;
    
    std::array<uint8_t, BUFFER_SIZE> read_buffer_;
    asio::steady_timer timeout_timer_;
    std::atomic<bool> stopped_{false};
    std::atomic<bool> handshake_complete_{false};
};

} // namespace network
} // namespace licenseserver
