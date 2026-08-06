#include "Connection.hpp"
#include "Server.hpp"
#include "packet/PacketRegistry.hpp"
#include "log/Logger.hpp"

namespace licenseserver {
namespace network {

Connection::Connection(asio::ip::tcp::socket socket, Server& server, asio::ssl::context& ssl_context)
    : ssl_socket_(std::move(socket), ssl_context)
    , server_(server)
    , timeout_timer_(ssl_socket_.lowest_layer().get_executor())
{
}

Connection::~Connection() {
    stop();
}

void Connection::start() {
    LOG_INFO << "[Connection] Connected from " << getRemoteAddress();
    startTimeout();
    doHandshake();
}

void Connection::doHandshake() {
    auto self = shared_from_this();
    ssl_socket_.async_handshake(asio::ssl::stream_base::server,
        [this, self](const asio::error_code& ec) {
            if (ec) {
                LOG_ERROR << "[Connection] TLS handshake failed from " << getRemoteAddress() 
                          << ": " << ec.message();
                stop();
                return;
            }
            
            LOG_INFO << "[Connection] TLS handshake completed from " << getRemoteAddress();
            handshake_complete_ = true;
            doReadHeader();
        });
}

void Connection::stop() {
    if (stopped_.exchange(true)) {
        return;
    }
    
    // Cancel timeout timer
    asio::error_code timer_ec;
    timeout_timer_.cancel();
    
    asio::error_code ec;
    
    // Perform SSL shutdown if handshake was completed
    if (handshake_complete_) {
        ssl_socket_.shutdown(ec);
    }
    
    // Close the underlying socket
    ssl_socket_.lowest_layer().shutdown(asio::ip::tcp::socket::shutdown_both, ec);
    ssl_socket_.lowest_layer().close(ec);
    
    LOG_INFO << "[Connection] Disconnected from " << getRemoteAddress();
}

std::string Connection::getRemoteAddress() const {
    try {
        return ssl_socket_.lowest_layer().remote_endpoint().address().to_string() + ":" +
               std::to_string(ssl_socket_.lowest_layer().remote_endpoint().port());
    } catch (...) {
        return "unknown";
    }
}

std::string Connection::getRemoteIP() const {
    try {
        return ssl_socket_.lowest_layer().remote_endpoint().address().to_string();
    } catch (...) {
        return "";
    }
}

void Connection::send(const packet::PacketBase& packet) {
    auto built = packet.buildPacket();
    LOG_INFO << "[Connection] Sending response opcode: 0x" 
             << std::hex << static_cast<uint16_t>(packet.getOpcode()) 
             << " size: " << std::dec << built.size() << " bytes to " 
             << getRemoteAddress();
    send(std::move(built));
}

void Connection::send(packet::PacketBuffer buffer) {
    if (stopped_ || !handshake_complete_) {
        LOG_WARN << "[Connection] Send skipped - connection stopped or handshake incomplete";
        return;
    }
    
    auto buf = std::make_shared<packet::PacketBuffer>(std::move(buffer));
    doWrite(buf);
}

void Connection::doReadHeader() {
    if (stopped_) return;
    
    auto self = shared_from_this();
    asio::async_read(ssl_socket_,
        asio::buffer(read_buffer_.data(), packet::PacketHeader::HEADER_SIZE),
        [this, self](std::error_code ec, std::size_t /*length*/) {
            if (ec) {
                if (ec != asio::error::eof && ec != asio::error::operation_aborted) {
                    LOG_ERROR << "[Connection] Read header error from " << getRemoteAddress() 
                              << ": " << ec.message();
                }
                stop();
                return;
            }
            
            // Request received, cancel timeout
            cancelTimeout();
            
            uint16_t opcode = read_buffer_[0] | (read_buffer_[1] << 8);
            uint16_t size = read_buffer_[2] | (read_buffer_[3] << 8);
            
            if (size > MAX_PACKET_SIZE) {
                LOG_ERROR << "[Connection] Packet too large: " << size 
                          << " from " << getRemoteAddress();
                stop();
                return;
            }
            
            if (size > 0) {
                doReadBody(opcode, size);
            } else {
                packet::PacketBuffer empty_buffer;
                processPacket(opcode, empty_buffer);
                // Stateless: no more reads after processing
            }
        });
}

void Connection::doReadBody(uint16_t opcode, uint16_t size) {
    if (stopped_) return;
    
    auto self = shared_from_this();
    asio::async_read(ssl_socket_,
        asio::buffer(read_buffer_.data(), size),
        [this, self, opcode, size](std::error_code ec, std::size_t /*length*/) {
            if (ec) {
                if (ec != asio::error::eof && ec != asio::error::operation_aborted) {
                    LOG_ERROR << "[Connection] Read body error from " << getRemoteAddress() 
                              << ": " << ec.message();
                }
                stop();
                return;
            }
            
            packet::PacketBuffer buffer(read_buffer_.data(), size);
            processPacket(opcode, buffer);
            // Stateless: no more reads after processing
        });
}

void Connection::processPacket(uint16_t opcode, packet::PacketBuffer& buffer) {
    auto& registry = packet::PacketRegistry::instance();
    auto packet = registry.createPacket(opcode);
    if (!packet) {
        LOG_ERROR << "[Connection] Unknown opcode: 0x" 
                  << std::hex << opcode << std::dec 
                  << " from " << getRemoteAddress();
        stop();
        return;
    }
    
    try {
        packet->deserialize(buffer);
        packet->process(shared_from_this());
    } catch (const std::exception& e) {
        LOG_ERROR << "[Connection] Packet processing error from " << getRemoteAddress() 
                  << ": " << e.what();
        stop();
    }
}

void Connection::doWrite(std::shared_ptr<packet::PacketBuffer> buffer) {
    if (stopped_) return;
    
    LOG_INFO << "[Connection] Writing " << buffer->size() << " bytes to " << getRemoteAddress();
    
    auto self = shared_from_this();
    asio::async_write(ssl_socket_,
        asio::buffer(buffer->data(), buffer->size()),
        [this, self, buffer](std::error_code ec, std::size_t bytes_written) {
            if (ec) {
                if (ec != asio::error::operation_aborted) {
                    LOG_ERROR << "[Connection] Write error to " << getRemoteAddress() 
                              << ": " << ec.message();
                }
                stop();
                return;
            }
            
            LOG_INFO << "[Connection] Write completed: " << bytes_written 
                     << " bytes to " << getRemoteAddress();
            
            // Stateless: close connection after sending response
            stop();
        });
}

void Connection::startTimeout() {
    timeout_timer_.expires_after(std::chrono::seconds(CONNECTION_TIMEOUT_SEC));
    auto self = shared_from_this();
    timeout_timer_.async_wait(
        [this, self](const asio::error_code& ec) {
            if (ec) {
                // Timer was cancelled (normal case - request received in time)
                return;
            }
            LOG_WARN << "[Connection] Timeout (" << CONNECTION_TIMEOUT_SEC 
                     << "s) from " << getRemoteAddress();
            stop();
        });
}

void Connection::cancelTimeout() {
    timeout_timer_.cancel();
}

} // namespace network
} // namespace licenseserver
