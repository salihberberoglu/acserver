#pragma once

#include <cstdint>
#include <vector>
#include <memory>
#include <string>
#include <cstring>
#include <stdexcept>

namespace licenseserver {
namespace packet {

class PacketBuffer {
public:
    PacketBuffer() = default;
    explicit PacketBuffer(size_t reserve_size) {
        data_.reserve(reserve_size);
    }
    
    explicit PacketBuffer(const uint8_t* data, size_t size)
        : data_(data, data + size), read_pos_(0) {}
    
    explicit PacketBuffer(std::vector<uint8_t>&& data)
        : data_(std::move(data)), read_pos_(0) {}

    // Write operations
    template<typename T>
    void write(T value) {
        static_assert(std::is_arithmetic_v<T>, "Only arithmetic types supported");
        const auto* bytes = reinterpret_cast<const uint8_t*>(&value);
        data_.insert(data_.end(), bytes, bytes + sizeof(T));
    }

    void writeString(const std::string& str) {
        write<uint16_t>(static_cast<uint16_t>(str.size()));
        data_.insert(data_.end(), str.begin(), str.end());
    }

    void writeBytes(const uint8_t* data, size_t size) {
        data_.insert(data_.end(), data, data + size);
    }

    void writeBytes(const std::vector<uint8_t>& bytes) {
        data_.insert(data_.end(), bytes.begin(), bytes.end());
    }

    template<typename T>
    T read() {
        static_assert(std::is_arithmetic_v<T>, "Only arithmetic types supported");
        if (read_pos_ + sizeof(T) > data_.size()) {
            throw std::runtime_error("Buffer underflow");
        }
        T value;
        std::memcpy(&value, data_.data() + read_pos_, sizeof(T));
        read_pos_ += sizeof(T);
        return value;
    }

    std::string readString() {
        uint16_t len = read<uint16_t>();
        if (read_pos_ + len > data_.size()) {
            throw std::runtime_error("Buffer underflow on string read");
        }
        std::string result(reinterpret_cast<const char*>(data_.data() + read_pos_), len);
        read_pos_ += len;
        return result;
    }

    std::vector<uint8_t> readBytes(size_t count) {
        if (read_pos_ + count > data_.size()) {
            throw std::runtime_error("Buffer underflow on bytes read");
        }
        std::vector<uint8_t> result(data_.begin() + read_pos_, 
                                     data_.begin() + read_pos_ + count);
        read_pos_ += count;
        return result;
    }
    void clear() {
        data_.clear();
        read_pos_ = 0;
    }

    void resetReadPosition() { read_pos_ = 0; }
    
    size_t size() const { return data_.size(); }
    size_t remaining() const { return data_.size() - read_pos_; }
    bool empty() const { return data_.empty(); }
    
    const uint8_t* data() const { return data_.data(); }
    uint8_t* data() { return data_.data(); }
    
    const std::vector<uint8_t>& buffer() const { return data_; }
    std::vector<uint8_t>& buffer() { return data_; }

private:
    std::vector<uint8_t> data_;
    size_t read_pos_ = 0;
};

} // namespace packet
} // namespace licenseserver
