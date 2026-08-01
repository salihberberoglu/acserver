#pragma once

#include <unordered_map>
#include <functional>
#include <memory>
#include <mutex>
#include "PacketBase.hpp"

namespace licenseserver {
namespace packet {
using PacketFactory = std::function<std::unique_ptr<PacketBase>()>;

class PacketRegistry {
public:
    static PacketRegistry& instance() {
        static PacketRegistry instance;
        return instance;
    }

    template<typename T>
    void registerPacket() {
        static_assert(std::is_base_of_v<PacketBase, T>, "T must derive from PacketBase");
        
        auto packet = std::make_unique<T>();
        Opcode opcode = packet->getOpcode();
        
        std::lock_guard<std::mutex> lock(mutex_);
        factories_[opcode] = []() -> std::unique_ptr<PacketBase> {
            return std::make_unique<T>();
        };
    }

    void registerPacket(Opcode opcode, PacketFactory factory) {
        std::lock_guard<std::mutex> lock(mutex_);
        factories_[opcode] = std::move(factory);
    }

    std::unique_ptr<PacketBase> createPacket(Opcode opcode) const {
        std::lock_guard<std::mutex> lock(mutex_);
        auto it = factories_.find(opcode);
        if (it != factories_.end()) {
            return it->second();
        }
        return nullptr;
    }

    std::unique_ptr<PacketBase> createPacket(uint16_t opcode) const {
        return createPacket(static_cast<Opcode>(opcode));
    }

    bool isRegistered(Opcode opcode) const {
        std::lock_guard<std::mutex> lock(mutex_);
        return factories_.find(opcode) != factories_.end();
    }

    size_t registeredCount() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return factories_.size();
    }

private:
    PacketRegistry() = default;
    ~PacketRegistry() = default;
    PacketRegistry(const PacketRegistry&) = delete;
    PacketRegistry& operator=(const PacketRegistry&) = delete;

    mutable std::mutex mutex_;
    std::unordered_map<Opcode, PacketFactory> factories_;
};

#define REGISTER_PACKET(PacketClass) \
    namespace { \
        struct PacketClass##Registrar { \
            PacketClass##Registrar() { \
                licenseserver::packet::PacketRegistry::instance().registerPacket<PacketClass>(); \
            } \
        }; \
        static PacketClass##Registrar s_##PacketClass##Registrar; \
    }

} // namespace packet
} // namespace licenseserver
