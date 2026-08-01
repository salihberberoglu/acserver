#pragma once

#include <string>
#include <fstream>
#include <mutex>
#include <sstream>
#include <ctime>
#include <iostream>
#include <memory>

namespace licenseserver {
namespace log {

enum class LogLevel {
    INFO,
    WARNING,
    ERROR
};

class Logger {
public:
    static Logger& instance();
    
    // Initialize logger with output directory
    bool initialize(const std::string& log_directory, bool console_output = true);
    
    // Shutdown and flush
    void shutdown();
    
    // Core log function
    void log(LogLevel level, const std::string& message);

private:
    Logger() = default;
    ~Logger();
    
    Logger(const Logger&) = delete;
    Logger& operator=(const Logger&) = delete;
    
    // Check if rotation is needed and rotate
    void checkRotation();
    
    // Generate log filename for current hour
    std::string generateFilename() const;
    
    // Get current hour key (YYYY-MM-DD_HH)
    std::string getCurrentHourKey() const;
    
    // Format timestamp
    static std::string formatTimestamp();
    
    // Level to string
    static const char* levelToString(LogLevel level);
    
    std::ofstream file_;
    std::mutex mutex_;
    std::string log_directory_;
    std::string current_hour_key_;
    bool console_output_ = true;
    bool initialized_ = false;
};

// Stream-style log entry helper
class LogStream {
public:
    LogStream(LogLevel level) : level_(level) {}
    
    ~LogStream() {
        Logger::instance().log(level_, stream_.str());
    }
    
    template<typename T>
    LogStream& operator<<(const T& value) {
        stream_ << value;
        return *this;
    }
    
    // Support for std::hex, std::dec, etc.
    LogStream& operator<<(std::ostream& (*manip)(std::ostream&)) {
        manip(stream_);
        return *this;
    }

private:
    LogLevel level_;
    std::ostringstream stream_;
};

// Convenience macros
#define LOG_INFO  ::licenseserver::log::LogStream(::licenseserver::log::LogLevel::INFO)
#define LOG_WARN  ::licenseserver::log::LogStream(::licenseserver::log::LogLevel::WARNING)
#define LOG_ERROR ::licenseserver::log::LogStream(::licenseserver::log::LogLevel::ERROR)

} // namespace log
} // namespace licenseserver
