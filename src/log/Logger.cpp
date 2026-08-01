#include "Logger.hpp"

#include <iomanip>
#include <chrono>
#include <filesystem>

namespace fs = std::filesystem;

namespace licenseserver {
namespace log {

Logger& Logger::instance() {
    static Logger instance;
    return instance;
}

Logger::~Logger() {
    shutdown();
}

bool Logger::initialize(const std::string& log_directory, bool console_output) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (initialized_) {
        return true;
    }
    
    log_directory_ = log_directory;
    console_output_ = console_output;
    
    // Create log directory if it doesn't exist
    std::error_code ec;
    fs::create_directories(log_directory_, ec);
    if (ec) {
        std::cerr << "[Logger] Failed to create log directory: " << log_directory_ 
                  << " - " << ec.message() << std::endl;
        return false;
    }
    
    // Open initial log file
    current_hour_key_ = getCurrentHourKey();
    std::string filename = generateFilename();
    file_.open(filename, std::ios::app);
    if (!file_.is_open()) {
        std::cerr << "[Logger] Failed to open log file: " << filename << std::endl;
        return false;
    }
    
    initialized_ = true;
    return true;
}

void Logger::shutdown() {
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (!initialized_) return;
    
    if (file_.is_open()) {
        file_.flush();
        file_.close();
    }
    
    initialized_ = false;
}

void Logger::log(LogLevel level, const std::string& message) {
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (!initialized_) {
        // Fallback to console if not initialized
        if (level == LogLevel::ERROR) {
            std::cerr << message << std::endl;
        } else {
            std::cout << message << std::endl;
        }
        return;
    }
    
    // Check if we need to rotate
    checkRotation();
    
    // Build formatted log line
    std::string line = formatTimestamp() + " [" + levelToString(level) + "] " + message;
    
    // Write to file
    if (file_.is_open()) {
        file_ << line << std::endl;
    }
    
    // Write to console if enabled
    if (console_output_) {
        if (level == LogLevel::ERROR) {
            std::cerr << line << std::endl;
        } else {
            std::cout << line << std::endl;
        }
    }
}

void Logger::checkRotation() {
    std::string new_hour_key = getCurrentHourKey();
    
    if (new_hour_key != current_hour_key_) {
        // Hour changed, rotate
        if (file_.is_open()) {
            file_.flush();
            file_.close();
        }
        
        current_hour_key_ = new_hour_key;
        std::string filename = generateFilename();
        file_.open(filename, std::ios::app);
        
        if (!file_.is_open()) {
            std::cerr << "[Logger] Failed to open rotated log file: " << filename << std::endl;
        }
    }
}

std::string Logger::generateFilename() const {
    return log_directory_ + "/server_" + current_hour_key_ + ".log";
}

std::string Logger::getCurrentHourKey() const {
    auto now = std::chrono::system_clock::now();
    auto time_t_now = std::chrono::system_clock::to_time_t(now);
    
    std::tm tm_buf;
#ifdef _WIN32
    localtime_s(&tm_buf, &time_t_now);
#else
    localtime_r(&time_t_now, &tm_buf);
#endif
    
    std::ostringstream oss;
    oss << std::put_time(&tm_buf, "%Y-%m-%d_%H");
    return oss.str();
}

std::string Logger::formatTimestamp() {
    auto now = std::chrono::system_clock::now();
    auto time_t_now = std::chrono::system_clock::to_time_t(now);
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        now.time_since_epoch()) % 1000;
    
    std::tm tm_buf;
#ifdef _WIN32
    localtime_s(&tm_buf, &time_t_now);
#else
    localtime_r(&time_t_now, &tm_buf);
#endif
    
    std::ostringstream oss;
    oss << std::put_time(&tm_buf, "%Y-%m-%d %H:%M:%S")
        << '.' << std::setfill('0') << std::setw(3) << ms.count();
    return oss.str();
}

const char* Logger::levelToString(LogLevel level) {
    switch (level) {
        case LogLevel::INFO:    return "INFO";
        case LogLevel::WARNING: return "WARN";
        case LogLevel::ERROR:   return "ERROR";
        default:                return "UNKNOWN";
    }
}

} // namespace log
} // namespace licenseserver
