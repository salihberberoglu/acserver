cmake_minimum_required(VERSION 3.16)
project(LicenseServer VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Linux specific flags
if(UNIX AND NOT APPLE)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wpedantic")
    set(CMAKE_CXX_FLAGS_RELEASE "-O3")
    set(CMAKE_CXX_FLAGS_DEBUG "-g -O0")
endif()

# Include directories
include_directories(
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src
)

# MariaDB - Ubuntu 64-bit default paths
find_path(MARIADB_INCLUDE_DIR mysql.h
    PATHS
    /usr/include/mariadb
    /usr/include/mysql
    /usr/local/include/mariadb
    /usr/local/include/mysql
)

find_library(MARIADB_LIBRARY
    NAMES mariadb mariadbclient mysqlclient
    PATHS
    /usr/lib/x86_64-linux-gnu
    /usr/lib64
    /usr/lib
    /usr/local/lib
)

if(MARIADB_INCLUDE_DIR)
    include_directories(${MARIADB_INCLUDE_DIR})
    message(STATUS "MariaDB include dir: ${MARIADB_INCLUDE_DIR}")
else()
    message(WARNING "MariaDB include directory not found. Please install libmariadb-dev")
endif()

if(MARIADB_LIBRARY)
    message(STATUS "MariaDB library: ${MARIADB_LIBRARY}")
else()
    message(WARNING "MariaDB library not found. Please install libmariadb-dev")
endif()

# OpenSSL
find_package(OpenSSL REQUIRED)
if(OPENSSL_FOUND)
    message(STATUS "OpenSSL found: ${OPENSSL_VERSION}")
    message(STATUS "OpenSSL include: ${OPENSSL_INCLUDE_DIR}")
else()
    message(FATAL_ERROR "OpenSSL not found. Please install libssl-dev")
endif()

# Source files
set(SOURCES
    src/main.cpp
    src/network/Server.cpp
    src/network/Connection.cpp
    src/database/Database.cpp
    src/packet/PacketHandlers.cpp
    src/crypto/Crypto.cpp
    src/token/TokenBuilder.cpp
    src/log/Logger.cpp
)

set(HEADERS
    src/network/Server.hpp
    src/network/Connection.hpp
    src/packet/PacketBase.hpp
    src/packet/PacketBuffer.hpp
    src/packet/PacketRegistry.hpp
    src/packet/packets/License.hpp
    src/token/TokenBuilder.hpp
    src/database/Database.hpp
    src/crypto/Crypto.hpp
    src/log/Logger.hpp
)

# Executable
add_executable(${PROJECT_NAME} ${SOURCES} ${HEADERS})

# Link libraries
target_link_libraries(${PROJECT_NAME}
    pthread
    ${OPENSSL_LIBRARIES}
    stdc++fs
)

if(MARIADB_LIBRARY)
    target_link_libraries(${PROJECT_NAME} ${MARIADB_LIBRARY})
endif()

# Include OpenSSL headers
target_include_directories(${PROJECT_NAME} PRIVATE ${OPENSSL_INCLUDE_DIR})

# ASIO standalone mode
target_compile_definitions(${PROJECT_NAME} PRIVATE
    ASIO_STANDALONE
    ASIO_NO_DEPRECATED
    APP_VERSION="${PROJECT_VERSION}"
)

# Install
install(TARGETS ${PROJECT_NAME} DESTINATION bin)