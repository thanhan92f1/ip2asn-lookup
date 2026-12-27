// SPDX-License-Identifier: MIT
#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <random>
#include <stdexcept>
#include <string>

#include "ip2asn/ip.hpp"

namespace test {

inline std::string data_path(const char* name) { return std::string(IP2ASN_TEST_DATA) + "/" + name; }

/// A fresh directory under the system temp dir, removed on destruction.
class TempDir {
public:
    TempDir() {
        static std::atomic<unsigned> counter{0};
        std::random_device rd;
        const std::string name = "ip2asn-test-" + std::to_string(rd()) + "-" + std::to_string(counter++);
        path_ = std::filesystem::temp_directory_path() / name;
        std::filesystem::create_directories(path_);
    }
    TempDir(const TempDir&) = delete;
    TempDir& operator=(const TempDir&) = delete;
    TempDir(TempDir&&) = delete;
    TempDir& operator=(TempDir&&) = delete;
    ~TempDir() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
    [[nodiscard]] std::string file(const char* name) const { return (path_ / name).string(); }

private:
    std::filesystem::path path_;
};

inline void write_file(const std::string& path, const std::string& content) {
    std::ofstream out(path, std::ios::binary);
    out << content;
}

inline ip2asn::IpAddress ip(const char* text) {
    const auto parsed = ip2asn::parse_ip(text);
    if (!parsed) throw std::invalid_argument(std::string("bad test address ") + text);
    return *parsed;
}

inline ip2asn::U128 v6(const char* text) {
    const auto parsed = ip2asn::parse_ipv6(text);
    if (!parsed) throw std::invalid_argument(std::string("bad test address ") + text);
    return *parsed;
}

inline std::uint32_t v4(const char* text) {
    const auto parsed = ip2asn::parse_ipv4(text);
    if (!parsed) throw std::invalid_argument(std::string("bad test address ") + text);
    return *parsed;
}

}  // namespace test
