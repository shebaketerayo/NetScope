#pragma once
#include "packet_parser.h"
#include <cstdint>
#include <iosfwd>
#include <map>
struct Counter { std::uint64_t packets=0, bytes=0; };
class Statistics {
public:
    void add(const PacketInfo& packet);
    void print(std::ostream& out) const;
    void writeCsv(const std::string& path) const;
    std::uint64_t packets() const { return total_.packets; }
    std::uint64_t bytes() const { return total_.bytes; }
    std::uint64_t malformed() const { return malformed_; }
    const std::map<std::string, Counter>& protocols() const { return protocols_; }
private:
    Counter total_;
    std::uint64_t ipv4_=0, other_=0, malformed_=0;
    std::map<std::string, Counter> protocols_, sources_, destinations_;
};
