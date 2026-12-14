#pragma once
#include <cstddef>
#include <cstdint>
#include <string>
enum class PacketKind { IPv4, Other, Malformed };
struct PacketInfo {
    PacketKind kind = PacketKind::Malformed;
    std::string source;
    std::string destination;
    std::string protocol;
    std::uint32_t wireBytes = 0;
};
class PacketParser {
public:
    PacketInfo parse(const std::uint8_t* data, std::size_t captured,
                     std::uint32_t wireBytes) const;
};
