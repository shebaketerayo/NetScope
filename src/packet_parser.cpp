#include "packet_parser.h"
namespace {
std::string ip(const std::uint8_t* p) {
    return std::to_string(p[0])+"."+std::to_string(p[1])+"."+
           std::to_string(p[2])+"."+std::to_string(p[3]);
}
unsigned be16(const std::uint8_t* p) { return (unsigned(p[0]) << 8) | p[1]; }
}
PacketInfo PacketParser::parse(const std::uint8_t* data, std::size_t captured,
                              std::uint32_t wireBytes) const {
    PacketInfo out;
    out.wireBytes = wireBytes;
    if (!data || captured < 14 || captured > wireBytes) return out;
    if (be16(data+12) != 0x0800) { out.kind=PacketKind::Other; return out; }
    if (captured < 34 || (data[14] >> 4) != 4) return out;
    const auto ihl = std::size_t(data[14] & 15) * 4;
    const auto total = be16(data+16);
    if (ihl < 20 || captured < 14+ihl || total < ihl || wireBytes < 14+total) return out;
    out.kind=PacketKind::IPv4;
    out.source=ip(data+26); out.destination=ip(data+30);
    switch(data[23]) {
        case 6: out.protocol="TCP"; break;
        case 17: out.protocol="UDP"; break;
        case 1: out.protocol="ICMP"; break;
        default: out.protocol="OTHER_IPV4";
    }
    return out;
}
