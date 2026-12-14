#include "demo_source.h"
#include "packet_parser.h"
#include "statistics.h"
#include <iostream>
#include <stdexcept>
void check(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
int main() {
    try {
        PacketParser parser; Statistics stats;
        auto frames=DemoSource{}.frames();
        for(const auto& f:frames) stats.add(parser.parse(f.data(),f.size(),static_cast<std::uint32_t>(f.size())));
        check(stats.packets()==6 && stats.bytes()==344 && stats.malformed()==1,"demo totals");
        check(stats.protocols().size()==4 && stats.protocols().at("UDP").bytes==74,"protocol totals");
        auto p=parser.parse(frames[0].data(),frames[0].size(),60);
        check(p.source=="192.0.2.1" && p.destination=="198.51.100.2" && p.protocol=="TCP","IPv4 addresses");
        check(parser.parse(nullptr,0,0).kind==PacketKind::Malformed,"null buffer");
        for(std::size_t n=0;n<34;++n) check(parser.parse(frames[0].data(),n,60).kind==PacketKind::Malformed,"short header");
        auto bad=frames[0]; bad[14]=0x44;
        check(parser.parse(bad.data(),bad.size(),60).kind==PacketKind::Malformed,"bad IHL");
        bad=frames[0]; bad[17]=10;
        check(parser.parse(bad.data(),bad.size(),60).kind==PacketKind::Malformed,"bad IP length");
        check(parser.parse(frames[0].data(),34,60).kind==PacketKind::IPv4,"payload truncation allowed");
        check(parser.parse(frames[0].data(),60,30).kind==PacketKind::Malformed,"caplen exceeds wire length");
        std::cout<<"All parser and statistics checks passed\n";
        return 0;
    } catch(const std::exception& e) { std::cerr<<e.what()<<'\n'; return 1; }
}
