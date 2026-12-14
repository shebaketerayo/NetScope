#include "statistics.h"
#include <fstream>
#include <ostream>
#include <stdexcept>
namespace {
void increment(Counter& c, std::uint32_t bytes) { ++c.packets; c.bytes+=bytes; }
}
void Statistics::add(const PacketInfo& p) {
    increment(total_,p.wireBytes);
    if(p.kind==PacketKind::Malformed) { ++malformed_; return; }
    if(p.kind==PacketKind::Other) { ++other_; return; }
    ++ipv4_;
    increment(protocols_[p.protocol],p.wireBytes);
    increment(sources_[p.source],p.wireBytes);
    increment(destinations_[p.destination],p.wireBytes);
}
void Statistics::print(std::ostream& out) const {
    out << "packets=" << total_.packets << " bytes=" << total_.bytes
        << " ipv4=" << ipv4_ << " other=" << other_ << " malformed=" << malformed_ << '\n';
    auto show=[&out](const char* title,const auto& map) {
        out<<title<<"\n";
        for(const auto& item:map) out<<"  "<<item.first<<" packets="<<item.second.packets<<" bytes="<<item.second.bytes<<'\n';
    };
    show("Protocols",protocols_); show("Source IP",sources_); show("Destination IP",destinations_);
}
void Statistics::writeCsv(const std::string& path) const {
    std::ofstream out(path);
    if(!out) throw std::runtime_error("Cannot open CSV: "+path);
    out<<"category,key,packets,bytes\n";
    out<<"total,all,"<<total_.packets<<','<<total_.bytes<<'\n';
    auto rows=[&out](const char* category,const auto& map) {
        for(const auto& item:map) out<<category<<','<<item.first<<','<<item.second.packets<<','<<item.second.bytes<<'\n';
    };
    rows("protocol",protocols_); rows("source",sources_); rows("destination",destinations_);
    out.flush();
    if(!out) throw std::runtime_error("CSV write failed: "+path);
}
