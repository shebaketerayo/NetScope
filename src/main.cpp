#include "capture.h"
#include "demo_source.h"
#include "packet_parser.h"
#include "statistics.h"
#include <iostream>
#include <stdexcept>
#include <string>
int main(int argc,char** argv) {
    try {
        std::string mode="demo", source, filter, csv;
        unsigned duration=10; bool selected=false, durationSet=false;
        auto select=[&](const std::string& value) {
            if(selected) throw std::runtime_error("Choose only one mode");
            mode=value; selected=true;
        };
        for(int i=1;i<argc;++i) {
            std::string arg=argv[i];
            auto value=[&]() -> std::string {
                if(i+1>=argc) throw std::runtime_error("Missing value for "+arg);
                return argv[++i];
            };
            if(arg=="--help") {
                std::cout<<"NetScope 0.1\n[--demo | --list | --interface NAME | --read FILE]\n"
                         <<"[--duration 1..3600] [--filter BPF] [--csv FILE]\n"
                         <<"Default: demo. Live capture: Linux/macOS with libpcap enabled.\n"; return 0;
            } else if(arg=="--demo") select("demo");
            else if(arg=="--list") select("list");
            else if(arg=="--interface") { select("live"); source=value(); }
            else if(arg=="--read") { select("offline"); source=value(); }
            else if(arg=="--filter") filter=value();
            else if(arg=="--csv") csv=value();
            else if(arg=="--duration") {
                const auto s=value();
                if(s.empty() || s.find_first_not_of("0123456789")!=std::string::npos)
                    throw std::runtime_error("Duration must be an integer in 1..3600");
                const auto n=std::stoul(s);
                if(n<1 || n>3600) throw std::runtime_error("Duration must be in 1..3600");
                duration=static_cast<unsigned>(n); durationSet=true;
            } else throw std::runtime_error("Unknown option: "+arg);
        }
        if((mode=="demo" || mode=="list") && (!filter.empty() || durationSet))
            throw std::runtime_error("Filter/duration require a capture mode");
        if(mode=="offline" && durationSet) throw std::runtime_error("Duration only applies to live capture");
        if(mode=="list" && !csv.empty()) throw std::runtime_error("CSV requires packet processing");
        Capture capture;
        if(mode=="list") { capture.list(); return 0; }
        Statistics stats;
        if(mode=="demo") {
            PacketParser parser;
            for(const auto& f:DemoSource{}.frames()) stats.add(parser.parse(f.data(),f.size(),static_cast<std::uint32_t>(f.size())));
        } else capture.run(source,mode=="offline",filter,duration,stats);
        stats.print(std::cout);
        if(!csv.empty()) stats.writeCsv(csv);
        return 0;
    } catch(const std::exception& e) { std::cerr<<"Error: "<<e.what()<<'\n'; return 1; }
}
