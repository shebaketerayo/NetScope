#include "capture.h"
#include "packet_parser.h"
#include <stdexcept>
#ifdef NETSCOPE_WITH_PCAP
#include <pcap/pcap.h>
#include <chrono>
#include <iostream>
#include <memory>
#include <thread>
void Capture::list() const {
    char error[PCAP_ERRBUF_SIZE]{};
    pcap_if_t* raw=nullptr;
    if(pcap_findalldevs(&raw,error)<0) throw std::runtime_error(error);
    std::unique_ptr<pcap_if_t,decltype(&pcap_freealldevs)> devices(raw,pcap_freealldevs);
    for(auto p=devices.get();p;p=p->next) std::cout<<p->name<<'\n';
}
void Capture::run(const std::string& source,bool offline,const std::string& filter,
                  unsigned seconds,Statistics& stats) const {
    char error[PCAP_ERRBUF_SIZE]{};
    std::unique_ptr<pcap_t,decltype(&pcap_close)> handle(
        offline ? pcap_open_offline(source.c_str(),error) :
                  pcap_open_live(source.c_str(),65535,0,100,error),pcap_close);
    if(!handle) throw std::runtime_error(error);
    if(pcap_datalink(handle.get())!=DLT_EN10MB)
        throw std::runtime_error("Only Ethernet link type is supported");
    if(!filter.empty()) {
        bpf_program program{};
        if(pcap_compile(handle.get(),&program,filter.c_str(),1,PCAP_NETMASK_UNKNOWN)<0)
            throw std::runtime_error(pcap_geterr(handle.get()));
        const int status=pcap_setfilter(handle.get(),&program);
        pcap_freecode(&program);
        if(status<0) throw std::runtime_error(pcap_geterr(handle.get()));
    }
    if(!offline && pcap_setnonblock(handle.get(),1,error)<0) throw std::runtime_error(error);
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(seconds);
    PacketParser parser;
    while(offline || std::chrono::steady_clock::now()<deadline) {
        pcap_pkthdr* header=nullptr; const u_char* bytes=nullptr;
        const int result=pcap_next_ex(handle.get(),&header,&bytes);
        if(result==1) stats.add(parser.parse(bytes,header->caplen,header->len));
        else if(result==0) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        else if(result==-2) break;
        else throw std::runtime_error(pcap_geterr(handle.get()));
    }
}
#else
void Capture::list() const { throw std::runtime_error("libpcap disabled; rebuild with -DNETSCOPE_WITH_PCAP=ON on Linux/macOS"); }
void Capture::run(const std::string&,bool,const std::string&,unsigned,Statistics&) const { list(); }
#endif
