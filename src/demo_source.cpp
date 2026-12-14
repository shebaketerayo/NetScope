#include "demo_source.h"
std::vector<std::vector<std::uint8_t>> DemoSource::frames() const {
    std::vector<std::vector<std::uint8_t>> result;
    const unsigned sizes[]={60,74,98,60};
    const unsigned protocols[]={6,17,1,99};
    for(unsigned i=0;i<4;++i) {
        std::vector<std::uint8_t> f(sizes[i],0);
        f[12]=8; f[13]=0; f[14]=0x45;
        const auto len=sizes[i]-14;
        f[16]=static_cast<std::uint8_t>(len>>8); f[17]=static_cast<std::uint8_t>(len);
        f[22]=64; f[23]=static_cast<std::uint8_t>(protocols[i]);
        f[26]=192; f[27]=0; f[28]=2; f[29]=1;
        f[30]=198; f[31]=51; f[32]=100; f[33]=2;
        result.push_back(f);
    }
    std::vector<std::uint8_t> arp(42,0); arp[12]=8; arp[13]=6;
    result.push_back(arp); result.emplace_back(10u,std::uint8_t{0});
    return result;
}
