#ifndef PHASE3_H
#define PHASE3_H

#include "lib.h"
#include "phase1.h"

extern volatile int HTTPFilterSet;
extern volatile int HTTPSFilterSet;
extern volatile int DNSFilterSet;

typedef enum filterType{
    FILTER_TCP=1,
    FILTER_UDP,
    FILTER_ARP,
    FILTER_HTTP,
    FILTER_HTTPS,
    FILTER_DNS
}filterType_t;

void printSupportedFilters();

struct bpf_program* compileFilter(pcap_t** ptrHandle, filterType_t filterChoice);

int filterPacket(packetHandlerData_t* handlerData, const struct pcap_pkthdr* pkthdr, const __u_char* packet);


#endif