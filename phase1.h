#ifndef PHASE1_H
#define PHASE1_H
#include "lib.h"
#include "phase2.h"

extern volatile int interfaceNum;
extern volatile int prevInterfaceNum;

extern volatile int previousFlag;

pcap_if_t* displayAllDevices(pcap_if_t* allHandles, int* ptrTotalHandles);

pcap_if_t* displayInterfaceMenu(pcap_if_t* allHandles, int interfaceNum);

void sniffAll_setOptions(pcap_t** ptrMainHandle);

void sniffAll_verifyOptions(pcap_t* mainHandle);

void readPackets(pcap_t** ptrMainHandle, packetHandlerData_t* data, int* ptrSigInt);

void packetHandler(__u_char* handlerData, const struct pcap_pkthdr* pkthdr, const __u_char* packet);

#endif

