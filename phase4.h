#ifndef PHASE4_H
#define PHASE4_H

#include "lib.h"
#include "phase1.h"
#include "phase2.h"
#include "phase3.h"


#define MAX_PACKETS 100

typedef struct packetStore{
    const struct pcap_pkthdr* pkthdr;
    const __u_char* packet;
} packetStore_t;


extern volatile packetStore_t* packetStorageArray[MAX_PACKETS];
extern volatile int pktStrArrIndx;
extern volatile int lastSessionCnt;

void freeStorageArray();

#endif