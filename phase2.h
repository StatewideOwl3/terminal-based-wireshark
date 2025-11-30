#ifndef PHASE2_H
#define PHASE2_H

#include "lib.h"
#include "phase1.h"


// --- PHASE 2.1 ---
// decode link layer header - find the type, and accordingly decode. support Ethernet and Bluetooth.
// Display SRC MAC and DEST MAC from link layer header.
// Find ether type - IPv4, IPv6, ARP or "unknown"

// LLM GENERATED STRUCT 
// The memory layout of the packet data
// [ 6 bytes Dst MAC | 6 bytes Src MAC | 2 bytes EtherType | ... Payload ... ]

// Our struct is designed to match this EXACT layout
typedef struct ethernet_header {
    uint8_t  ether_dhost[6]; // 6 bytes
    uint8_t  ether_shost[6]; // 6 bytes
    uint16_t ether_type;     // 2 bytes
}ethernet_header_t;



void printLinkLayer(packetHandlerData_t* handlerData, const struct pcap_pkthdr* pkthdr, const __u_char* packet);

void printIPv4HeaderOnwards(const __u_char* packet, int caplen);

void printIPv6HeaderOnwards(const __u_char* packet, int caplen);

void printARPHeader(const __u_char* packet, int caplen);

void printTCPHeader(const __u_char* packet, int caplen, int hdr_len);

void printUDPHeader(const __u_char* packet, int caplen, int hdr_len);

void printLayer7(const __u_char* packet, int caplen, int hdr_len);

#endif