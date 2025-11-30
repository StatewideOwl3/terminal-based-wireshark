#ifndef LIB_H
#define LIB_H

#define DLT_EN10MB_HDR_SIZE 14 // ONLY FOR DLT_EN10MB??? 

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

#include <time.h>
#include <unistd.h>
#include <sys/select.h>
#include <sys/poll.h>
#include <sys/types.h>
#include <stdint.h>


#include <pcap.h>
#include <pcap/pcap.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>

#include<netinet/tcp.h>
#include <netinet/in.h>
#include <net/if_arp.h>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <signal.h>
#include <net/ethernet.h> // struct ether_header
#include <inttypes.h>

#include <features.h>


typedef struct packetHandlerData{
    long long int totalPackets;
    int linkLayerType;
}packetHandlerData_t;

#endif