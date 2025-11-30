#include "phase2.h"


#define IP_DF 0x4000
#define IP_MF 0x2000

void printLinkLayer(packetHandlerData_t* pktData, const struct pcap_pkthdr *pkthdr, const __u_char* packet){
    int linkLayerType = pktData->linkLayerType;
    const char* linkLayerName = pcap_datalink_val_to_name(linkLayerType);
    // printf("[DEBUG] - link layer HDR name: %s\n", linkLayerName);
    
    switch(linkLayerType){
        case DLT_EN10MB:{
            // handle has ethernet header type for L2
            ethernet_header_t* l2Hdr = (ethernet_header_t*)(packet);
            printf("L2 : %s - Ethernet | Src MAC : %02x:%02x:%02x:%02x:%02x:%02x | Dst MAC : %02x:%02x:%02x:%02x:%02x:%02x | Ether type : ",
                linkLayerName, 
                l2Hdr->ether_shost[0], l2Hdr->ether_shost[1],l2Hdr->ether_shost[2], l2Hdr->ether_shost[3], l2Hdr->ether_shost[4], l2Hdr->ether_shost[5], 
                l2Hdr->ether_dhost[0], l2Hdr->ether_dhost[1], l2Hdr->ether_dhost[2], l2Hdr->ether_dhost[3], l2Hdr->ether_dhost[4], l2Hdr->ether_dhost[5]
            );
            
            uint16_t ether_type = ntohs(l2Hdr->ether_type);
            switch (ether_type){
                case 0x0800:{
                    printf("0x0800 - IPv4\n");
                    printIPv4HeaderOnwards(packet, (int)pkthdr->caplen);
                    break;
                }
                case 0x0806:{
                    printf("0x0806 - ARP\n");
                    printARPHeader(packet, (int)pkthdr->caplen);
                    break;
                }
                case 0x86DD:{
                    printf("0x86DD - IPv6\n");
                    printIPv6HeaderOnwards(packet, (int)pkthdr->caplen);
                    break;
                }
                default:{
                    printf("0x%04x - Unknown ether type\n", l2Hdr->ether_type);
                    break;
                }
            }            
            break;
        }
        case DLT_BLUETOOTH_HCI_H4_WITH_PHDR: {
            // handle has bluethooth L2 header type
            printf("L2 : %s - Bluetooth-HCI-H4 | Will deocde soon!\n", linkLayerName);
            
            break;
        }

        default:{
            printf("Unrecognized link layer type!\n");
            break;
        }
    }
    printf("\n");
}

void printIPv4HeaderOnwards(const __u_char* packet, int caplen){
    // AI GENERATED FUNCTION
    // Safety check: Ensure enough data for Ethernet + IPv4 header
    if (caplen < sizeof(ethernet_header_t) + sizeof(struct iphdr)) {
        printf("L3: IPv4 header truncated\n");
        return;
    }
    
    const __u_char* ipv4_start = packet + sizeof(ethernet_header_t);
    const struct iphdr* ip_hdr = (const struct iphdr*)ipv4_start;
    
    // Dest IP
    char dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_hdr->daddr, dst_ip, sizeof(dst_ip));
    
    // Src IP
    char src_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip_hdr->saddr, src_ip, sizeof(src_ip));
    
    // Protocol     
    const char* proto_str;
    switch (ip_hdr->protocol) {
        case IPPROTO_TCP: proto_str = "TCP"; break;
        case IPPROTO_UDP: proto_str = "UDP"; break;
        default: proto_str = "Unknown"; break;
    }
    
    // TTL
    uint8_t ttl = ip_hdr->ttl;
    
    // Packet ID
    uint16_t id = ntohs(ip_hdr->id);
    
    // Total Length
    uint16_t total_len = ntohs(ip_hdr->tot_len);
    
    // Header Length
    uint8_t hdr_len = ip_hdr->ihl * 4;
    
    // Flags
    uint16_t flags_frag = ntohs(ip_hdr->frag_off);
    char flags_str[16] = "";
    if (flags_frag & IP_DF) strcat(flags_str, "DF ");
    if (flags_frag & IP_MF) strcat(flags_str, "MF ");
    if (strlen(flags_str) == 0) strcpy(flags_str, "None");
    else flags_str[strlen(flags_str) - 1] = '\0'; // Remove trailing space
    
    printf("L3 - IPv4 | Src IP: %s | Dst IP: %s | Protocol: %s | TTL: %u | Packet ID: %u | Total Length: %u | Header Length: %u | Flags: %s\n",
           src_ip, dst_ip, proto_str, ttl, id, total_len, hdr_len, flags_str);

    // Print L4 - Transport Layer Headers for TCP and UDP       
    if (strcmp(proto_str, "TCP")==0){
        printTCPHeader(packet, caplen, hdr_len);
    }

    else if (strcmp(proto_str, "UDP")==0){
        // AI GENERATED BLOCK
        printUDPHeader(packet, caplen, hdr_len);
    }

    printLayer7(packet, caplen, hdr_len);
}

void printIPv6HeaderOnwards(const __u_char* packet, int caplen){
    // Safety check: Ensure enough data for Ethernet + IPv6 header
    if (caplen < sizeof(ethernet_header_t) + sizeof(struct ip6_hdr)) {
        printf("L3: IPv6 header truncated\n");
        return;
    }
    
    const __u_char* ipv6_start = packet + sizeof(ethernet_header_t);
    const struct ip6_hdr* ip6_hdr = (const struct ip6_hdr*)ipv6_start;
    
    // Source IP
    char src_ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &ip6_hdr->ip6_src, src_ip, sizeof(src_ip));
    
    // Destination IP
    char dst_ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &ip6_hdr->ip6_dst, dst_ip, sizeof(dst_ip));
    
    // Next Header
    const char* next_hdr_str;
    switch (ip6_hdr->ip6_nxt) {
        case IPPROTO_TCP: next_hdr_str = "TCP"; break;
        case IPPROTO_UDP: next_hdr_str = "UDP"; break;
        default: next_hdr_str = "Unknown"; break;
    }
    
    // Hop Limit
    uint8_t hop_limit = ip6_hdr->ip6_hlim;
    
    // Traffic Class
    uint8_t traffic_class = (ntohl(ip6_hdr->ip6_flow) >> 20) & 0xFF;
    
    // Flow Label
    uint32_t flow_label = ntohl(ip6_hdr->ip6_flow) & 0xFFFFF;
    
    // Payload Length
    uint16_t payload_len = ntohs(ip6_hdr->ip6_plen);
    
    printf("L3 - IPv6 | Src IP: %s | Dst IP: %s | Next Header: %s | Hop Limit: %u | Traffic Class: 0x%02x | Flow Label: 0x%05x | Payload Length: %u\n",
           src_ip, dst_ip, next_hdr_str, hop_limit, traffic_class, flow_label, payload_len);

    if (strcmp(next_hdr_str, "TCP")==0){
        printTCPHeader(packet, caplen, sizeof(struct ip6_hdr));
    }
    else if (strcmp(next_hdr_str, "UDP")==0){
        printUDPHeader(packet, caplen, sizeof(struct ip6_hdr));
    }

    printLayer7(packet, caplen, sizeof(struct ip6_hdr));
}

void printARPHeader(const __u_char* packet, int caplen){
    // Safety check: Ensure enough data for Ethernet + ARP header (28 bytes min)
    if (caplen < sizeof(ethernet_header_t) + sizeof(struct arphdr) + 20) {  // 20 for MAC/IP data
        printf("L3: ARP header truncated\n");
        return;
    }
    
    const __u_char* arp_start = packet + sizeof(ethernet_header_t);
    const struct arphdr* arp_hdr = (const struct arphdr*)arp_start;
    const __u_char* arp_data = arp_start + sizeof(struct arphdr);
    
    // Operation
    uint16_t op = ntohs(arp_hdr->ar_op);
    const char* op_str;
    switch (op) {
        case ARPOP_REQUEST: op_str = "Request"; break;
        case ARPOP_REPLY: op_str = "Reply"; break;
        default: op_str = "Unknown"; break;
    }
    
    // Sender MAC
    char sender_mac[18];
    sprintf(sender_mac, "%02x:%02x:%02x:%02x:%02x:%02x",
            arp_data[0], arp_data[1], arp_data[2], arp_data[3], arp_data[4], arp_data[5]);
    
    // Sender IP
    char sender_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, arp_data + 6, sender_ip, sizeof(sender_ip));
    
    // Target MAC
    char target_mac[18];
    sprintf(target_mac, "%02x:%02x:%02x:%02x:%02x:%02x",
            arp_data[10], arp_data[11], arp_data[12], arp_data[13], arp_data[14], arp_data[15]);
    
    // Target IP
    char target_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, arp_data + 16, target_ip, sizeof(target_ip));
    
    // Hardware Type, Length, Protocol Type, Length
    uint16_t htype = ntohs(arp_hdr->ar_hrd);
    uint8_t hlen = arp_hdr->ar_hln;
    uint16_t ptype = ntohs(arp_hdr->ar_pro);
    uint8_t plen = arp_hdr->ar_pln;
    
    printf("\nL3 - ARP | Operation: %u (%s) | Sender MAC: %s | Sender IP: %s | Target MAC: %s | Target IP: %s | HW Type: %u | HW Len: %u | Proto Type: 0x%04x | Proto Len: %u\n",
           op, op_str, sender_mac, sender_ip, target_mac, target_ip, htype, hlen, ptype, plen);
}

void printTCPHeader(const __u_char* packet, int caplen, int hdr_len){
    if (caplen < sizeof(ethernet_header_t) + hdr_len + 20){
        printf("L4 (TCP) Header truncated...\n");
        return;
    }

    const __u_char* tcpHeaderStart = packet + sizeof(ethernet_header_t) + hdr_len;
    const struct tcphdr* tcp_hdr = (const struct tcphdr*)tcpHeaderStart;
    
    uint16_t src_port = ntohs(tcp_hdr->source);
    uint16_t dst_port = ntohs(tcp_hdr->dest);

    // Identify common ports
    const char* src_port_name = "";
    const char* dst_port_name = "";
    switch (src_port) {
        case 80: src_port_name = "(HTTP)"; break;
        case 443: src_port_name = "(HTTPS)"; break;
        case 53: src_port_name = "(DNS)"; break;
        default: src_port_name = ""; break;
    }
    switch (dst_port) {
        case 80: dst_port_name = "(HTTP)"; break;
        case 443: dst_port_name = "(HTTPS)"; break;
        case 53: dst_port_name = "(DNS)"; break;
        default: dst_port_name = ""; break;
    }

    uint32_t seq = ntohl(tcp_hdr->seq);
    uint32_t ack_seq = ntohl(tcp_hdr->ack_seq);

    // Flags
    char flags[64] = "";
    if (tcp_hdr->syn) strcat(flags, "SYN ");
    if (tcp_hdr->ack) strcat(flags, "ACK ");
    if (tcp_hdr->fin) strcat(flags, "FIN ");
    if (tcp_hdr->rst) strcat(flags, "RST ");
    if (tcp_hdr->psh) strcat(flags, "PSH ");
    if (tcp_hdr->urg) strcat(flags, "URG ");
    if (strlen(flags) == 0) strcpy(flags, "None");
    else flags[strlen(flags) - 1] = '\0'; // Remove trailing space

    uint16_t window = ntohs(tcp_hdr->window);
    uint16_t checksum = ntohs(tcp_hdr->check);
    uint8_t tcp_hdr_len = tcp_hdr->doff * 4;

    printf("L4 - TCP | Src Port: %u %s | Dst Port: %u %s | Seq: %u | Ack: %u | Flags: [%s] | Window: %u | Checksum: 0x%04x | Header Len: %u\n",
        src_port, src_port_name, dst_port, dst_port_name, seq, ack_seq, flags, window, checksum, tcp_hdr_len);
}


void printUDPHeader(const __u_char* packet, int caplen, int hdr_len){
    if (caplen < sizeof(ethernet_header_t) + hdr_len + 8) {
        printf("L4 (UDP) Header truncated...\n");
        return;
    }

    const __u_char* udpHeaderStart = packet + sizeof(ethernet_header_t) + hdr_len;
    const struct udphdr* udp_hdr = (const struct udphdr*)udpHeaderStart;

    uint16_t src_port = ntohs(udp_hdr->source);
    uint16_t dst_port = ntohs(udp_hdr->dest);

    // Identify common ports
    const char* src_port_name = "";
    const char* dst_port_name = "";
    switch (src_port) {
        case 80: src_port_name = "(HTTP)"; break;
        case 443: src_port_name = "(HTTPS)"; break;
        case 53: src_port_name = "(DNS)"; break;
        default: src_port_name = ""; break;
    }
    switch (dst_port) {
        case 80: dst_port_name = "(HTTP)"; break;
        case 443: dst_port_name = "(HTTPS)"; break;
        case 53: dst_port_name = "(DNS)"; break;
        default: dst_port_name = ""; break;
    }

    uint16_t len = ntohs(udp_hdr->len);
    uint16_t checksum = ntohs(udp_hdr->check);

    printf("L4 - UDP | Src Port: %u %s | Dst Port: %u %s | Length: %u | Checksum: 0x%04x\n",
        src_port, src_port_name, dst_port, dst_port_name, len, checksum);
}


void printLayer7(const __u_char* packet, int caplen, int hdr_len){
    // Find transport header
    const __u_char* l4_start = packet + sizeof(ethernet_header_t) + hdr_len;
    uint16_t src_port = 0, dst_port = 0;
    uint8_t l4_hdr_len = 0;
    int l4_type = -1; // 0=TCP, 1=UDP
    // Try TCP first
    const struct tcphdr* tcp_hdr = (const struct tcphdr*)l4_start;
    if (caplen >= sizeof(ethernet_header_t) + hdr_len + 20 && (tcp_hdr->doff >= 5 && tcp_hdr->doff <= 15)) {
        l4_type = 0;
        src_port = ntohs(tcp_hdr->source);
        dst_port = ntohs(tcp_hdr->dest);
        l4_hdr_len = tcp_hdr->doff * 4;
    } else {
        // Try UDP
        const struct udphdr* udp_hdr = (const struct udphdr*)l4_start;
        if (caplen >= sizeof(ethernet_header_t) + hdr_len + 8) {
            l4_type = 1;
            src_port = ntohs(udp_hdr->source);
            dst_port = ntohs(udp_hdr->dest);
            l4_hdr_len = 8;
        }
    }
    if (l4_type == -1) {
        printf("L7: Could not identify TCP/UDP header\n");
        return;
    }
    // Application protocol detection
    const char* app_proto = "Unknown";
    switch (src_port) {
        case 80: case 8080: case 8000: app_proto = "HTTP"; break;
        case 443: app_proto = "HTTPS"; break;
        case 53: app_proto = "DNS"; break;
        default: break;
    }
    switch (dst_port) {
        case 80: case 8080: case 8000: app_proto = "HTTP"; break;
        case 443: app_proto = "HTTPS"; break;
        case 53: app_proto = "DNS"; break;
        default: break;
    }
    // Payload calculation
    int payload_offset = sizeof(ethernet_header_t) + hdr_len + l4_hdr_len;
    int payload_len = caplen - payload_offset;
    if (payload_len <= 0) {
        printf("L7 - %s | No payload\n", app_proto);
        return;
    }
    printf("L7 - %s | Payload Length: %d\n", app_proto, payload_len);
    int dump_len = payload_len > 64 ? 64 : payload_len;
    const __u_char* payload = packet + payload_offset;
    printf("Hex Dump (first %d bytes):\n", dump_len);
    for (int i = 0; i < dump_len; i += 16) {
        printf("  %04x  ", i);
        // Hex part
        for (int j = 0; j < 16; ++j) {
            if (i + j < dump_len)
                printf("%02x ", payload[i + j]);
            else
                printf("   ");
        }
        printf(" ");
        // ASCII part
        for (int j = 0; j < 16; ++j) {
            if (i + j < dump_len) {
                unsigned char c = payload[i + j];
                printf("%c", (c >= 32 && c <= 126) ? c : '.');
            }
        }
        printf("\n");
    }
}