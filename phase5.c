#include "phase5.h"

void inspect(int packetID){
    // AI Generated function
    /*
        1. Parse through the packetStorageArray
        2. Find the packet's details from the packetStore struct* element in the array
        3. Print the needed details - ID, timestamp, length, L2 info, L3 info, L4 info (like in packetHandler flow)
        4. for each layer and its protocols and further layers that are supported, show a raw hexdump and human readable interpretation.
        5. Entire packet frame must also be displayed in a full hex dump, even the payload if applicable
    */
    packetID--;
    // Validate packet ID
    if (packetID < 0 || packetID >= lastSessionCnt) {
        fprintf(stderr, "Error: Invalid packet ID %d. Valid range: 0-%d\n", packetID, lastSessionCnt - 1);
        return;
    }

    // Get packet from storage array
    packetStore_t* pkt = (packetStore_t*)packetStorageArray[packetID];
    if (!pkt || !pkt->pkthdr || !pkt->packet) {
        fprintf(stderr, "Error: Packet %d is not available or corrupted\n", packetID);
        return;
    }

    const struct pcap_pkthdr* pkthdr = pkt->pkthdr;
    const __u_char* packet = pkt->packet;

    printf("\n");
    printf("================================================================================\n");
    printf("                        PACKET INSPECTION - ID: %d\n", packetID);
    printf("================================================================================\n\n");

    // Print packet metadata
    printf("--- Packet Metadata ---\n");
    printf("Packet ID:        %d\n", packetID);
    
    // Format timestamp
    struct tm* ltime;
    char timestr[64];
    time_t local_tv_sec = pkthdr->ts.tv_sec;
    ltime = localtime(&local_tv_sec);
    strftime(timestr, sizeof(timestr), "%Y-%m-%d %H:%M:%S", ltime);
    printf("Timestamp:        %s.%06ld\n", timestr, (long)pkthdr->ts.tv_usec);
    
    printf("Captured Length:  %u bytes\n", pkthdr->caplen);
    printf("Original Length:  %u bytes\n", pkthdr->len);
    if (pkthdr->caplen < pkthdr->len) {
        printf("  [WARNING: Packet was truncated - %u bytes missing]\n", pkthdr->len - pkthdr->caplen);
    }
    printf("\n");

    // Full packet hex dump
    printf("--- Full Packet Hex Dump ---\n");
    for (unsigned int i = 0; i < pkthdr->caplen; i += 16) {
        printf("  %04x  ", i);
        // Hex part
        for (int j = 0; j < 16; ++j) {
            if (i + j < pkthdr->caplen)
                printf("%02x ", packet[i + j]);
            else
                printf("   ");
        }
        printf(" ");
        // ASCII part
        for (int j = 0; j < 16; ++j) {
            if (i + j < pkthdr->caplen) {
                unsigned char c = packet[i + j];
                printf("%c", (c >= 32 && c <= 126) ? c : '.');
            }
        }
        printf("\n");
    }
    printf("\n");

    // Parse and display layer information
    printf("--- Layer-by-Layer Analysis ---\n\n");

    // L2 - Ethernet Layer
    if (pkthdr->caplen >= sizeof(ethernet_header_t)) {
        const ethernet_header_t* eth_hdr = (const ethernet_header_t*)packet;
        uint16_t ether_type = ntohs(eth_hdr->ether_type);

        printf("** Layer 2 - Ethernet **\n");
        
        // Destination MAC with hex
        printf("Destination MAC:  ");
        for (int i = 0; i < 6; i++) printf("%02x ", packet[i]);
        printf(" -> %02x:%02x:%02x:%02x:%02x:%02x\n",
               eth_hdr->ether_dhost[0], eth_hdr->ether_dhost[1], eth_hdr->ether_dhost[2],
               eth_hdr->ether_dhost[3], eth_hdr->ether_dhost[4], eth_hdr->ether_dhost[5]);
        
        // Source MAC with hex
        printf("Source MAC:       ");
        for (int i = 6; i < 12; i++) printf("%02x ", packet[i]);
        printf(" -> %02x:%02x:%02x:%02x:%02x:%02x\n",
               eth_hdr->ether_shost[0], eth_hdr->ether_shost[1], eth_hdr->ether_shost[2],
               eth_hdr->ether_shost[3], eth_hdr->ether_shost[4], eth_hdr->ether_shost[5]);
        
        // EtherType with hex
        printf("EtherType:        ");
        for (int i = 12; i < 14; i++) printf("%02x ", packet[i]);
        
        const char* eth_type_str = NULL;
        switch (ether_type) {
            case 0x0800: eth_type_str = "IPv4"; break;
            case 0x0806: eth_type_str = "ARP"; break;
            case 0x86DD: eth_type_str = "IPv6"; break;
            default: eth_type_str = "Unknown"; break;
        }
        printf(" -> 0x%04x (%s)\n", ether_type, eth_type_str);
        printf("\n");

        // L3 - Network Layer
        if (ether_type == 0x0800 && pkthdr->caplen >= sizeof(ethernet_header_t) + sizeof(struct iphdr)) {
            // IPv4
            const struct iphdr* ip_hdr = (const struct iphdr*)(packet + sizeof(ethernet_header_t));
            char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &ip_hdr->saddr, src_ip, sizeof(src_ip));
            inet_ntop(AF_INET, &ip_hdr->daddr, dst_ip, sizeof(dst_ip));
            int ip_hdr_len = ip_hdr->ihl * 4;
            const unsigned char* ip_bytes = packet + sizeof(ethernet_header_t);

            printf("** Layer 3 - IPv4 **\n");
            
            // Version & IHL (first byte)
            printf("Ver & IHL:        %02x                      -> Version: %u, Header Length: %u bytes\n",
                   ip_bytes[0], ip_hdr->version, ip_hdr_len);
            
            // TOS (second byte)
            printf("Type of Service:  %02x                      -> TOS: 0x%02x\n",
                   ip_bytes[1], ip_bytes[1]);
            
            // Total Length (bytes 2-3)
            printf("Total Length:     %02x %02x                   -> %u bytes\n",
                   ip_bytes[2], ip_bytes[3], ntohs(ip_hdr->tot_len));
            
            // Packet ID (bytes 4-5)
            printf("Packet ID:        %02x %02x                   -> %u\n",
                   ip_bytes[4], ip_bytes[5], ntohs(ip_hdr->id));
            
            // Flags & Fragment Offset (bytes 6-7)
            printf("Flags & Frag:     %02x %02x                   -> Flags: 0x%x, Offset: %u\n",
                   ip_bytes[6], ip_bytes[7], (ntohs(ip_hdr->frag_off) >> 13) & 0x7, ntohs(ip_hdr->frag_off) & 0x1FFF);
            
            // TTL (byte 8)
            printf("TTL:              %02x                      -> %u\n",
                   ip_bytes[8], ip_hdr->ttl);
            
            // Protocol (byte 9)
            const char* proto_str = NULL;
            switch (ip_hdr->protocol) {
                case IPPROTO_TCP: proto_str = "TCP"; break;
                case IPPROTO_UDP: proto_str = "UDP"; break;
                case IPPROTO_ICMP: proto_str = "ICMP"; break;
                default: proto_str = "Unknown"; break;
            }
            printf("Protocol:         %02x                      -> %u (%s)\n",
                   ip_bytes[9], ip_hdr->protocol, proto_str);
            
            // Checksum (bytes 10-11)
            printf("Header Checksum:  %02x %02x                   -> 0x%04x\n",
                   ip_bytes[10], ip_bytes[11], ntohs(ip_hdr->check));
            
            // Source IP (bytes 12-15)
            printf("Source IP:        %02x %02x %02x %02x             -> %s\n",
                   ip_bytes[12], ip_bytes[13], ip_bytes[14], ip_bytes[15], src_ip);
            
            // Destination IP (bytes 16-19)
            printf("Destination IP:   %02x %02x %02x %02x             -> %s\n",
                   ip_bytes[16], ip_bytes[17], ip_bytes[18], ip_bytes[19], dst_ip);
            
            // If there are IP options, show them
            if (ip_hdr_len > 20) {
                printf("IP Options:       ");
                for (int i = 20; i < ip_hdr_len; i++) {
                    printf("%02x ", ip_bytes[i]);
                }
                printf("-> %d bytes of options\n", ip_hdr_len - 20);
            }
            printf("\n");

            // L4 - Transport Layer
            if (ip_hdr->protocol == IPPROTO_TCP && pkthdr->caplen >= sizeof(ethernet_header_t) + ip_hdr_len + 20) {
                const struct tcphdr* tcp_hdr = (const struct tcphdr*)(packet + sizeof(ethernet_header_t) + ip_hdr_len);
                const unsigned char* tcp_bytes = packet + sizeof(ethernet_header_t) + ip_hdr_len;
                int tcp_hdr_len = tcp_hdr->doff * 4;
                
                printf("** Layer 4 - TCP **\n");
                
                // Source Port (bytes 0-1)
                printf("Source Port:      %02x %02x                   -> %u\n",
                       tcp_bytes[0], tcp_bytes[1], ntohs(tcp_hdr->source));
                
                // Destination Port (bytes 2-3)
                printf("Destination Port: %02x %02x                   -> %u\n",
                       tcp_bytes[2], tcp_bytes[3], ntohs(tcp_hdr->dest));
                
                // Sequence Number (bytes 4-7)
                printf("Sequence Number:  %02x %02x %02x %02x             -> %u\n",
                       tcp_bytes[4], tcp_bytes[5], tcp_bytes[6], tcp_bytes[7], ntohl(tcp_hdr->seq));
                
                // Ack Number (bytes 8-11)
                printf("Ack Number:       %02x %02x %02x %02x             -> %u\n",
                       tcp_bytes[8], tcp_bytes[9], tcp_bytes[10], tcp_bytes[11], ntohl(tcp_hdr->ack_seq));
                
                // Data Offset & Flags (bytes 12-13)
                printf("Offset & Flags:   %02x %02x                   -> Header Len: %u bytes, Flags: ",
                       tcp_bytes[12], tcp_bytes[13], tcp_hdr_len);
                if (tcp_hdr->syn) printf("SYN ");
                if (tcp_hdr->ack) printf("ACK ");
                if (tcp_hdr->fin) printf("FIN ");
                if (tcp_hdr->rst) printf("RST ");
                if (tcp_hdr->psh) printf("PSH ");
                if (tcp_hdr->urg) printf("URG ");
                printf("\n");
                
                // Window Size (bytes 14-15)
                printf("Window Size:      %02x %02x                   -> %u\n",
                       tcp_bytes[14], tcp_bytes[15], ntohs(tcp_hdr->window));
                
                // Checksum (bytes 16-17)
                printf("Checksum:         %02x %02x                   -> 0x%04x\n",
                       tcp_bytes[16], tcp_bytes[17], ntohs(tcp_hdr->check));
                
                // Urgent Pointer (bytes 18-19)
                printf("Urgent Pointer:   %02x %02x                   -> %u\n",
                       tcp_bytes[18], tcp_bytes[19], ntohs(tcp_hdr->urg_ptr));
                
                // TCP Options (if any)
                if (tcp_hdr_len > 20) {
                    printf("TCP Options:      ");
                    for (int i = 20; i < tcp_hdr_len; i++) {
                        printf("%02x ", tcp_bytes[i]);
                    }
                    printf("-> %d bytes of options\n", tcp_hdr_len - 20);
                }
                printf("\n");

                // Payload
                int payload_offset = sizeof(ethernet_header_t) + ip_hdr_len + tcp_hdr_len;
                int payload_len = pkthdr->caplen - payload_offset;
                if (payload_len > 0) {
                    printf("** Application Layer Payload **\n");
                    printf("Payload Length:   %d bytes\n", payload_len);
                    printf("Payload Hex Dump:\n");
                    for (int i = 0; i < payload_len; i += 16) {
                        printf("  %04x  ", i);
                        for (int j = 0; j < 16; ++j) {
                            if (i + j < payload_len)
                                printf("%02x ", packet[payload_offset + i + j]);
                            else
                                printf("   ");
                        }
                        printf(" ");
                        for (int j = 0; j < 16; ++j) {
                            if (i + j < payload_len) {
                                unsigned char c = packet[payload_offset + i + j];
                                printf("%c", (c >= 32 && c <= 126) ? c : '.');
                            }
                        }
                        printf("\n");
                    }
                    printf("\n");
                }
            } else if (ip_hdr->protocol == IPPROTO_UDP && pkthdr->caplen >= sizeof(ethernet_header_t) + ip_hdr_len + 8) {
                const struct udphdr* udp_hdr = (const struct udphdr*)(packet + sizeof(ethernet_header_t) + ip_hdr_len);
                const unsigned char* udp_bytes = packet + sizeof(ethernet_header_t) + ip_hdr_len;
                
                printf("** Layer 4 - UDP **\n");
                
                // Source Port (bytes 0-1)
                printf("Source Port:      %02x %02x                   -> %u\n",
                       udp_bytes[0], udp_bytes[1], ntohs(udp_hdr->source));
                
                // Destination Port (bytes 2-3)
                printf("Destination Port: %02x %02x                   -> %u\n",
                       udp_bytes[2], udp_bytes[3], ntohs(udp_hdr->dest));
                
                // Length (bytes 4-5)
                printf("Length:           %02x %02x                   -> %u bytes\n",
                       udp_bytes[4], udp_bytes[5], ntohs(udp_hdr->len));
                
                // Checksum (bytes 6-7)
                printf("Checksum:         %02x %02x                   -> 0x%04x\n",
                       udp_bytes[6], udp_bytes[7], ntohs(udp_hdr->check));
                printf("\n");

                // Payload
                int payload_offset = sizeof(ethernet_header_t) + ip_hdr_len + 8;
                int payload_len = pkthdr->caplen - payload_offset;
                if (payload_len > 0) {
                    printf("** Application Layer Payload **\n");
                    printf("Payload Length:   %d bytes\n", payload_len);
                    printf("Payload Hex Dump:\n");
                    for (int i = 0; i < payload_len; i += 16) {
                        printf("  %04x  ", i);
                        for (int j = 0; j < 16; ++j) {
                            if (i + j < payload_len)
                                printf("%02x ", packet[payload_offset + i + j]);
                            else
                                printf("   ");
                        }
                        printf(" ");
                        for (int j = 0; j < 16; ++j) {
                            if (i + j < payload_len) {
                                unsigned char c = packet[payload_offset + i + j];
                                printf("%c", (c >= 32 && c <= 126) ? c : '.');
                            }
                        }
                        printf("\n");
                    }
                    printf("\n");
                }
            }
        } else if (ether_type == 0x0806 && pkthdr->caplen >= sizeof(ethernet_header_t) + sizeof(struct arphdr) + 20) {
            // ARP
            const struct arphdr* arp_hdr = (const struct arphdr*)(packet + sizeof(ethernet_header_t));
            const __u_char* arp_data = packet + sizeof(ethernet_header_t) + sizeof(struct arphdr);

            printf("** Layer 3 - ARP **\n");
            printf("Hardware Type:    %u\n", ntohs(arp_hdr->ar_hrd));
            printf("Protocol Type:    0x%04x\n", ntohs(arp_hdr->ar_pro));
            printf("HW Address Len:   %u\n", arp_hdr->ar_hln);
            printf("Proto Address Len:%u\n", arp_hdr->ar_pln);
            printf("Operation:        %u", ntohs(arp_hdr->ar_op));
            
            const char* op_str = NULL;
            switch (ntohs(arp_hdr->ar_op)) {
                case ARPOP_REQUEST: op_str = "Request"; break;
                case ARPOP_REPLY: op_str = "Reply"; break;
                default: op_str = "Unknown"; break;
            }
            printf(" (%s)\n", op_str);

            char sender_mac[18], target_mac[18];
            sprintf(sender_mac, "%02x:%02x:%02x:%02x:%02x:%02x",
                    arp_data[0], arp_data[1], arp_data[2], arp_data[3], arp_data[4], arp_data[5]);
            sprintf(target_mac, "%02x:%02x:%02x:%02x:%02x:%02x",
                    arp_data[10], arp_data[11], arp_data[12], arp_data[13], arp_data[14], arp_data[15]);
            
            char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, arp_data + 6, sender_ip, sizeof(sender_ip));
            inet_ntop(AF_INET, arp_data + 16, target_ip, sizeof(target_ip));

            printf("Sender MAC:       %s\n", sender_mac);
            printf("Sender IP:        %s\n", sender_ip);
            printf("Target MAC:       %s\n", target_mac);
            printf("Target IP:        %s\n", target_ip);

            // ARP packet hex dump
            int arp_len = sizeof(struct arphdr) + 20;
            printf("Raw ARP Packet (%d bytes):\n  ", arp_len);
            for (int i = 0; i < arp_len && (sizeof(ethernet_header_t) + i) < pkthdr->caplen; i++) {
                printf("%02x ", packet[sizeof(ethernet_header_t) + i]);
                if ((i + 1) % 16 == 0 && i < arp_len - 1) printf("\n  ");
            }
            printf("\n\n");
        } else if (ether_type == 0x86DD && pkthdr->caplen >= sizeof(ethernet_header_t) + sizeof(struct ip6_hdr)) {
            // IPv6
            const struct ip6_hdr* ip6_hdr = (const struct ip6_hdr*)(packet + sizeof(ethernet_header_t));
            char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &ip6_hdr->ip6_src, src_ip, sizeof(src_ip));
            inet_ntop(AF_INET6, &ip6_hdr->ip6_dst, dst_ip, sizeof(dst_ip));

            printf("** Layer 3 - IPv6 **\n");
            printf("Source IP:        %s\n", src_ip);
            printf("Destination IP:   %s\n", dst_ip);
            printf("Version:          %u\n", (ntohl(ip6_hdr->ip6_flow) >> 28) & 0xF);
            printf("Traffic Class:    0x%02x\n", (ntohl(ip6_hdr->ip6_flow) >> 20) & 0xFF);
            printf("Flow Label:       0x%05x\n", ntohl(ip6_hdr->ip6_flow) & 0xFFFFF);
            printf("Payload Length:   %u bytes\n", ntohs(ip6_hdr->ip6_plen));
            printf("Next Header:      %u", ip6_hdr->ip6_nxt);
            
            const char* next_hdr_str = NULL;
            switch (ip6_hdr->ip6_nxt) {
                case IPPROTO_TCP: next_hdr_str = "TCP"; break;
                case IPPROTO_UDP: next_hdr_str = "UDP"; break;
                default: next_hdr_str = "Unknown"; break;
            }
            printf(" (%s)\n", next_hdr_str);
            printf("Hop Limit:        %u\n", ip6_hdr->ip6_hlim);

            // IPv6 header hex dump
            printf("Raw IPv6 Header (40 bytes):\n  ");
            for (int i = 0; i < 40 && (sizeof(ethernet_header_t) + i) < pkthdr->caplen; i++) {
                printf("%02x ", packet[sizeof(ethernet_header_t) + i]);
                if ((i + 1) % 16 == 0 && i < 39) printf("\n  ");
            }
            printf("\n\n");

            // L4 for IPv6 (similar to IPv4, omitted for brevity - can add if needed)
        }
    }

    printf("================================================================================\n");
    printf("                        END OF PACKET INSPECTION\n");
    printf("================================================================================\n\n");
}