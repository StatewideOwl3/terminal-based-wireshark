#include "phase3.h"

volatile int HTTPFilterSet = 0;
volatile int HTTPSFilterSet = 0;
volatile int DNSFilterSet =0;

void printSupportedFilters(){
    // AI GENERATED FUNCTION
    /*
        Complete this function to print the available filter types available.
        I want a numbered list in this order, each one on a new line: TCP, UDP, ARP, HTTP, HTTPS, DNS
    */
    printf("Supported Filters:\n");
    printf("1. TCP\n");
    printf("2. UDP\n");
    printf("3. ARP\n");
    printf("4. HTTP\n");
    printf("5. HTTPS\n");
    printf("6. DNS\n");
}

int filterPacket(packetHandlerData_t* handlerData, const struct pcap_pkthdr* pkthdr, const __u_char* packet){
    // One of HTTPFilterSet, HTTPS..., DNS... is set
    // Find which one is set, and check if the packet has the needed application layer header

    // AI GENERATED BLOCK
    if (HTTPFilterSet){
        HTTPFilterSet = 0;
        // Packet needs to have L7 as HTTP. Check and return 1 if it does
        // First ensure we have Ethernet header
        if (pkthdr->caplen < sizeof(ethernet_header_t)) return 0;
        
        const ethernet_header_t* eth_hdr = (const ethernet_header_t*)packet;
        uint16_t ether_type = ntohs(eth_hdr->ether_type);
        
        // Only check IPv4 packets for HTTP
        if (ether_type == 0x0800) {
            if (pkthdr->caplen < sizeof(ethernet_header_t) + sizeof(struct iphdr)) return 0;
            
            const struct iphdr* ip_hdr = (const struct iphdr*)(packet + sizeof(ethernet_header_t));
            if (ip_hdr->protocol == IPPROTO_TCP) {
                int ip_hdr_len = ip_hdr->ihl * 4;
                if (pkthdr->caplen < sizeof(ethernet_header_t) + ip_hdr_len + 20) return 0;
                
                const struct tcphdr* tcp_hdr = (const struct tcphdr*)(packet + sizeof(ethernet_header_t) + ip_hdr_len);
                int tcp_hdr_len = tcp_hdr->doff * 4;
                int payload_offset = sizeof(ethernet_header_t) + ip_hdr_len + tcp_hdr_len;
                
                if (pkthdr->caplen > payload_offset) {
                    const char* payload = (const char*)(packet + payload_offset);
                    int payload_len = pkthdr->caplen - payload_offset;
                    
                    // Check for HTTP request methods or response
                    if (payload_len >= 4 && (strncmp(payload, "GET ", 4) == 0 ||
                                           strncmp(payload, "POST", 4) == 0 ||
                                           strncmp(payload, "PUT ", 4) == 0 ||
                                           strncmp(payload, "HEAD", 4) == 0)) return 1;
                    if (payload_len >= 5 && strncmp(payload, "HTTP/", 5) == 0) return 1;
                }
            }
        }
        return 0;
    }
    else if (HTTPSFilterSet){
        HTTPSFilterSet = 0;
        // Packet needs to have L7 as HTTPS. Check and return 1 if it does
        if (pkthdr->caplen < sizeof(ethernet_header_t)) return 0;
        
        const ethernet_header_t* eth_hdr = (const ethernet_header_t*)packet;
        uint16_t ether_type = ntohs(eth_hdr->ether_type);
        
        if (ether_type == 0x0800) {
            if (pkthdr->caplen < sizeof(ethernet_header_t) + sizeof(struct iphdr)) return 0;
            
            const struct iphdr* ip_hdr = (const struct iphdr*)(packet + sizeof(ethernet_header_t));
            if (ip_hdr->protocol == IPPROTO_TCP) {
                int ip_hdr_len = ip_hdr->ihl * 4;
                if (pkthdr->caplen < sizeof(ethernet_header_t) + ip_hdr_len + 20) return 0;
                
                const struct tcphdr* tcp_hdr = (const struct tcphdr*)(packet + sizeof(ethernet_header_t) + ip_hdr_len);
                uint16_t src_port = ntohs(tcp_hdr->source);
                uint16_t dst_port = ntohs(tcp_hdr->dest);
                int tcp_hdr_len = tcp_hdr->doff * 4;
                int payload_offset = sizeof(ethernet_header_t) + ip_hdr_len + tcp_hdr_len;
                
                // Check for common HTTPS ports or TLS handshake
                if (src_port == 443 || dst_port == 443) return 1;
                
                if (pkthdr->caplen > payload_offset) {
                    const unsigned char* payload = packet + payload_offset;
                    // Check for TLS handshake (0x16) or application data (0x17)
                    if (payload[0] == 0x16 || payload[0] == 0x17) return 1;
                }
            }
        }
        return 0;
    }
    else if (DNSFilterSet){
        DNSFilterSet = 0;
        // Packet needs to have L7 as DNS. Check and return 1 if it does.
        if (pkthdr->caplen < sizeof(ethernet_header_t)) return 0;
        
        const ethernet_header_t* eth_hdr = (const ethernet_header_t*)packet;
        uint16_t ether_type = ntohs(eth_hdr->ether_type);
        
        if (ether_type == 0x0800) {
            if (pkthdr->caplen < sizeof(ethernet_header_t) + sizeof(struct iphdr)) return 0;
            
            const struct iphdr* ip_hdr = (const struct iphdr*)(packet + sizeof(ethernet_header_t));
            int ip_hdr_len = ip_hdr->ihl * 4;
            
            if (ip_hdr->protocol == IPPROTO_UDP) {
                if (pkthdr->caplen < sizeof(ethernet_header_t) + ip_hdr_len + 8) return 0;
                
                const struct udphdr* udp_hdr = (const struct udphdr*)(packet + sizeof(ethernet_header_t) + ip_hdr_len);
                uint16_t src_port = ntohs(udp_hdr->source);
                uint16_t dst_port = ntohs(udp_hdr->dest);
                
                // Check for DNS port (53)
                if (src_port == 53 || dst_port == 53) {
                    int payload_offset = sizeof(ethernet_header_t) + ip_hdr_len + 8;
                    if (pkthdr->caplen >= payload_offset + 12) { // Minimum DNS header size
                        const unsigned char* dns_payload = packet + payload_offset;
                        // Basic DNS header validation - check if it looks like DNS
                        uint16_t flags = ntohs(*(uint16_t*)(dns_payload + 2));
                        // Check QR bit and opcode (should be 0-2 for standard queries)
                        if ((flags & 0x7800) <= 0x2000) return 1;
                    }
                }
            }
            else if (ip_hdr->protocol == IPPROTO_TCP) {
                if (pkthdr->caplen < sizeof(ethernet_header_t) + ip_hdr_len + 20) return 0;
                
                const struct tcphdr* tcp_hdr = (const struct tcphdr*)(packet + sizeof(ethernet_header_t) + ip_hdr_len);
                uint16_t src_port = ntohs(tcp_hdr->source);
                uint16_t dst_port = ntohs(tcp_hdr->dest);
                
                // DNS over TCP (usually for large responses)
                if (src_port == 53 || dst_port == 53) return 1;
            }
        }
        return 0;
    }
}


struct bpf_program* compileFilter(pcap_t** ptrHandle, filterType_t filterChoice){
    // Function contains logic to compile a filter according to the filter choice
    
    // For TCP, UPD, ARP - straight forward, just use pcap_compile with proto qualifier
    /*
        AI GENERATED SECTION:
        [[TO DO - BEGINS]]
            Compile and return a berley packet filter program for reading only TCP, UDP, ARP protocol
            packets. 
        [[TO DO - ENDS]]
    */
    struct bpf_program* fp = malloc(sizeof(struct bpf_program));
    if (!fp){ 
        fprintf(stderr, "Failed to allocate space for bpf_program\n");
        return NULL;
    }
    const char* filter_exp = NULL;
    switch (filterChoice) {
        case FILTER_TCP:
            filter_exp = "tcp";
            break;
        case FILTER_UDP:
            filter_exp = "udp";
            break;
        case FILTER_ARP:
            filter_exp = "arp";
            break;
        case FILTER_HTTP:{
            filter_exp = "tcp or udp";
            HTTPFilterSet = 1;
            HTTPSFilterSet = 0;
            DNSFilterSet = 0;
            break;
        }
        case FILTER_HTTPS:{
            filter_exp = "tcp or udp";
            HTTPSFilterSet = 1;
            HTTPFilterSet = 0;
            DNSFilterSet = 0;
            break;
        }
        case FILTER_DNS:{
            filter_exp = "tcp or udp";
            DNSFilterSet = 1;
            HTTPFilterSet = 0;
            HTTPSFilterSet = 0;
            break;
        }
        default:{
            fprintf(stderr, "Filter choice is invalid\n");
            return NULL;
        }

    }
    if (pcap_compile(*ptrHandle, fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) {
        fprintf(stderr, "Failed to compile filter expression: %s\n", pcap_geterr(*ptrHandle));
        free(fp);
        return NULL;
    }
    return fp;
}