#include "phase1.h"
#include "phase3.h"
#include "phase4.h"

volatile packetStore_t* packetStorageArray[MAX_PACKETS];

pcap_if_t* displayAllDevices(pcap_if_t* allHandles, int* ptrTotalHandles){
    pcap_if_t* dev = allHandles;
    int n = *ptrTotalHandles; // 0 initially
    
    // Loop through the devices, print a number, name and description if available
    
    while(dev!=NULL){
        printf("%d. %s : %s\n", ++n, dev->name, dev->description);
        dev=dev->next;
    }
    *ptrTotalHandles = n;
}

pcap_if_t* displayInterfaceMenu(pcap_if_t* allHandles, int interfaceNum){
    pcap_if_t* chosenDevice = allHandles;
    interfaceNum--; // Convert to 0 index
    
    while(interfaceNum--){
        chosenDevice=chosenDevice->next;
    }

    printf("\n[C-SHARK] Interface '%s' selected. Choose sniff type:\n", chosenDevice->name);
    printf("1. Start sniffing (all packets)\n");
    printf("2. Start sniffing with filters\n");
    printf("3. Inspect last session\n");
    printf("4. exit C-SHARK\n");
    printf("Choose action: ");
    fflush(stdout);

    return chosenDevice;
}

void sniffAll_setOptions(pcap_t** ptrMainHandle){
    // printf("[DEBUG] setting options for sniff all...\n");
    if(pcap_set_snaplen(*ptrMainHandle, 65535)) fprintf(stderr, "Failed to allocate snapshot length: %s\n", pcap_geterr(*ptrMainHandle)); // Reccomended snapshot length in man page
    
    if (pcap_set_promisc(*ptrMainHandle, 1)) fprintf(stderr, "Failed to set promiscuous mode: %s\n", pcap_geterr(*ptrMainHandle)); // Capture ALL packets. May miss out 802.11 headers
    
    if(pcap_set_timeout(*ptrMainHandle, 500)) fprintf(stderr, "Failed to set buffer timeout: %s\n", pcap_geterr(*ptrMainHandle)); // Read-timeout = 500ms
    
    if (pcap_set_buffer_size(*ptrMainHandle, 2*1024*1024)) fprintf(stderr, "Failed to allocate buffer size: %s\n", pcap_geterr(*ptrMainHandle)); // 2MB kernel buffer size
    
    if (pcap_set_tstamp_type(*ptrMainHandle, PCAP_TSTAMP_HOST)) fprintf(stderr, "Failed to set tstamp type: %s\n", pcap_geterr(*ptrMainHandle)); // ALL ONLY SUPPORT HOST type - checked using pcap_list_tstamp_types()
    
    if (pcap_set_tstamp_precision(*ptrMainHandle, PCAP_TSTAMP_PRECISION_MICRO)) fprintf(stderr, "Failed to set tstamp precision: %s\n", pcap_geterr(*ptrMainHandle)); // Not all devices are supporting nano - choosing uniformity.
    
    // pcap_set_datalink - NO NEED - OS does it automatically for device

    char errbuf[PCAP_ERRBUF_SIZE];
    if (pcap_setnonblock(*ptrMainHandle, 1, errbuf) == -1) {
        fprintf(stderr, "Failed to set non-blocking mode: %s\n", errbuf);
    }
}

void sniffAll_verifyOptions(pcap_t* mainHandle){
    printf("\n--- Packet Capture Options Verification ---\n");
    
    // Snapshot length - pcap_snapshot() is a standard function available in older versions.
    int snaplen = pcap_snapshot(mainHandle);
    printf("Snapshot Length: %d bytes\n", snaplen);
    
    /*
     * NOTE: The following options are set before activating the handle.
     * The version of libpcap you are using does not support functions to
     * "get" these values back for verification after activation.
     *
     * If pcap_activate() returns successfully, you can assume these
     * settings were applied by the library.
    */
    printf("Promiscuous Mode: Set before activation (cannot be verified)\n");
    printf("Read Timeout: Set before activation (cannot be verified)\n");
    printf("Buffer Size: Set before activation (cannot be verified)\n");
    printf("Timestamp Type: Set before activation (cannot be verified)\n");
    printf("Timestamp Precision: Set before activation (cannot be verified)\n");
    
    printf("--- End Verification ---\n\n");
}

void printHexDump(const struct pcap_pkthdr* pkthdr, const __u_char* packet){
    printf("First 16 bytes of packet in hex: ");
    // Determine how many bytes to print (up to 16, but not more than were captured)
    int bytes_to_print = pkthdr->caplen < 16 ? pkthdr->caplen : 16;
    // bytes_to_print = pkthdr->caplen;
    for (int i = 0; i < bytes_to_print; i++) {
        // %02x prints each byte as a two-digit hex number with a leading zero if needed
        printf("%02x ", packet[i]);
    }
    printf("\n\n"); // Add extra newline for readability
}



void packetHandler(__u_char* handlerData, const struct pcap_pkthdr* pkthdr, const __u_char* packet) {
    // AI GENERATED FUNCTION
    
    // Before we process this packet, check if any of the App. Layer filters are set
    if (HTTPFilterSet || HTTPSFilterSet || DNSFilterSet){
        // Check which filter is set and check if the packet has that app layer header
        // printf("[DEBUG] error in filterPacket function\n");
        int res = filterPacket((packetHandlerData_t*)handlerData, pkthdr, packet);
        // printf("[DEBUG] no error in filterPacket\n");
        // If packet does not have the filter header, do not handle the packet
        if (!res) return;
    }


    // Cast the user data to a packet counter and increment it
    packetHandlerData_t* data = (packetHandlerData_t*)handlerData;
    data->totalPackets = data->totalPackets + 1;

    // This packet will now be processed. Store it in a struct / array
    // Store them only if we are not currently executing the show prev flow
    if (!previousFlag){
        if (pktStrArrIndx < MAX_PACKETS){
            // Allocate fresh memory
            packetStore_t* pktStore = (packetStore_t*)malloc(sizeof(packetStore_t));
            pktStore->packet = (const __u_char*)malloc(sizeof(const __u_char)*pkthdr->caplen);
            pktStore->pkthdr = (struct pcap_pkthdr*)malloc(sizeof(struct pcap_pkthdr));

            // Copy data into new memory locations for storage
            memcpy((void*)pktStore->packet, packet, pkthdr->caplen);
            memcpy((void*)pktStore->pkthdr, pkthdr, sizeof(struct pcap_pkthdr));

            packetStorageArray[pktStrArrIndx++] = (volatile packetStore_t*)pktStore;
            lastSessionCnt++;
        }
    }

    // --- Timestamp Formatting ---
    char time_buf[64];
    // Convert the timestamp seconds to a calendar time structure
    struct tm *tm_info = localtime(&pkthdr->ts.tv_sec);
    // Format the time into a "YYYY-MM-DD HH:MM:SS" string
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);

    // --- Print Packet Metadata ---
    // %lld for the long long int counter
    // %s for the formatted time string, %06ld for the microseconds part
    // %d for the lengths from the packet header
    printf("Packet #: %lld | Timestamp: %s.%06ld | Length on wire: %d | Length Captured: %d\n",
           data->totalPackets,
           time_buf,
           pkthdr->ts.tv_usec,
           pkthdr->len,
           pkthdr->caplen);

    
    // --- PHASE 1---
    //printHexDump(pkthdr, packet);

    // --- PHASE 2.1 ---
    // decode link layer header - find the type, and accordingly decode. support Ethernet and Bluetooth.
    // Dsiplay SRC MAC and DEST MAC from link layer header.
    // Find ether type - IPv4, IPv6, ARP or "unknown"
    printLinkLayer(data, pkthdr, packet);

}

void readPackets(pcap_t** ptrMainHandle, packetHandlerData_t* data, int* ptrSigInt){
    // printf("[DEBUG] - Entered readPackets in phase1.c\n");
    pcap_t* handle = *ptrMainHandle;
    unsigned char* uchar = (unsigned char*)(data);
    int handleFD = pcap_get_selectable_fd(handle);
    if (handleFD<0){
        fprintf(stderr, "Failed to get a selectable FD for handle: %s\n", pcap_geterr(handle));
        exit(1);
    }
    
    while(!(*ptrSigInt)){
        // printf("[DEBUG] - Entered readPackets while loop\n");
        int dispatchRet = pcap_dispatch(handle, -1, packetHandler, uchar); // exits after 500ms
        if (dispatchRet<0){
            fprintf(stderr, "pcap_dispatch failed: %s\n",pcap_geterr(handle));
        }
        // Poll for user input?
        struct pollfd* fds = (struct pollfd*)malloc(sizeof(struct pollfd)*2);
        struct pollfd userInput;
        userInput.fd = STDIN_FILENO;
        userInput.events = POLLIN;

        struct pollfd networkInput;
        networkInput.fd = handleFD;
        networkInput.events = POLLIN;

        fds[0] = userInput; fds[1] = networkInput;
        
        int pollRet = poll(fds, 2, 500); // exit after 500 ms
        if (pollRet < 0){
            if (pollRet==-1){
                //fprintf(stderr, "Received SIGINT while polling for inputs...\n");
            }
            else fprintf(stderr, "Failed during polling for inputs: %d\n", pollRet);
            break;
        }

        // LLM GENERATED BLOCK
        if (fds[0].revents == POLLIN) {  // Input available on stdin
            char c;
            ssize_t bytes_read = read(STDIN_FILENO, &c, 1);  // Read 1 byte non-blockingly
            if (bytes_read > 0) {
                if (c == '\n') {  // Enter key pressed
                    printf("Enter pressed - stopping capture\n");
                    *ptrSigInt = 1;  // Signal to exit loop
                } else {
                    // Handle other input if needed (e.g., ignore or process)
                    printf("Unexpected input: %c\n", c);
                }
            } else if (bytes_read == 0) {  // EOF (e.g., Ctrl+D)
                printf("Exiting from readPackets...\n");
                exit(0);
            }
        }
    }   
    printf("\n");
}
