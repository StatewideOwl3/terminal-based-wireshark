#include "lib.h"
#include "ui.h"
#include "phase1.h"
#include "phase3.h"
#include "phase4.h"
#include "phase5.h"


// volatile packetStore_t* packetStorageArray[MAX_PACKETS];
volatile int pktStrArrIndx = 0;
volatile int lastSessionCnt = 0;
int prevLinkType = -1;
volatile int previousFlag = 0;
volatile int prevInterfaceNum = -1;
volatile int interfaceNum = -1;
long long int totalPackets;
pcap_t* mainHandle = NULL;

int sigint=0;

void signalHandler(int signal){
    if (mainHandle) pcap_breakloop(mainHandle);
    // printf("Received sigint!\n");
    sigint = 1;
}

int main(){
    signal(SIGINT, signalHandler);
    pcap_if_t* allHandles; // head of all devs LL. interface desciptor
    char errbuf[PCAP_ERRBUF_SIZE];
    
    printWelcomeMessage();

    
    while (1){
        
        // 1. display all network devices available

        if (pcap_findalldevs(&allHandles, errbuf)==-1){
            fprintf(stderr, "Error finding all network devices: %s\n", errbuf);
            exit(1);
        }

        int totalHandles = 0;
        displayAllDevices(allHandles, &totalHandles);

        // 2. Ask user to select an interface and display interface menu

        printf("Select a device to sniff (1-%d): ", totalHandles);
        fflush(stdout);

        if (scanf("%d", &interfaceNum) == EOF) {
            printf("\nExiting...\n");
            freeStorageArray();
            pcap_freealldevs(allHandles);
            break;
        }
        

        pcap_if_t* chosenDevice = displayInterfaceMenu(allHandles, interfaceNum);
        
        // 3. Ask user to select sniffing type
        int sniffType;
        if (scanf("%d", &sniffType) == EOF) {
            printf("Exiting from sniffType selection...\n");
            freeStorageArray();
            if (allHandles) pcap_freealldevs(allHandles);
            exit(0);
        }
        //  printf("You chose %d\n",sniffType);
        
        switch(sniffType){
            case 1:{
                // Need to sniff ALL packets on the chosen device!
                // printf("[DEBUG] chosen device %s\n", chosenDevice->name);
                mainHandle = pcap_create(chosenDevice->name, errbuf);
                if (!mainHandle){
                    fprintf(stderr, "Failed to create handle for device: %s\n",errbuf);
                    pcap_freealldevs(allHandles);
                    continue;
                }
                
                // Set options for this created handle
                sniffAll_setOptions(&mainHandle);
                if (!mainHandle){
                    fprintf(stderr, "Failed to open handle for device: %s\n", errbuf);
                    pcap_freealldevs(allHandles);
                    pcap_close(mainHandle);
                    exit(1);
                }
                
                int active = pcap_activate(mainHandle);
                if (active != 0){
                    fprintf(stderr, "Failed to activate handle for device: %s\n",pcap_geterr(mainHandle));
                    pcap_freealldevs(allHandles);
                    exit(1);
                }
                // sniffAll_verifyOptions(mainHandle);
                prevLinkType = pcap_datalink(mainHandle);

                // 4. Prepare storage for this session
                // If last session did store some packets, free them!
                if (lastSessionCnt!=0 && prevInterfaceNum == interfaceNum){
                    for (int i = 0; i<lastSessionCnt; i++){
                        packetStore_t* p = (packetStore_t*)packetStorageArray[i];
                        if (p->packet) free((void*)p->packet);
                        if (p->pkthdr) free((void*)p->pkthdr);
                        free(p);
                    }
                    lastSessionCnt = 0;
                    pktStrArrIndx = 0;
                }

                // 5. Start reading packets on this handle
                sigint=0;
                packetHandlerData_t* data = (packetHandlerData_t*)malloc(sizeof(packetHandlerData_t));
                data->totalPackets = 0;
                data->linkLayerType = pcap_datalink(mainHandle);
                readPackets(&mainHandle, data, &sigint); 
                prevInterfaceNum = interfaceNum;
                break;
            }
            case 2:{
                // Apply a filter and sniff only the ones that pass through
                // Print supported filters menu
                printSupportedFilters();

                // Ask user to select one
                printf("Choose filter to appply: ");
                fflush(stdout);
                
                int choice;
                if (scanf("%d", &choice) == EOF) {
                    printf("Exiting from filter selection...\n");
                    freeStorageArray();
                    if (mainHandle) pcap_close(mainHandle);
                    if (allHandles) pcap_freealldevs(allHandles);
                    exit(0);
                }

                // Create main handle, compile and apply the filter according to the choice
                mainHandle = pcap_create(chosenDevice->name, errbuf);
                if (!mainHandle){
                    fprintf(stderr, "Failed to create main handle: %s\n",errbuf);
                    pcap_freealldevs(allHandles);
                    pcap_close(mainHandle);
                    exit(1);
                }
                
                // Apply all options to the handle before activating
                sniffAll_setOptions(&mainHandle);
                
                // Activate handle BEFORE compiling filter
                int activateRet = pcap_activate(mainHandle);
                if (activateRet<0){
                    fprintf(stderr, "Failed to activate handle: %s\n", pcap_geterr(mainHandle));
                }
                prevLinkType = pcap_datalink(mainHandle);

                // Compile needed filter according to choice
                filterType_t filterChoice = (filterType_t)choice;
                struct bpf_program* fp = compileFilter(&mainHandle, filterChoice);
                if (fp == NULL){
                    pcap_freealldevs(allHandles);
                    pcap_close(mainHandle);
                    exit(1);
                }
        
                // Apply the compiled filter to the handle
                int setFilterRet = pcap_setfilter(mainHandle, fp);
                if (setFilterRet<0){
                    fprintf(stderr, "Failed to set filter to handle: %s\n", pcap_geterr(mainHandle));
                }

                // If last session did store some packets, free them!
                if (lastSessionCnt!=0 && prevInterfaceNum == interfaceNum){
                    for (int i = 0; i<lastSessionCnt; i++){
                        packetStore_t* p = (packetStore_t*)packetStorageArray[i];
                        if (p->packet) free((void*)p->packet);
                        if (p->pkthdr) free((void*)p->pkthdr);
                        free(p);
                    }
                    lastSessionCnt = 0;
                    pktStrArrIndx = 0;
                }

                // Start listening
                sigint = 0;
                packetHandlerData_t* data = (packetHandlerData_t*)malloc(sizeof(packetHandlerData_t));
                data->totalPackets = 0;
                data->linkLayerType = pcap_datalink(mainHandle);
                readPackets(&mainHandle, data, &sigint); 

                // Free code generated by pcap_compile
                if (fp) pcap_freecode(fp);
                prevInterfaceNum = interfaceNum;
                break;
            }
            case 3: {
                // Print all packets captured in the last session
                // Check if last session had packets or not

                if (lastSessionCnt==0 || interfaceNum!=prevInterfaceNum){
                    fprintf(stderr, "Did not caputre any packets in the last session for current interface!\n\n");
                    break;
                }

                printf("========================= Displaying packets from previous session =========================\n");

                // If last session had packets, just go through the sotred array and print them...
                previousFlag=1;
                packetHandlerData_t* handlerData = (packetHandlerData_t*)malloc(sizeof(packetHandlerData_t));
                handlerData->totalPackets = 0;
                handlerData->linkLayerType = prevLinkType;
                for (int i = 0; i<lastSessionCnt; i++){
                    packetStore_t* prevPacket = (packetStore_t*)packetStorageArray[i];
                    packetHandler((__u_char*)handlerData, prevPacket->pkthdr, prevPacket->packet);
                }
                
                // Phase 5 : Ask user to choose a packet to display in-depth analysis
                int packetID;
                printf("Enter packet # for in-depth inspection: "); fflush(stdout);
                if (scanf("%d", &packetID) == EOF){
                    printf("Exiting...\n");
                    freeStorageArray();
                    free(handlerData);
                    if (mainHandle) pcap_close(mainHandle);
                    if (allHandles) pcap_freealldevs(allHandles);
                    exit(0);
                }
                
                // Function to print the in-depth inspection needs
                inspect(packetID);
                previousFlag=0;
                free(handlerData);
                // printf("[DEBUG] breaking from case 3\n");
                break;
            }
            case 4:{
                printf("Exiting C-SHARK...\n");
                freeStorageArray();
                pcap_freealldevs(allHandles);
                exit(0);
            }
        }
        
        // printf("[DEBUG] running pcap_freealldevs()\n");
        if (pcap_freealldevs) pcap_freealldevs(allHandles);
        // printf("[DEBUG] pcap_freealldevs succeeded\n");
        if (mainHandle) pcap_close(mainHandle); 
        mainHandle = NULL;
        // printf("[DEBUG] closed mainHandle\n");

        // printf("[DEBUG] looping again to choose interface...\n");
    }

    return 0;
}