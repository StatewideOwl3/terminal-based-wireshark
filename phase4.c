#include "lib.h"
#include "phase4.h"

void freeStorageArray(){
    if (lastSessionCnt != 0 && prevInterfaceNum==interfaceNum){
        for (int  i = 0; i < lastSessionCnt; i++){
            packetStore_t* p = (packetStore_t*)packetStorageArray[i];
            if (p->packet) free((void*)p->packet);
            if (p->pkthdr) free((void*)p->pkthdr);
            free(p);
        }
    }
}

