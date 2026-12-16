/* CC0-1.0. UNEXECUTED: MSVC x64 Windows, normal user, own process only.
   Build: cl /nologo /W4 /Od /Zi /GS windows_probe.c /link /DYNAMICBASE /NXCOMPAT
   No policy or service change, network, child process or downloaded code. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
typedef int (*Probe)(void);
static int memory_probe(int executable) {
    const unsigned char code[]={0xb8,0x2a,0,0,0,0xc3};
    void *p=VirtualAlloc(NULL,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if(!p) { printf("allocate_error=%lu\n",GetLastError()); return 3; }
    memcpy(p,code,sizeof code);
    DWORD old=0; int outcome=0;
    if(executable && !VirtualProtect(p,4096,PAGE_EXECUTE_READ,&old)) {
        printf("protect_error=%lu\n",GetLastError()); VirtualFree(p,0,MEM_RELEASE); return 3;
    }
    if(!FlushInstructionCache(GetCurrentProcess(),p,sizeof code)) {
        printf("cache_error=%lu\n",GetLastError()); VirtualFree(p,0,MEM_RELEASE); return 3;
    }
    __try { outcome=((Probe)p)(); printf("marker=%d\n",outcome); }
    __except(EXCEPTION_EXECUTE_HANDLER) { printf("exception=0x%08lx\n",GetExceptionCode()); outcome=-1; }
    if(!VirtualFree(p,0,MEM_RELEASE)) { printf("free_error=%lu\n",GetLastError()); return 3; }
    return executable ? (outcome==42?0:4) : (outcome==-1?0:4);
}
int main(int argc,char **argv) {
    printf("pid=%lu pointer_bytes=%zu\n",GetCurrentProcessId(),sizeof(void*));
    if(sizeof(void*)!=8 || argc!=2) return 2;
    if(!strcmp(argv[1],"rx")) return memory_probe(1);
    if(!strcmp(argv[1],"nx")) return memory_probe(0);
    return 2;
}
