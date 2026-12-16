/* CC0-1.0. Own-process return-42 bytes and explicit synthetic return chain. */
#define _GNU_SOURCE
#include <sys/mman.h>
#include <unistd.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
extern void chain_run(uintptr_t *);
extern void pop_rdi_ret(void), add_two_ret(void), chain_finish(void);
uintptr_t saved_rsp;
uint64_t chain_result;
int main(int argc,char **argv) {
    if(argc!=2) return 2;
    if(!strcmp(argv[1],"chain") || !strcmp(argv[1],"changed")) {
        uintptr_t chain[4]={(uintptr_t)pop_rdi_ret,!strcmp(argv[1],"chain")?40:39,(uintptr_t)add_two_ret,(uintptr_t)chain_finish};
        chain_run(chain);
        printf("synthetic_chain_result=%llu restored_stack=1\n",(unsigned long long)chain_result);
        return 0;
    }
    if(strcmp(argv[1],"rx") && strcmp(argv[1],"nx")) return 2;
    long page=sysconf(_SC_PAGESIZE); if(page<=0) return 3;
    void *mem=mmap(NULL,(size_t)page,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(mem==MAP_FAILED) { perror("mmap"); return 3; }
    const unsigned char bytes[]={0xb8,0x2a,0,0,0,0xc3}; /* mov eax,42; ret */
    memcpy(mem,bytes,sizeof bytes);
    if(!strcmp(argv[1],"rx") && mprotect(mem,(size_t)page,PROT_READ|PROT_EXEC)) { perror("mprotect"); munmap(mem,(size_t)page); return 3; }
    __builtin___clear_cache(mem,(char *)mem+sizeof bytes);
    printf("mapping=%s bytes=b82a000000c3 pid=%ld\n",argv[1],(long)getpid()); fflush(stdout);
    int result=((int(*)(void))mem)();
    if(munmap(mem,(size_t)page)) return 3;
    printf("machine_code_result=%d unmapped=1\n",result);
    return result==42?0:4;
}
