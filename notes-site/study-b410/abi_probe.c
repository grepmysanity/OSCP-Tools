/* CC0-1.0. Original ABI and logical-field boundary teaching target. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
__attribute__((ms_abi,noinline)) uint64_t ms_sum(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e) {
    return a+2*b+3*c+4*d+5*e;
}
__attribute__((noinline)) uint64_t sysv_sum(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e) {
    return a+2*b+3*c+4*d+5*e;
}
static int marker(void) { return 42; }
struct Frame { unsigned char data[8]; uint64_t selector; };
int main(int argc,char **argv) {
    if(argc==1) { printf("ms_abi=%llu sysv_abi=%llu\n",(unsigned long long)ms_sum(1,2,3,4,5),(unsigned long long)sysv_sum(1,2,3,4,5)); return 0; }
    if(argc!=3 || (strcmp(argv[1],"original") && strcmp(argv[1],"fixed"))) return 2;
    char *end; long n=strtol(argv[2],&end,10);
    if(*end || n<0 || n>16) return 2;
    struct Frame frame={{0},0}; unsigned char input[16]={0}; input[8]=42;
    if(!strcmp(argv[1],"fixed") && n>8) { puts("capacity-rejected marker=0"); return 10; }
    /* Copy stays inside the complete object, with defined object-representation access.
       It intentionally crosses data's LOGICAL boundary. This is not a stack exploit. */
    memcpy((unsigned char *)&frame,input,(size_t)n);
    int observed=frame.selector==42 ? marker() : 0;
    printf("length=%ld selector=%llu marker=%d\n",n,(unsigned long long)frame.selector,observed);
    return 0;
}
