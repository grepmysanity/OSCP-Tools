/* CC0-1.0. Import-free static PE fixture, not a Windows runtime validation. */
typedef unsigned long long u64;
volatile u64 teaching_result;
__declspec(noinline) u64 marker(u64 a,u64 b,u64 c,u64 d,u64 e) { return a+2*b+3*c+4*d+5*e; }
void teaching_entry(void) { teaching_result=marker(1,2,3,4,5); }
