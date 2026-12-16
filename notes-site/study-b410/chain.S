/* CC0-1.0. x86-64 SysV only; intentional own-stack pivot, no vulnerability. */
.text
.globl chain_run, pop_rdi_ret, add_two_ret, chain_finish
.type chain_run,@function
chain_run:
    mov %rsp,saved_rsp(%rip)
    mov %rdi,%rsp
    ret
.type pop_rdi_ret,@function
pop_rdi_ret:
    pop %rdi
    ret
.type add_two_ret,@function
add_two_ret:
    lea 2(%rdi),%rax
    mov %rax,chain_result(%rip)
    ret
.type chain_finish,@function
chain_finish:
    mov saved_rsp(%rip),%rsp
    ret
.section .note.GNU-stack,"",@progbits
