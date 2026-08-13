.global handler
.global handler_size
.global copy_handler

.set SIZE_OF_HANDLER, (end_handler - handler)

# rcx = target call addr
# rdx = victim func
# r8 = original byte
handler:
    mov eax, dword ptr [r8]
    mov r9b, byte ptr [r8 + 4]
    mov dword ptr [rdx], eax
    mov byte ptr [rdx + 4], r9b
    jmp rcx
end_handler:

handler_size:
    mov eax, offset SIZE_OF_HANDLER
    ret

# rcx = dst (vec.as_mut_ptr())
copy_handler:
    push rsi
    push rdi
    mov rdi, rcx
    lea rsi, [rip + handler]
    mov ecx, offset SIZE_OF_HANDLER
    rep movsb
    pop rdi
    pop rsi
    ret
