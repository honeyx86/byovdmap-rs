.global handler
.global handler_size

handler:
    mov eax, dword ptr [r8]
    mov r9b, byte ptr [r8 + 4]

    mov dword ptr [rdx], eax
    mov byte ptr [rdx + 4], r9b
    jmp rcx
end_handler:

handler_size:
    mov eax, (end_handler - handler)
    ret