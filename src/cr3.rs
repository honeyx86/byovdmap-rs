#[repr(C, packed(2))]
pub struct PseudoDescriptor32 {
    pub limit: u16,
    pub base: u32,
}

#[repr(C)]
pub struct FarJmp16 {
    pub opcode: u16,
    pub offset: u32,
}

#[repr(C)]
pub struct FarTarget32 {
    pub offset: u32,
    pub selector: u16,
}

#[repr(C)]
pub struct KSpecialRegisters {
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub kernel_dr7: u64,
}

#[repr(C)]
pub struct KProcessorState {
    pub special_registers: KSpecialRegisters,
}


#[repr(C)]
pub struct ProcessorStartBlock {
    pub jmp: FarJmp16,
    pub completion_flag: u32,
    pub gdt32: PseudoDescriptor32,
    pub idt32: PseudoDescriptor32,
    pub gdt: [u64; 8],
    pub tiled_cr3: u64,
    pub pm_target: FarTarget32,
    pub lm_identity_target: FarTarget32,
    pub lm_target: u64,
    pub self_map: u64,
    pub msr_pat: u64,
    pub msr_efer: u64,
    pub processor_state: KProcessorState,
}