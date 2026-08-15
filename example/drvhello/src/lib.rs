#![no_std]
#![no_main]

pub mod panic;

use winkernl_rs::kalloc::KernelAllocator;
use winkernl_rs::sys::*;

#[global_allocator]
static KERNEL: KernelAllocator = KernelAllocator;

#[unsafe(no_mangle)]
pub extern "system" fn kmain(_driver: *mut DRIVER_OBJECT, _registry_path: PCUNICODE_STRING) -> NTSTATUS {
    0x12
}
