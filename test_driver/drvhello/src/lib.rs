#![no_std]
#![no_main]

pub mod panic;

use winkernl_rs::kalloc::KernelAllocator;
use winkernl_rs::sys::*;

#[global_allocator]
static KERNEL: KernelAllocator = KernelAllocator;

#[unsafe(export_name = "DriverEntry")]
pub extern "system" fn driver_entry(_driver: *mut DRIVER_OBJECT, _registry_path: PCUNICODE_STRING) -> NTSTATUS {
    0x12
}
