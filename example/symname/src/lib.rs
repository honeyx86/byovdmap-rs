#![no_std]
#![no_main]

pub mod panic;

use winkernl_rs::kalloc::KernelAllocator;
use winkernl_rs::sys::*;

pub unsafe fn create_shared_section() -> NTSTATUS {
    let mut sec_handle: HANDLE = core::ptr::null_mut();
    let raw_sec_name = [
        '\\' as u16, 'B' as u16, 'a' as u16, 's' as u16, 'e' as u16,
        'N' as u16, 'a' as u16, 'm' as u16, 'e' as u16, 'd' as u16,
        'O' as u16, 'b' as u16, 'j' as u16, 'e' as u16, 'c' as u16, 't' as u16, 's' as u16,
        '\\' as u16, 'h' as u16, 'o' as u16, 'n' as u16, 'e' as u16, 'y' as u16,
        ' ' as u16, 'i' as u16, 's' as u16,
        ' ' as u16, 'g' as u16, 'o' as u16, 'o' as u16, 'd' as u16,
        0
    ];

    let mut unicode_string = UNICODE_STRING { Length: 0, MaximumLength: 0, Buffer: core::ptr::null_mut() };
    RtlInitUnicodeString(&mut unicode_string, raw_sec_name.as_ptr());

    let mut attr_obj = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as ULONG,
        RootDirectory: core::ptr::null_mut(),
        ObjectName: &mut unicode_string,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_PERMANENT,
        SecurityDescriptor: core::ptr::null_mut(),
        SecurityQualityOfService: core::ptr::null_mut(),
    };

    let mut max_size: LARGE_INTEGER = LARGE_INTEGER {
        QuadPart: 4096
    };

    let status = ZwCreateSection(&mut sec_handle, SECTION_ALL_ACCESS, &mut attr_obj, &mut max_size, PAGE_READWRITE, SEC_COMMIT, core::ptr::null_mut());

    if status == 0 {
        ZwClose(sec_handle);
    }

    status
}

#[global_allocator]
static GLOBAL: KernelAllocator = KernelAllocator;


#[unsafe(no_mangle)]
#[warnings]
pub static _fltused: i32 = 0;


#[unsafe(no_mangle)]
pub fn kmain() -> NTSTATUS {
    unsafe { create_shared_section() }
}