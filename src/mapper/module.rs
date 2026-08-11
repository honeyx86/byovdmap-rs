use std::ffi::CStr;
use std::io::{Error, ErrorKind};
use std::{ptr, slice};
use ntapi::ntexapi::{NtQuerySystemInformation, SystemModuleInformation};
use ntapi::ntldr::{RTL_PROCESS_MODULES, RTL_PROCESS_MODULE_INFORMATION};
use windows_sys::Win32::Foundation::STATUS_INFO_LENGTH_MISMATCH;

pub fn get_all_modules() -> Result<Vec<RTL_PROCESS_MODULE_INFORMATION>, Error> {
    let mut req_size = 0u32;
    unsafe {
        let status = NtQuerySystemInformation(SystemModuleInformation, ptr::null_mut(), 0, &mut req_size);
        if status != STATUS_INFO_LENGTH_MISMATCH {
            return Err(Error::last_os_error());
        }
    }
    let mut buffer = vec![0u8; req_size as usize];
    let status = unsafe {
        NtQuerySystemInformation(SystemModuleInformation, buffer.as_mut_ptr() as _, buffer.len() as u32, &mut req_size)
    };
    if status != 0 {
        return Err(Error::last_os_error());
    }
    let modules = unsafe { &*(buffer.as_ptr() as *const RTL_PROCESS_MODULES) };
    let count = modules.NumberOfModules as usize;
    let first = ptr::addr_of!(modules.Modules) as *const RTL_PROCESS_MODULE_INFORMATION;
    let entries = unsafe {
        slice::from_raw_parts(first, count)
    };

    Ok(entries.to_vec())
}

pub fn get_module(module_name: &str) -> Result<RTL_PROCESS_MODULE_INFORMATION, Error> {
    let all_modules = get_all_modules()?;
    get_modules_with_modules(module_name, &all_modules)
}

pub fn get_modules_with_modules(target: &str, modules: &[RTL_PROCESS_MODULE_INFORMATION]) -> Result<RTL_PROCESS_MODULE_INFORMATION, Error> {
    for module in modules {
        let path = unsafe {
            CStr::from_ptr(module.FullPathName.as_ptr() as *const i8)
        };

        let path = match path.to_str() {
            Ok(path) => path,
            Err(_) => continue,
        };

        if path.eq_ignore_ascii_case(&target) {
            return Ok(*module);
        }

        let offset = module.OffsetToFileName as usize;
        if let Some(filename) = path.get(offset..) {
            if filename.eq_ignore_ascii_case(&target) {
                return Ok(*module);
            }
        }
    }
    Err(Error::new(ErrorKind::NotFound, format!("Module not found: {target}")))
}