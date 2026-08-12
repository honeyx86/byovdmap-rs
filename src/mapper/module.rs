use std::ffi::CStr;
use std::io::{Error, ErrorKind};
use std::{ptr, slice};
use ntapi::ntexapi::{NtQuerySystemInformation, SystemModuleInformation};
use ntapi::ntldr::{RTL_PROCESS_MODULES, RTL_PROCESS_MODULE_INFORMATION};
use windows_sys::Win32::Foundation::STATUS_INFO_LENGTH_MISMATCH;


#[derive(Clone, PartialOrd, PartialEq, Eq, Ord)]
pub struct SystemModule {
    pub fullpath: String,
    pub filename: String,
    pub img_base: u64,
    pub size: usize,
}

impl SystemModule {
    pub fn new(fullpath: String, filename: String, img_base: u64, size: usize) -> Self {
        Self { fullpath, filename, img_base, size }
    }
}

pub fn get_all_modules() -> Result<Vec<SystemModule>, Error> {
    let mut req_size = 0u32;

    unsafe {
        let status = NtQuerySystemInformation(SystemModuleInformation, ptr::null_mut(), 0, &mut req_size);
        if status != STATUS_INFO_LENGTH_MISMATCH {
            return Err(Error::last_os_error());
        }

        let mut buffer = vec![0u8; req_size as usize];
        let status = NtQuerySystemInformation(SystemModuleInformation, buffer.as_mut_ptr() as _, buffer.len() as u32, &mut req_size);
        if status != 0 {
            return Err(Error::last_os_error());
        }

        let modules = &*(buffer.as_ptr() as *const RTL_PROCESS_MODULES);
        let count = modules.NumberOfModules as usize;
        let first = ptr::addr_of!(modules.Modules) as *const RTL_PROCESS_MODULE_INFORMATION;
        let entries = slice::from_raw_parts(first, count);
        let result = entries
            .iter()
            .filter_map(|module| {
                let path = CStr::from_ptr(module.FullPathName.as_ptr() as *const i8).to_str().ok()?;
                let offset = module.OffsetToFileName as usize;
                let filename = path.get(offset..)?;
                Some(SystemModule::new(path.to_owned(), filename.to_owned(), module.ImageBase as u64, module.ImageSize as usize))
            })
            .collect();
        Ok(result)
    }
}

pub fn get_module(module_name: &str) -> Result<SystemModule, Error> {
    get_module_from_modules(module_name, &get_all_modules()?)
}

pub fn get_module_from_modules(target: &str, modules: &[SystemModule]) -> Result<SystemModule, Error> {
    modules
        .iter()
        .find(|module| module.filename.eq_ignore_ascii_case(target) || module.fullpath.eq_ignore_ascii_case(target)).cloned()
        .ok_or_else(|| Error::new(ErrorKind::NotFound, format!("Module not found: {target}")))
}