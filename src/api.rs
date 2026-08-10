use std::ffi::CString;
use std::mem::transmute;
use once_cell::sync::Lazy;
use windows_sys::core::*;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Services::*;

pub type OpenSCManagerWFn = extern "system" fn(lpmachinename: PCWSTR, lpdatabasename: PCWSTR, dwdesiredaccess: u32) -> SC_HANDLE;
pub type CloseServiceHandleFn = extern "system" fn(hscobject: SC_HANDLE) -> BOOL;
pub struct ApiTable {
    open_sc_manager_w: Lazy<OpenSCManagerWFn>,
    close_service_handle: Lazy<CloseServiceHandleFn>,
}


impl ApiTable {
    pub fn open_sc_manager_w(&self, lpmachinename: PCWSTR, lpdatabasename: PCWSTR, dwdesiredaccess: u32) -> SC_HANDLE {
        (self.open_sc_manager_w)(lpmachinename, lpdatabasename, dwdesiredaccess)
    }
    
    pub fn close_service_handle(&self, hscobject: SC_HANDLE) -> BOOL {
        (self.close_service_handle)(hscobject)
    }
}

pub fn get_func(module_name: &str, func_name: &str) -> unsafe extern "system" fn() -> isize {
    let module_name = CString::new(module_name).unwrap();
    let func_name = CString::new(func_name).unwrap();
    unsafe {
        let mut module = GetModuleHandleA(module_name.as_ptr() as _);
        if module.is_null() {
            module = LoadLibraryA(module_name.as_ptr() as _);
            if module.is_null() {
                panic!("Unknown module ({})", module_name.display());
            }
        }

        let func_ptr = GetProcAddress(module, func_name.as_ptr() as _);
        func_ptr.unwrap()
    }
}


pub static API_TABLE: ApiTable = unsafe {
    ApiTable {
        open_sc_manager_w: Lazy::new(|| transmute(get_func("Advapi32.dll", "OpenSCManagerW"))),
        close_service_handle: Lazy::new(|| transmute(get_func("Advapi32.dll", "CloseServiceHandle"))),
    }
};