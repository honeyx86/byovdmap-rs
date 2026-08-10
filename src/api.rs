use std::ffi::CString;
use std::mem::transmute;
use once_cell::sync::Lazy;
use windows_sys::core::*;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Services::*;

pub type OpenSCManagerWFn = extern "system" fn(lpmachinename: PCWSTR, lpdatabasename: PCWSTR, dwdesiredaccess: u32) -> SC_HANDLE;
pub type CloseServiceHandleFn = extern "system" fn(hscobject: SC_HANDLE) -> BOOL;
pub type CreateServiceWFn = extern "system" fn(hscmanager: SC_HANDLE, lpservicename: PCWSTR, lpdisplayname: PCWSTR, dwdesiredaccess: u32, dwservicetype: u32, dwstarttype: u32,
    dwerrorcontrol: u32,
    lpbinarypathname: PCWSTR,
    lploadordergroup: PCWSTR,
    lpdwtagid: *mut u32,
    lprequiredprivileges: PCWSTR,
    lpservice_start_name: PCWSTR,
    lppassword: PCWSTR,
) -> SC_HANDLE;

pub type StartServiceWFn = extern "system" fn(h_service: SC_HANDLE, dw_num_service_args: u32, lp_service_arg_vectors: *const PCWSTR) -> BOOL;
pub type ControlServiceFn = extern "system" fn(h_service: SC_HANDLE, dw_control: u32, lp_service_status: *mut SERVICE_STATUS) -> BOOL;
pub struct ApiTable {
    open_sc_manager_w: Lazy<OpenSCManagerWFn>,
    close_service_handle: Lazy<CloseServiceHandleFn>,
    create_service_w: Lazy<CreateServiceWFn>,
    start_service_w: Lazy<StartServiceWFn>,
    control_service: Lazy<ControlServiceFn>,
}


impl ApiTable {
    pub fn open_sc_manager_w(&self, lpmachinename: PCWSTR, lpdatabasename: PCWSTR, dwdesiredaccess: u32) -> SC_HANDLE {
        (self.open_sc_manager_w)(lpmachinename, lpdatabasename, dwdesiredaccess)
    }

    pub fn close_service_handle(&self, hscobject: SC_HANDLE) -> BOOL {
        (self.close_service_handle)(hscobject)
    }


    pub fn create_service_w(&self, hscmanager: SC_HANDLE, lpservicename: PCWSTR, lpdisplayname: PCWSTR, dwdesiredaccess: u32,
        dwservicetype: u32,
        dwstarttype: u32,
        dwerrorcontrol: u32,
        lpbinarypathname: PCWSTR,
        lploadordergroup: PCWSTR,
        lpdwtagid: *mut u32,
        lprequiredprivileges: PCWSTR,
        lpservice_start_name: PCWSTR,
        lppassword: PCWSTR,
    ) -> SC_HANDLE {
        (self.create_service_w)(hscmanager, lpservicename, lpdisplayname, dwdesiredaccess, dwservicetype, dwstarttype, dwerrorcontrol,
            lpbinarypathname,
            lploadordergroup,
            lpdwtagid,
            lprequiredprivileges,
            lpservice_start_name,
            lppassword,
        )
    }

    pub fn start_service_w(&self, h_service: SC_HANDLE) -> BOOL {
        (self.start_service_w)(h_service, 0, std::ptr::null())
    }

    pub fn control_service(&self, h_service: SC_HANDLE, dw_control: u32, lp_service_status: *mut SERVICE_STATUS) -> BOOL {
        (self.control_service)(h_service, dw_control, lp_service_status)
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
        create_service_w: Lazy::new(|| transmute(get_func("Advapi32.dll", "CreateServiceW"))),
        start_service_w: Lazy::new(|| transmute(get_func("Advapi32.dll", "StartServiceW"))),
        control_service: Lazy::new(|| transmute(get_func("Advapi32.dll", "ControlService"))),
    }
};