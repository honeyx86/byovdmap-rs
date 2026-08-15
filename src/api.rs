use std::ffi::CString;
use std::mem::transmute;
use once_cell::sync::Lazy;
use windows_sys::core::*;
use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS, UNICODE_STRING};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::LibraryLoader::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::SystemInformation::MEMORYSTATUSEX;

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
pub type DeleteServiceFn = extern "system" fn(h_service: SC_HANDLE) -> BOOL;
pub type CreateFileWFn = extern "system" fn(lp_file_name: PCWSTR, dw_desired_access: u32, dw_share_mode: u32, lp_security_attributes: *const SECURITY_ATTRIBUTES,
                                                   dw_creation_disposition: u32,
    dw_flags_and_attributes: u32,
    h_template_file: HANDLE,
) -> HANDLE;
pub type CloseHandleFn = extern "system" fn(h_object: HANDLE) -> BOOL;
pub type GlobalMemoryStatusExFn = extern "system" fn(lp_buffer: *mut MEMORYSTATUSEX) -> BOOL;
pub type DeviceIoControlFn = extern "system" fn(h_device: HANDLE, io_control_code: u32, in_buffer: *const core::ffi::c_void, in_buffer_size: u32, out_buffer: *mut core::ffi::c_void,
    out_buffer_size: u32,
    bytes_returned: *mut u32,
    overlapped: *mut core::ffi::c_void,
) -> BOOL;

pub type OpenServiceWFn = extern "system" fn(h_scm: SC_HANDLE, service_name: PCWSTR, desired_access: u32) -> SC_HANDLE;
pub type NtLoadDriverFn = extern "system" fn(driver_service_name: *mut UNICODE_STRING) -> NTSTATUS;
pub type NtUnloadDriverFn = extern "system" fn(driver_service_name: *mut UNICODE_STRING) -> NTSTATUS;
pub type RtlAdjustPrivilegeFn = extern "system" fn(privilege: u32, enable: u32, current_thread: u32, enabled: *mut u32) -> NTSTATUS;
pub struct ApiTable {
    open_sc_manager_w: Lazy<OpenSCManagerWFn>,
    close_service_handle: Lazy<CloseServiceHandleFn>,
    create_service_w: Lazy<CreateServiceWFn>,
    start_service_w: Lazy<StartServiceWFn>,
    control_service: Lazy<ControlServiceFn>,
    delete_service: Lazy<DeleteServiceFn>,
    create_file_w: Lazy<CreateFileWFn>,
    close_handle: Lazy<CloseHandleFn>,
    global_memory_status_ex: Lazy<GlobalMemoryStatusExFn>,
    device_io_control: Lazy<DeviceIoControlFn>,
    open_service_w: Lazy<OpenServiceWFn>,
    nt_load_driver: Lazy<NtLoadDriverFn>,
    nt_unload_driver: Lazy<NtUnloadDriverFn>,
    rtl_adjust_privilege: Lazy<RtlAdjustPrivilegeFn>,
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

    pub fn delete_service(&self, h_service: SC_HANDLE) -> BOOL {
        (self.delete_service)(h_service)
    }

    pub fn create_file_w(&self, lp_file_name: PCWSTR, dw_desired_access: u32, dw_share_mode: u32, lp_security_attributes: *const SECURITY_ATTRIBUTES, dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: HANDLE,
    ) -> HANDLE {
        (self.create_file_w)(lp_file_name, dw_desired_access, dw_share_mode, lp_security_attributes,
            dw_creation_disposition,
            dw_flags_and_attributes,
            h_template_file,
        )
    }

    pub fn global_memory_status_ex(&self, status: *mut MEMORYSTATUSEX) -> BOOL {
        (self.global_memory_status_ex)(status)
    }

    pub fn close_handle(&self, h_object: HANDLE) -> BOOL {
        (self.close_handle)(h_object)
    }

    pub fn device_io_control(&self, h_device: HANDLE, code: u32, input: *const core::ffi::c_void, input_len: u32, output: *mut core::ffi::c_void, output_len: u32, returned: *mut u32) -> BOOL {
        (self.device_io_control)(h_device, code, input, input_len, output, output_len, returned, core::ptr::null_mut())
    }

    pub fn open_service_w(&self, h_scm: SC_HANDLE, lpservicename: PCWSTR, desired_access: u32) -> SC_HANDLE {
        (self.open_service_w)(h_scm, lpservicename, desired_access)
    }

    pub fn nt_load_driver(&self, driver_name: *mut UNICODE_STRING) -> NTSTATUS {
        (self.nt_load_driver)(driver_name)
    }

    pub fn nt_unload_driver(&self, driver_name: *mut UNICODE_STRING) -> NTSTATUS {
        (self.nt_unload_driver)(driver_name)
    }

    pub fn rtl_adjust_privilege(&self, privilege: u32, enable: u32, current_thread: u32, enabled: *mut u32) -> NTSTATUS {
        (self.rtl_adjust_privilege)(privilege, enable, current_thread, enabled)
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
        delete_service: Lazy::new(|| transmute(get_func("Advapi32.dll", "DeleteService"))),
        create_file_w: Lazy::new(|| transmute(get_func("Kernel32.dll", "CreateFileW"))),
        close_handle: Lazy::new(|| transmute(get_func("Kernel32.dll", "CloseHandle"))),
        global_memory_status_ex: Lazy::new(|| transmute(get_func("Kernel32.dll", "GlobalMemoryStatusEx"))),
        device_io_control: Lazy::new(|| transmute(get_func("Kernel32.dll", "DeviceIoControl"))),
        open_service_w: Lazy::new(|| transmute(get_func("Advapi32.dll", "OpenServiceW"))),
        nt_load_driver: Lazy::new(|| transmute(get_func("ntdll.dll", "NtLoadDriver"))),
        nt_unload_driver: Lazy::new(|| transmute(get_func("ntdll.dll", "NtUnloadDriver"))),
        rtl_adjust_privilege: Lazy::new(|| transmute(get_func("ntdll.dll", "RtlAdjustPrivilege"))),
    }
};