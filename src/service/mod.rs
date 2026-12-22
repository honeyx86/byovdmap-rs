pub mod custom;

use std::io::Error;
use windows_sys::Win32::System::Services::*;
use winkernl_rs::sys::SERVICE_INTERACTIVE_PROCESS;
use crate::api::API_TABLE;
use crate::helper::{opt_str_to_wide, to_wide};
use crate::service::custom::CustomServiceDriver;

pub enum ServiceDesc {
    WinService(WinService),
    Custom(CustomServiceDriver),
}

bitflags::bitflags! {
    #[derive(Clone, Copy, PartialOrd, PartialEq, Eq, Ord)]
    pub struct ScmAccess: u32 {
        const ALL_ACCESS        = SC_MANAGER_ALL_ACCESS;
        const CONNECT           = SC_MANAGER_CONNECT;
        const CREATE_SERVICE    = SC_MANAGER_CREATE_SERVICE;
        const LOCK               = SC_MANAGER_LOCK;
        const MODIFY_BOOT_CONFIG = SC_MANAGER_MODIFY_BOOT_CONFIG;
        const QUERY_LOCK_STATUS = SC_MANAGER_QUERY_LOCK_STATUS;
        const ENUMERATE_SERVICE = SC_MANAGER_ENUMERATE_SERVICE;
    }

    #[derive(Clone, Copy, PartialOrd, PartialEq, Eq, Ord)]
    pub struct ServiceAccess: u32 {
        const QUERY_CONFIG          = SERVICE_QUERY_CONFIG;
        const CHANGE_CONFIG         = SERVICE_CHANGE_CONFIG;
        const QUERY_STATUS          = SERVICE_QUERY_STATUS;
        const ENUMERATE_DEPENDENTS  = SERVICE_ENUMERATE_DEPENDENTS;
        const START                 = SERVICE_START;
        const STOP                  = SERVICE_STOP;
        const PAUSE_CONTINUE        = SERVICE_PAUSE_CONTINUE;
        const INTERROGATE           = SERVICE_INTERROGATE;
        const USER_DEFINED_CONTROL  = SERVICE_USER_DEFINED_CONTROL;
        const DELETE                = 0x10000;
    }

    #[derive(Clone, Copy, PartialOrd, PartialEq, Eq, Ord)]
    pub struct ServiceType: u32 {
        const KERNEL_DRIVER = SERVICE_KERNEL_DRIVER;
        const FILE_SYSTEM_DRIVER = SERVICE_FILE_SYSTEM_DRIVER;
        const ADAPTER = SERVICE_ADAPTER;
        const RECOGNIZER_DRIVER = SERVICE_RECOGNIZER_DRIVER;
        const WIN32_OWN_PROCESS = SERVICE_WIN32_OWN_PROCESS;
        const WIN32_SHARE_PROCESS = SERVICE_WIN32_SHARE_PROCESS;
        const INTERACTIVE_PROCESS = SERVICE_INTERACTIVE_PROCESS;
    }
}

#[repr(u32)]
pub enum ServiceStartType {
    Boot = SERVICE_BOOT_START,
    System = SERVICE_SYSTEM_START,
    Auto = SERVICE_AUTO_START,
    Demand = SERVICE_DEMAND_START,
    Disabled = SERVICE_DISABLED,
}

#[repr(u32)]
pub enum ServiceErrorControl {
    Ignore = SERVICE_ERROR_IGNORE,
    Normal = SERVICE_ERROR_NORMAL,
    Severe = SERVICE_ERROR_SEVERE,
    Critical = SERVICE_ERROR_CRITICAL,
}


pub struct ScManager {
    handle: SC_HANDLE,
}

impl Drop for ScManager {
    fn drop(&mut self) {
        API_TABLE.close_service_handle(self.handle);
    }
}



pub struct ServiceConfig<'a> {
    pub name: &'a str,
    pub display_name: Option<&'a str>,
    pub binary_path: &'a str,
    pub access: ServiceAccess,
    pub service_type: ServiceType,
    pub start_type: ServiceStartType,
    pub error_control: ServiceErrorControl,
}

impl ScManager {
    pub fn open(machine: Option<String>, db_name: Option<String>, access: ScmAccess) -> Result<Self, Error> {
        let machine = opt_str_to_wide(machine);
        let db_name = opt_str_to_wide(db_name);

        let pmachine = machine.as_ref().map_or(core::ptr::null(), |s| s.as_ptr());
        let pdbname = db_name.as_ref().map_or(core::ptr::null(), |s| s.as_ptr());

        let handle = API_TABLE.open_sc_manager_w(pmachine, pdbname, access.bits());
        if handle.is_null() {
            return Err(Error::last_os_error());
        }
        Ok(Self { handle })
    }


    pub fn create_service(&self, config: ServiceConfig<'_>, delete_in_drop: bool) -> Result<WinService, Error> {
        let name = to_wide(config.name);
        let display_name = config.display_name.map(to_wide);
        let bin_path = to_wide(config.binary_path);

        let pdisplay_name = display_name.as_ref().map_or(core::ptr::null(), |v| v.as_ptr());

        let handle = API_TABLE.create_service_w(self.handle, name.as_ptr(), pdisplay_name, config.access.bits(), config.service_type.bits(),
                                                config.start_type as u32, config.error_control as u32, bin_path.as_ptr(), core::ptr::null(), core::ptr::null_mut(), core::ptr::null(), core::ptr::null(),
                                                core::ptr::null()
        );
        if handle.is_null() {
            return Err(Error::last_os_error());
        }
        Ok(WinService { handle, delete_in_drop })
    }

    pub fn open_service(&self, service_name: &str, access: ServiceAccess) -> Result<WinService, Error> {
        let service_name = to_wide(service_name);
        let handle = API_TABLE.open_service_w(self.handle, service_name.as_ptr(), access.bits());
        if handle.is_null() {
            return Err(Error::last_os_error());
        }
        Ok(WinService {
            handle,
            delete_in_drop: false,
        })
    }

    pub fn create_driver(&self, name: &str, path: &str, access: ServiceAccess, delete_in_drop: bool) -> Result<WinService, Error> {
        self.create_service(ServiceConfig {
            name,
            display_name: None,
            binary_path: path,
            access,
            service_type: ServiceType::KERNEL_DRIVER,
            start_type: ServiceStartType::Demand,
            error_control: ServiceErrorControl::Normal,
        }, delete_in_drop)
    }
}


pub struct WinService {
    handle: SC_HANDLE,
    delete_in_drop: bool,
}

impl Drop for WinService {
    fn drop(&mut self) {
        if self.delete_in_drop {
            self.stop().unwrap();
            self.delete_s().unwrap();
        }
        API_TABLE.close_service_handle(self.handle);
    }
}

impl WinService {
    pub fn start(&self) -> Result<(), Error> {
        let result = API_TABLE.start_service_w(self.handle);
        if result == 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    pub fn stop(&self) -> Result<(), Error> {
        let mut status = SERVICE_STATUS {
            dwServiceType: 0,
            dwCurrentState: 0,
            dwControlsAccepted: 0,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };

        let result = API_TABLE.control_service(self.handle, SERVICE_CONTROL_STOP, &mut status);
        if result == 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    pub fn delete(self) -> Result<(), Error> {
        let result = API_TABLE.delete_service(self.handle);
        if result == 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn delete_s(&self) -> Result<(), Error> {
        let result = API_TABLE.delete_service(self.handle);
        if result == 0 {
            return Err(Error::last_os_error());
        }
        Ok(())
    }
}


