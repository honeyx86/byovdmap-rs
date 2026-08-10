use std::io::Error;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::*;
use crate::api::API_TABLE;
use crate::helper::to_wide;
use crate::service::{ScManager, Service, ServiceAccess};

pub struct WinDriver {
    service: Service,
}


impl Drop for WinDriver {
    fn drop(&mut self) {
        let _ = self.service.stop();
    }
}

impl WinDriver {
    pub fn new(name: &str, binary_path: &str, delete_svc_in_drop: bool) -> Result<Self, Error> {
        let scm = ScManager::open(None, None, crate::service::ScmAccess::CREATE_SERVICE)?;
        let service = scm.create_driver(name, binary_path, ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE, delete_svc_in_drop)?;
        service.start()?;
        Ok(Self {
            service,
        })
    }

    pub fn from_service(service: Service) -> Result<Self, Error> {
        service.start()?;
        Ok(Self {
            service,
        })
    }
}


pub struct DeviceDriver {
    handle: HANDLE,
}

impl Drop for DeviceDriver {
    fn drop(&mut self) {
        API_TABLE.close_handle(self.handle);
    }
}

impl DeviceDriver {
    pub fn new(sym_name: &str) -> Result<Self, Error> {
        let sym_name = to_wide(sym_name);

        let handle = API_TABLE.create_file_w(sym_name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, core::ptr::null(), OPEN_EXISTING,
            0, core::ptr::null_mut(),
        );

        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(Error::last_os_error());
        }
        Ok(Self { handle })
    }


}