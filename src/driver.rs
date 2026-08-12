use std::io::Error;
use windows_sys::Win32::Foundation::{ERROR_SERVICE_EXISTS, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::*;
use crate::api::API_TABLE;
use crate::helper::to_wide;
use crate::service::{ScManager, Service, ServiceAccess};

pub struct WinDriver {
    service: Service,
    device: DeviceDriver,
}


impl Drop for WinDriver {
    fn drop(&mut self) {
        self.service.stop().unwrap();
    }
}

impl WinDriver {
    pub fn new(name: &str, binary_path: &str, delete_svc_in_drop: bool, sym_name: &str) -> Result<Self, Error> {
        let scm = ScManager::open(None, None, crate::service::ScmAccess::CREATE_SERVICE)?;
        let access = ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE;
        let service = match scm.create_driver(name, binary_path, access, delete_svc_in_drop) {
            Ok(service) => service,
            Err(e) =>  {
                match e {
                    e if e.raw_os_error() == Some(ERROR_SERVICE_EXISTS.cast_signed()) => scm.open_service(name, access)?,
                    e => return Err(e),
                }
            }
        };
        service.start()?;
        let device = DeviceDriver::new(sym_name)?;
        Ok(Self {
            service,
            device,
        })
    }

    pub fn from_service(service: Service, sym_name: &str) -> Result<Self, Error> {
        service.start()?;
        let device = DeviceDriver::new(sym_name)?;
        Ok(Self {
            service,
            device,
        })
    }


    pub fn ioctl(&self, code: u32, input: Option<&[u8]>, output: Option<&mut [u8]>) -> Result<u32, Error> {
        self.device.ioctl(code, input, output)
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

        let handle = API_TABLE.create_file_w(sym_name.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0,
            core::ptr::null(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        );

        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(Error::last_os_error());
        }

        Ok(Self { handle })
    }

    pub fn ioctl(&self, code: u32, input: Option<&[u8]>, output: Option<&mut [u8]>) -> Result<u32, Error> {
        let (input_ptr, input_len) = match input {
            Some(buf) => (buf.as_ptr() as _, buf.len() as u32),
            None => (core::ptr::null(), 0),
        };

        let (output_ptr, output_len) = match output {
            Some(buf) => (buf.as_mut_ptr() as _, buf.len() as u32),
            None => (core::ptr::null_mut(), 0),
        };
        let mut returned = 0;
        let result = API_TABLE.device_io_control(self.handle, code, input_ptr, input_len, output_ptr, output_len, &mut returned);
        if result == 0 {
            return Err(Error::last_os_error());
        }
        Ok(returned)
    }
}