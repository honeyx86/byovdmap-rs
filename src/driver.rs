use std::io::Error;
use windows_sys::Win32::Foundation::*;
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
    pub fn new(name: &str, binary_path: &str, delete_svc_in_drop: bool, sym_name: &str, sym_access: u32) -> Result<Self, Error> {
        let scm = ScManager::open(None, None, crate::service::ScmAccess::CREATE_SERVICE)?;
        println!("SCM OK - {name} ({})", binary_path);
        let access = ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE;
        let service = match scm.create_driver(name, binary_path, access, delete_svc_in_drop) {
            Ok(service) => service,
            Err(e) => {
                match e {
                    e if e.raw_os_error() == Some(ERROR_SERVICE_EXISTS.cast_signed()) => scm.open_service(name, access)?,
                    e => return Err(e),
                }
            }
        };
        println!("drv crée");
        service.start()?;
        println!("srvc start");
        let device = DeviceDriver::new(sym_name, sym_access)?;
        println!("dev open");
        Ok(Self {
            service,
            device,
        })
    }

    pub fn from_service(service: Service, sym_name: &str, sym_acc: u32) -> Result<Self, Error> {
        service.start()?;
        let device = DeviceDriver::new(sym_name, sym_acc)?;
        Ok(Self {
            service,
            device,
        })
    }

    pub fn service(&self) -> &Service {
        &self.service
    }
    
    pub fn device_ctrl(&self) -> &DeviceDriver {
        &self.device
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
    pub fn new(sym_name: &str, access: u32) -> Result<Self, Error> {
        let sym_name = to_wide(sym_name);
        let handle = API_TABLE.create_file_w(sym_name.as_ptr(), access, 0, core::ptr::null(), OPEN_EXISTING, 0, core::ptr::null_mut());
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(Error::last_os_error());
        }
        Ok(Self { handle })
    }


    pub(crate) fn raw_ioctl(&self, code: u32, in_ptr: *const core::ffi::c_void, in_len: u32, out_ptr: *mut core::ffi::c_void, out_len: u32) -> Result<u32, Error> {
        let mut returned = 0u32;
        let result = API_TABLE.device_io_control(self.handle, code, in_ptr, in_len, out_ptr, out_len, &mut returned);
        if result == 0 {
            Err(Error::last_os_error())
        } else {
            Ok(returned)
        }
    }

    pub fn ioctl(&self, code: u32, input: Option<&mut [u8]>, output: Option<&mut [u8]>) -> Result<u32, Error> {
        let (in_ptr, in_len) = input.map(|b| (b.as_ptr() as _, b.len() as u32)).unwrap_or((core::ptr::null(), 0));
        let (out_ptr, out_len) = output.map(|b| (b.as_mut_ptr() as _, b.len() as u32)).unwrap_or((core::ptr::null_mut(), 0));
        self.raw_ioctl(code, in_ptr, in_len, out_ptr, out_len)
    }

    pub fn ioctl_i_t<T>(&self, code: u32, input: Option<&mut T>, output: Option<&mut [u8]>) -> Result<u32, Error> {
        let (in_ptr, in_len) = input.map(|v| (v as *const T as _, size_of::<T>() as u32)).unwrap_or((core::ptr::null(), 0));
        let (out_ptr, out_len) = output.map(|b| (b.as_mut_ptr() as _, b.len() as u32)).unwrap_or((core::ptr::null_mut(), 0));
        self.raw_ioctl(code, in_ptr, in_len, out_ptr, out_len)
    }

    pub fn ioctl_t<T, R>(&self, code: u32, input: Option<&mut T>, output: Option<&mut R>) -> Result<u32, Error> {
        let (in_ptr, in_len) = input.map(|v| (v as *const T as _, size_of::<T>() as u32)).unwrap_or((core::ptr::null(), 0));
        let (out_ptr, out_len) = output.map(|v| (v as *mut R as _, size_of::<R>() as u32)).unwrap_or((core::ptr::null_mut(), 0));
        self.raw_ioctl(code, in_ptr, in_len, out_ptr, out_len)
    }
}