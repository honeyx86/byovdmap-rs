use std::io;
use ntapi::ntseapi::SE_LOAD_DRIVER_PRIVILEGE;
use windows_sys::Win32::Foundation::{RtlNtStatusToDosError, UNICODE_STRING};
use winreg::HKLM;
use crate::helper::to_wide;
use windows_sys::Win32::System::WindowsProgramming::*;
use crate::api::API_TABLE;

pub struct CustomServiceDriver {
    driver_reg_path: String,
    service_path: String,
}

impl Drop for CustomServiceDriver {
    fn drop(&mut self) {
        let mut driver_reg_path = to_wide(&self.driver_reg_path);
        let mut unicode = UNICODE_STRING::default();
        unsafe {
            RtlInitUnicodeString(&mut unicode, driver_reg_path.as_mut_ptr());
        }
        let result = API_TABLE.nt_unload_driver(&mut unicode);
        println!("resres = {:#x}", result);
        HKLM.delete_subkey_all(&self.service_path).unwrap();
    }
}

impl CustomServiceDriver {
    pub fn new(service_name: &str, driver_path: &str) -> Result<Self, io::Error> {
        let service_path = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}");
        let nt_path = format!(r"\??\{driver_path}");
        let (path, _) = HKLM.create_subkey(&service_path)?;
        let driver_reg_path = format!(r"\Registry\Machine\System\CurrentControlSet\Services\{service_name}");
        let driver = Self {
            driver_reg_path,
            service_path,
        };
        path.set_value("ImagePath", &nt_path)?;
        path.set_value("Type", &1u32)?;

        let mut driver_reg_path = to_wide(&driver.driver_reg_path);
        let mut unicode = UNICODE_STRING::default();
        unsafe {
            RtlInitUnicodeString(&mut unicode, driver_reg_path.as_mut_ptr());
        }
        let mut seloadriverwasenable = 0;
        let ntat = API_TABLE.rtl_adjust_privilege(SE_LOAD_DRIVER_PRIVILEGE as _, true as _, false as _, &mut seloadriverwasenable);
        if ntat < 0 {
            let win32_err = unsafe { RtlNtStatusToDosError(ntat) };
            return Err(io::Error::from_raw_os_error(win32_err as i32));
        }

        let ntat = API_TABLE.nt_load_driver(&mut unicode);
        if ntat < 0 {
            let win32_err = unsafe { RtlNtStatusToDosError(ntat) };
            return Err(io::Error::from_raw_os_error(win32_err as i32));
        }
        Ok(driver)
    }
}