use std::io;
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
use crate::driver::{DeviceDriver, WinDriver};

pub mod intel;
pub mod winring0;
pub mod atszio;

pub fn drv_is_run(sym_name: &str) -> bool {
    DeviceDriver::new(sym_name, 0).is_ok()
}

pub fn new_driver(sym_name: &str, svc_name: &str, path: &str) -> Result<WinDriver, io::Error> {
    if drv_is_run(sym_name) {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "Driver is already loaded; fix this and re try to load"));
    }
    WinDriver::new(svc_name, path, true, sym_name, GENERIC_READ | GENERIC_WRITE)
}