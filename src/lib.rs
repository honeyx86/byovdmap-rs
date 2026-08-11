#![feature(cstr_display)]

use crate::driver::DeviceDriver;
use crate::mapper::TypeOfRw;

pub mod api;
pub mod service;
mod helper;
pub mod driver;
pub mod mapper;

pub trait DriverMap {
    const TYPE_OF_RW: TypeOfRw;
    type E;
    fn read_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &mut [u8]) -> Result<(), Self::E>;
    fn write_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &[u8]) -> Result<(), Self::E>;
}


#[cfg(test)]
pub mod test {
    use ntapi::ntexapi::{NtQuerySystemInformation, SystemBasicInformation};
    use crate::mapper::module::get_module;

    #[test]
    pub fn how_it_works() {
        let ntso = get_module("dxgkrnl.sys").unwrap();
        println!("df = {:#x}", ntso.ImageBase as usize);
    }

    #[test]
    fn test_nt_query() {
        let mut buffer = vec![0u8; 4096];
        let mut return_length = 0u32;

        let status = unsafe {
            NtQuerySystemInformation(SystemBasicInformation, buffer.as_mut_ptr() as *mut _, buffer.len() as u32, &mut return_length)
        };

        println!("status = {:#x}", status as u32);
        println!("return_length = {}", return_length);
    }
}