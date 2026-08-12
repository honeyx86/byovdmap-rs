#![feature(cstr_display)]

use crate::driver::DeviceDriver;
use crate::mapper::TypeOfRw;

pub mod api;
pub mod service;
mod helper;
pub mod driver;
pub mod mapper;
pub mod example;

pub trait DriverMap {
    const TYPE_OF_RW: TypeOfRw;
    type E;
    fn read_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &mut [u8]) -> Result<(), Self::E>;
    fn write_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &[u8]) -> Result<(), Self::E>;
}


#[cfg(test)]
pub mod test {
    use crate::mapper::module::{get_all_modules};

    #[test]
    pub fn how_it_works() {
    }

    #[test]
    fn test_modules_load() {
        let modules = get_all_modules().unwrap();
        for module in modules {
            println!("{:#x} - {} ({})", module.img_base, module.fullpath, module.filename);
        }
    }
}