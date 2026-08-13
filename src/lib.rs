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
    use crate::example::intel::IntelDriver;
    use crate::mapper::module::{get_all_modules};

    #[test]
    pub fn how_it_works() {
    }

    #[test]
    pub fn intel_drivers() {
        let intl = IntelDriver::new("fall24", r"C:\code\test\testing.sys").unwrap();
        println!("dfriver créated is good1");
        let intel = IntelDriver::create_vuln_mapper("fall24".into(), &intl).unwrap_or_else(|e|panic!("failed to create vuln mapper : {e}"));
        println!("dfriver créated is good");
        let mut vuln = intel.map_unsigned_driver(include_bytes!("../test_driver/bin/drvhello.dll").to_vec()).unwrap_or_else(|e|panic!("failed to map vuln driver : {e:?}"));
        let map = vuln.call_entry_point().unwrap_or_else(|e|panic!("failed to call vuln entry point : {e}"));
        println!("call entry point: {}", map);
    }

    #[test]
    fn test_modules_load() {
        let modules = get_all_modules().unwrap();
        for module in modules {
            println!("{:#x} - {} ({})", module.img_base, module.fullpath, module.filename);
        }
    }
}