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
    use crate::example::atszio::AsusDriver;
    use crate::example::intel::IntelDriver;
    use crate::example::winring0::WinRing0Driver;
    use crate::mapper::module::{get_all_modules};

    #[test]
    pub fn intel_drivers() {
        const NAME: &str = "fall24";
        let intl = IntelDriver::new(NAME, r"C:\code\test\intel.sys").unwrap();
        println!("step1");
        let intel = IntelDriver::create_vuln_mapper(NAME.into(), &intl).unwrap_or_else(|e|panic!("failed to create vuln mapper : {e}"));
        println!("step2");
        let mut vuln = intel.map_unsigned_driver(include_bytes!("../test_driver/bin/drvhello.dll").to_vec()).unwrap_or_else(|e|panic!("failed to map vuln driver : {e:?}"));
        println!("step3");
        std::thread::sleep(std::time::Duration::from_secs(10));
        let map = vuln.call_entry_point().unwrap_or_else(|e|panic!("failed to call vuln entry point : {e}"));
        println!("call entry point: {}", map);
    }


    #[test]
    pub fn winring0_drivers() {
        const NAME: &str = "fall25";
        let rtcore = WinRing0Driver::new(NAME, r"C:\code\test\WinRing0x64.sys").unwrap();
        println!("step 1 is good");
        let rtcore = WinRing0Driver::create_vuln_mapper(NAME.into(), &rtcore).unwrap();
        println!("step 2 is good");
        let mut vuln = rtcore.map_unsigned_driver(include_bytes!("../test_driver/bin/drvhello.dll").to_vec()).unwrap();
        println!("step 3 is good");
        let ntstat = vuln.call_entry_point().unwrap();
        println!("step 4 is good");
        println!("NTSTATUS of entrypoint = {:#x}", ntstat);
    }

    #[test]
    pub fn asus_drivers() {
        const NAME: &str = "fall26";
        let asus = AsusDriver::new(NAME, r"C:\code\test\asus.sys").unwrap();
        let asus = AsusDriver::create_vuln_mapper(NAME.into(), &asus).unwrap();
        let mut vuln = asus.map_unsigned_driver(include_bytes!("../test_driver/bin/drvhello.dll").to_vec()).unwrap();
        let status = vuln.call_entry_point().unwrap();
        println!("call entry point: {}", status);
    }

    #[test]
    fn test_modules_load() {
        let modules = get_all_modules().unwrap();
        for module in modules {
            println!("{:#x} - {} ({})", module.img_base, module.fullpath, module.filename);
        }
    }
}