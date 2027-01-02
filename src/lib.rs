use crate::driver::DeviceDriver;
use crate::mapper::PrimitiveType;

pub mod api;
pub mod service;
mod helper;
pub mod driver;
pub mod mapper;
pub mod idrv;


pub trait DriverMap {
    type E;

    fn type_of_primitive(&mut self) -> PrimitiveType;
    fn read_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &mut [u8]) -> Result<(), Self::E>;
    fn write_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &[u8]) -> Result<(), Self::E>;
}


#[cfg(test)]
pub mod test {
    use crate::idrv::atszio::AsusDriver;
    use crate::idrv::intel::IntelDriver;
    use crate::mapper::{DrvOption, VulnDriverMap};
    use crate::mapper::module::{get_all_modules};

    #[test]
    pub fn intel_drivers() {
        const NAME: &str = "fall24";
        const PATH: &str = r"C:\code\test\intel.sys";
        let intl = IntelDriver::new(NAME, PATH).unwrap();
        println!("step1");
        let map_option = DrvOption::default();
        let intel = VulnDriverMap::new(IntelDriver, PATH.into(), &intl.device_ctrl(), map_option).unwrap_or_else(|e|panic!("failed to create vuln mapper : {e}"));
        println!("step2");
        let mut vuln = intel.map_unsigned_driver(include_bytes!("../example/bin/drvhello.dll").to_vec()).unwrap_or_else(|e|panic!("failed to map vuln driver : {e:?}"));
        println!("step3");
        let map = vuln.call_entry_point().unwrap_or_else(|e|panic!("failed to call vuln entry point : {e}"));
        println!("call entry point: {:#x}", map);
    }

    #[test]
    pub fn intel_drivers_sym_drv() {
        const NAME: &str = "fall24";
        const PATH: &str = r"C:\code\test\intel.sys";
        let intl = IntelDriver::new(NAME, PATH).unwrap();
        println!("step1");
        let map_option = DrvOption::default();
        let intel = VulnDriverMap::new(IntelDriver, PATH.into(), &intl.device_ctrl(), map_option).unwrap_or_else(|e|panic!("failed to create vuln mapper : {e}"));
        println!("step2");
        let mut vuln = intel.map_unsigned_driver(include_bytes!("../example/bin/symname.dll").to_vec()).unwrap_or_else(|e|panic!("failed to map vuln driver : {e:?}"));
        println!("step3");
        let map = vuln.call_entry_point().unwrap_or_else(|e|panic!("failed to call vuln entry point : {e}"));
        println!("call entry point: {:#x}", map);
    }

    #[test]
    pub fn asus_drivers() {
        const NAME: &str = "fall26";
        const PATH: &str = r"C:\code\test\asus.sys";
        let asus = AsusDriver::new(NAME, PATH).unwrap();
        let map_option = DrvOption::default();
        let asus = VulnDriverMap::new(AsusDriver, PATH.into(), asus.device_ctrl(), map_option).unwrap();
        let mut vuln = asus.map_unsigned_driver(include_bytes!("../example/bin/drvhello.dll").to_vec()).unwrap();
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