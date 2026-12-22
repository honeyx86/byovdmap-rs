use peload_rs::execute::MfsRegister;
use peload_rs::hashbrown::HashMap;
use crate::driver::DeviceDriver;
use crate::mapper::{FuncHook, TypeOfRw};

pub mod api;
pub mod service;
mod helper;
pub mod driver;
pub mod mapper;
pub mod idrv;



pub enum ExecuteMode<'a, T: DriverMap> {
    Default(Option<FuncHook>),
    Callback(&'a dyn Fn(&mut T, &DeviceDriver, u64, HashMap<MfsRegister, u64>) -> Result<u64, T::E>)
}


impl<T: DriverMap> Default for ExecuteMode<'_, T> {
    fn default() -> Self {
        ExecuteMode::Default(None)
    }
}

pub trait DriverMap {
    type E;

    fn type_of_rw(&mut self) -> TypeOfRw;
    fn read_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &mut [u8]) -> Result<(), Self::E>;
    fn write_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &[u8]) -> Result<(), Self::E>;
}


#[cfg(test)]
pub mod test {
    use crate::idrv::atszio::AsusDriver;
    use crate::idrv::intel::IntelDriver;
    use crate::mapper::module::{get_all_modules};

    #[test]
    pub fn intel_drivers() {
        const NAME: &str = "fall24";
        const PATH: &str = r"C:\code\test\intel.sys";
        let intl = IntelDriver::new(NAME, PATH).unwrap();
        println!("step1");
        let intel = IntelDriver::create_vuln_mapper(PATH.into(), &intl).unwrap_or_else(|e|panic!("failed to create vuln mapper : {e}"));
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
        let intel = IntelDriver::create_vuln_mapper(PATH.into(), &intl).unwrap_or_else(|e|panic!("failed to create vuln mapper : {e}"));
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
        let asus = AsusDriver::create_vuln_mapper(PATH.into(), &asus).unwrap();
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