#![feature(cstr_display)]

use crate::driver::DeviceDriver;
use crate::mapper::TypeOfRw;

pub mod api;
pub mod service;
mod helper;
pub mod driver;
pub mod mapper;
pub mod cr3;

pub trait DriverMap {
    const TYPE_OF_RW: TypeOfRw;
    type E;
    fn read_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &mut [u8]) -> Result<(), Self::E>;
    fn write_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &[u8]) -> Result<(), Self::E>;
}
