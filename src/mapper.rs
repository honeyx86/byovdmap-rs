use std::io::Error;
use std::mem::{offset_of, MaybeUninit};
use winkernl_rs::memory::pagewalk::{virtual_to_physical, WalkErr};
use winkernl_rs::sys::PAGE_SIZE;
use x86_64::{PhysAddr, VirtAddr};
use crate::cr3::*;
use crate::driver::DeviceDriver;
use crate::DriverMap;

pub enum TypeOfRw {
    Physical,
    Virtual,
}

pub enum MapErr<E> {
    InvalidPml4,
    InvalidPdpt,
    InvalidPd,
    InvalidPt,
    ReadError(E),
    WriteError(E),
    GlobalMemState(Error),
    NotFindedCr3,
}


impl<E> From<WalkErr<E>> for MapErr<E> {
    fn from(w: WalkErr<E>) -> Self {
        match w {
            WalkErr::ReadErr(e) => Self::ReadError(e),
            WalkErr::InvalidPml4(_) => Self::InvalidPml4,
            WalkErr::InvalidPdpt(_) => Self::InvalidPdpt,
            WalkErr::InvalidPde(_) => Self::InvalidPd,
            WalkErr::InvalidPte(_) => Self::InvalidPt,
        }
    }
}


pub struct VulnDriverMap<'a, T: DriverMap> {
    pub driver: &'a DeviceDriver,
    pub mapper: T,
    cr3: Option<PhysAddr>
}




impl<'a, T: DriverMap> VulnDriverMap<'a, T> {
    fn raw_read_memory(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), T::E> {
        self.mapper.read_memory(self.driver, addr, buf)
    }

    // fn raw_read_t<V>(&mut self, addr: u64) -> Result<V, T::E> {
    //     unsafe {
    //         let mut un = MaybeUninit::<V>::uninit();
    //         let slice = core::slice::from_raw_parts_mut(un.as_mut_ptr() as *mut u8, size_of::<V>());
    //         self.raw_read_memory(addr, slice)?;
    //         Ok(un.assume_init())
    //     }
    // }

    pub fn drv_virtual_to_physical(&mut self, cr3: PhysAddr, va: VirtAddr) -> Result<PhysAddr, MapErr<T::E>> {
        let (addr, _) = virtual_to_physical(cr3, va, |phys_addr, buf|self.raw_read_memory(phys_addr.as_u64(), buf))?;
        Ok(addr)
    }

    pub fn read_memory(&mut self, va: VirtAddr, buf: &mut [u8]) -> Result<(), MapErr<T::E>> {
        match self.cr3 {
            Some(cr3) => {
                let phys = self.drv_virtual_to_physical(cr3, va)?;
                self.raw_read_memory(phys.as_u64(), buf)
            }
            None => self.raw_read_memory(va.as_u64(), buf)
        }.map_err(MapErr::ReadError)
    }


    pub fn find_system_cr3_low_stub(&mut self) -> Result<u64, MapErr<T::E>> {
        let mut page_buf = [0u8; 4096];
        let lm_target_offset = offset_of!(ProcessorStartBlock, lm_target);
        let cr3_offset = offset_of!(ProcessorStartBlock, processor_state) + offset_of!(KProcessorState, special_registers) + offset_of!(KSpecialRegisters, cr3);
        for phys_addr in (0x1000..0x100000).step_by(PAGE_SIZE as usize) {
            if self.raw_read_memory(phys_addr, &mut page_buf).is_err() {
                continue;
            }

            let jmp_bytes = u64::from_le_bytes([
                page_buf[0], page_buf[1], page_buf[2], page_buf[3],
                page_buf[4], page_buf[5], page_buf[6], page_buf[7],
            ]);

            if 0x00000001000600E9 != (0xffffffffffff00ff & jmp_bytes) {
                continue;
            }

            let lm_target = u64::from_le_bytes([
                page_buf[lm_target_offset],     page_buf[lm_target_offset + 1],
                page_buf[lm_target_offset + 2], page_buf[lm_target_offset + 3],
                page_buf[lm_target_offset + 4], page_buf[lm_target_offset + 5],
                page_buf[lm_target_offset + 6], page_buf[lm_target_offset + 7],
            ]);


            if (lm_target >> 47) != 0x1FFFF {
                continue;
            }
            let root_table_addr = u64::from_le_bytes([
                page_buf[cr3_offset],     page_buf[cr3_offset + 1],
                page_buf[cr3_offset + 2], page_buf[cr3_offset + 3],
                page_buf[cr3_offset + 4], page_buf[cr3_offset + 5],
                page_buf[cr3_offset + 6], page_buf[cr3_offset + 7],
            ]);
            if root_table_addr != 0 && (root_table_addr & 0xFFF) == 0 {
                return Ok(root_table_addr);
            }
        }
        Err(MapErr::NotFindedCr3)
    }

    pub fn new(mapper: T, driver: &'a DeviceDriver) -> Result<Self, MapErr<T::E>> {
        let mut this = Self { driver, mapper, cr3: None };
        match T::TYPE_OF_RW {
            TypeOfRw::Virtual => Ok(this),
            TypeOfRw::Physical => {
                this.find_system_cr3_low_stub()?;
                Ok(this)
            },
        }
    }
}