pub mod wdfilter;
pub mod piddb;
pub mod bucket;
pub mod mmunloaded;

use goblin::pe::PE;
use winkernl_rs::sys::{LIST_ENTRY, NTSTATUS, UNICODE_STRING};
use crate::DriverMap;
use crate::mapper::err::MapErr;
use crate::mapper::module::get_module_from_modules;
use crate::mapper::VulnDriverMap;
use iced_x86::{Decoder, DecoderOptions};
use x86_64::VirtAddr;

#[repr(C)]
#[derive(Default)]
pub struct PiDDBCacheEntry {
    pub list: LIST_ENTRY,
    pub driver_name: UNICODE_STRING,
    pub time_date_stamp: u32,
    pub load_status: NTSTATUS,
    pub shim_data: [u8; 16],
}


struct PatternSearch {
    pattern: Vec<Option<u8>>,
    offset: usize,
}


impl<'a, T: DriverMap> VulnDriverMap<'a, T> {
    fn find_pattern_absolute(&mut self, addr: VirtAddr, size: usize, patterns: &[PatternSearch]) -> Result<Option<u64>, MapErr<T::E>> {
        let mut buffer = vec![0u8; size];
        self.vuln_read_memory(addr, &mut buffer)?;

        for search in patterns {
            let pattern = &search.pattern;
            if pattern.is_empty() || size < pattern.len() {
                continue;
            }
            for i in 0..=(size - pattern.len()) {
                let found = pattern.iter().enumerate().all(|(j, byte)| byte.map_or(true, |b| buffer[i + j] == b));
                if found {
                    return Ok(Some(addr.as_u64() + i as u64 + search.offset as u64));
                }
            }
        }

        Ok(None)
    }

    fn search_pattern(&mut self, patterns: &[PatternSearch], module: &str, path: &str, sec_name: &str) -> Result<Option<u64>, MapErr<T::E>> {
        for search in patterns {
            if let Some(address) = self.find_pattern_in_section(module, path, sec_name, &search.pattern)? {
                return Ok(Some(address + search.offset as u64))
            }
        }
        Ok(None)
    }


    pub fn read_and_resolve_rel_addr(&mut self, addr: VirtAddr, nb_byte: usize, insn_count: Option<usize>) -> Result<Option<u64>, MapErr<T::E>> {
        let mut buf = vec![0u8; nb_byte];
        self.vuln_read_memory(addr, &mut buf)?;
        Ok(Self::resolve_rel_addr(&buf, addr.as_u64(), insn_count))
    }

    fn resolve_rel_addr(buf: &[u8], addr: u64, insn_count: Option<usize>) -> Option<u64> {
        let mut dec = Decoder::with_ip(64, buf, addr, DecoderOptions::NONE);
        match insn_count {
            Some(count) => {
                for _ in 0..count {
                    if !dec.can_decode() {
                        break;
                    }
                    let insn = dec.decode();
                    if insn.near_branch_target() != 0 {
                        return Some(insn.near_branch_target())
                    }
                    if insn.is_ip_rel_memory_operand() {
                        return Some(insn.ip_rel_memory_address());
                    }
                }
            }
            None => {
                while dec.can_decode() {
                    let insn = dec.decode();
                    if insn.near_branch_target() != 0 {
                        return Some(insn.near_branch_target())
                    }
                    if insn.is_ip_rel_memory_operand() {
                        return Some(insn.ip_rel_memory_address());
                    }
                }
            }
        }

        None
    }


    pub fn find_pattern_in_section(&self, module: &str, path: &str, sec_name: &str, pattern: &[Option<u8>]) -> Result<Option<u64>, MapErr<T::E>> {
        let module = get_module_from_modules(module, &self.loaded).map_err(MapErr::ModuleNotFound)?;
        let kernel_base = module.img_base;

        let file = std::fs::read(path).map_err(MapErr::ReadFileError)?;
        let pe = PE::parse(&file).unwrap();

        let pattern_len = pattern.len();
        if pattern_len == 0 {
            return Ok(None);
        }

        for section in &pe.sections {
            let current_sec_name = section.name().unwrap_or("");

            if current_sec_name == sec_name {
                let sec_bytes = section.data(&file).unwrap().unwrap();
                if sec_bytes.len() < pattern_len {
                    return Ok(None);
                }
                for i in 0..=(sec_bytes.len() - pattern_len) {
                    let mut finded = true;
                    for j in 0..pattern_len {
                        if let Some(pat_byte) = pattern[j] {
                            if sec_bytes[i + j] != pat_byte {
                                finded = false;
                                break;
                            }
                        }
                    }
                    if finded {
                        let rva = section.virtual_address as u64 + i as u64;
                        let k_addr = kernel_base + rva;
                        return Ok(Some(k_addr));
                    }
                }
            }
        }
        Ok(None)
    }
}