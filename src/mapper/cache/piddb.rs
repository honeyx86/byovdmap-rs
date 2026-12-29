use std::mem::offset_of;
use std::path::Path;
use goblin::pe::PE;
use peload_rs::backend::LoaderBackend;
use crate::DriverMap;
use crate::mapper::cache::{PatternSearch, PiDDBCacheEntry};
use crate::mapper::VulnDriverMap;
use winkernl_rs::sys::{LIST_ENTRY, RTL_AVL_TABLE, ULONG, UNICODE_STRING};
use x86_64::VirtAddr;
use crate::helper::to_wide;
use crate::mapper::err::MapErr;
use crate::mapper::execute::RsrcAcquired;

impl<'a, T: DriverMap> VulnDriverMap<'a, T> {
    pub fn find_piddbcache_avl(&mut self, cache_table: u64, timestamp: u32, name: &str) -> Result<*const PiDDBCacheEntry, MapErr<T::E>> {
        let mut driver_name_w = to_wide(name);
        let char_count = driver_name_w.len() - 1;
        let length_bytes = (char_count * size_of::<u16>()) as u16;
        let max_length_bytes = (driver_name_w.len() * size_of::<u16>()) as u16;

        let mut lookup_entry = PiDDBCacheEntry {
            driver_name: UNICODE_STRING {
                Length: length_bytes,
                MaximumLength: max_length_bytes,
                Buffer: driver_name_w.as_mut_ptr(),
            },
            time_date_stamp: timestamp,
            ..Default::default()
        };
        self.call_rtl_lookup_elm(cache_table as _, &mut lookup_entry)
    }


    fn get_piddb_cache_table(&mut self) -> Result<u64, MapErr<T::E>> {
        let piddb_cache_table_pat = [
            PatternSearch {
                pattern: vec![Some(0x66), Some(0x03), Some(0xD2), Some(0x48), Some(0x8D), Some(0x0D)],
                offset: 0,
            },
            PatternSearch {
                pattern: vec![Some(0x48), Some(0x8B), Some(0xF9), Some(0x33), Some(0xC0), Some(0x48), Some(0x8D), Some(0x0D)],
                offset: 2,
            }
        ];
        let piddb_table_insn = self.search_pattern(&piddb_cache_table_pat, "ntoskrnl.exe", r"C:\Windows\System32\ntoskrnl.exe", "PAGE")?.ok_or(MapErr::PiddbCacheTableNotFound)?;
        self.read_and_resolve_rel_addr(VirtAddr::new(piddb_table_insn), 160, None)?.ok_or(MapErr::PiddbCacheInvalid)
    }

    fn get_piddb_lock(&mut self) -> Result<u64, MapErr<T::E>> {
        let pattern_lock = [
            PatternSearch {
                pattern: vec![Some(0x8B), Some(0xD8), Some(0x85), Some(0xC0), Some(0x0F), Some(0x88), None, None, None, None, Some(0x65), Some(0x48), Some(0x8B), Some(0x04),
                    Some(0x25), None, None, None, None, Some(0x66), Some(0xFF), Some(0x88), None, None, None, None, Some(0xB2), Some(0x01), Some(0x48), Some(0x8D),
                    Some(0x0D), None, None, None, None, Some(0xE8), None, None, None, None, Some(0x4C), Some(0x8B), None, Some(0x24),
                ],
                offset: 28,
            },
            PatternSearch {
                pattern: vec![Some(0x48), Some(0x8B), Some(0x0D), None, None, None, None, Some(0x48), Some(0x85), Some(0xC9), Some(0x0F), Some(0x85), None, None, None,
                    None, Some(0x48), Some(0x8D), Some(0x0D), None, None, None, None, Some(0xE8), None, None, None, None, Some(0xE8),
                ],
                offset: 16,
            },
            PatternSearch {
                pattern: vec![Some(0x8B), Some(0xD8), Some(0x85), Some(0xC0), Some(0x0F), Some(0x88), None, None, None, None, Some(0x65), Some(0x48),
                    Some(0x8B), Some(0x04), Some(0x25), None, None, None, None, Some(0x48), Some(0x8D), Some(0x0D), None, None, None,
                    None, Some(0xB2), Some(0x01), Some(0x66), Some(0xFF), Some(0x88), None, None, None, None, Some(0x90), Some(0xE8),
                    None, None, None, None, Some(0x4C), Some(0x8B), None, Some(0x24),
                ],
                offset: 19,
            }
        ];
        let piddblock_insn = self.search_pattern(&pattern_lock, "ntoskrnl.exe", r"C:\Windows\System32\ntoskrnl.exe", "PAGE")?.ok_or(MapErr::PiddbCacheLockNotFound)?;
        self.read_and_resolve_rel_addr(VirtAddr::new(piddblock_insn), 160, None)?.ok_or(MapErr::PiddbCacheInvalid)
    }

    pub fn clear_piddb_cache(&mut self) -> Result<(), MapErr<T::E>> {
        #[cfg(feature = "logs")]
        log::info!("Clearing piddb cache...");
        let cache_table = self.get_piddb_cache_table()?;
        #[cfg(feature = "logs")]
        log::debug!("Cache table found at address {:#x}", cache_table);
        let lock = self.get_piddb_lock()?;
        #[cfg(feature = "logs")]
        {
            log::debug!("Piddb Lock found at address {:#x}", lock);
            log::info!("Acquire Lock");
        }
        let locked = RsrcAcquired::new(self, lock as _)?;
        let drv_data = std::fs::read(&locked.mapper.driver_path).map_err(MapErr::ReadFileError)?;
        let drv_pe = PE::parse(&drv_data).map_err(MapErr::ParsePeError)?;
        let timestamp = drv_pe.header.coff_header.time_date_stamp;
        let file_name = Path::new(&locked.mapper.driver_path).file_name().unwrap().to_string_lossy().to_string();
        #[cfg(feature = "logs")]
        {
            log::debug!("Pe Timestamp = {:#x}", timestamp);
            log::debug!("Filename = {}", file_name);
        }
        let finded = locked.mapper.find_piddbcache_avl(cache_table, timestamp, &file_name)?;
        if finded.is_null() {
            return Err(MapErr::PiddbEntryNotFound);
        }
        let finded = finded as u64;
        #[cfg(feature = "logs")]
        log::debug!("PiddbEntry found at address {:#x}", finded);
        let list = locked.mapper.read_memory_t::<LIST_ENTRY>(finded + offset_of!(PiDDBCacheEntry, list) as u64)?;
        let back = list.Blink as u64;
        let next = list.Flink as u64;
        #[cfg(feature = "logs")]
        {
            log::debug!("PiDDB list entry = (back = {:#x}, next = {:#x})", back, next);
        }
        locked.mapper.write_memory_t(back + offset_of!(LIST_ENTRY, Flink) as u64, next)?;
        locked.mapper.write_memory_t(next + offset_of!(LIST_ENTRY, Blink) as u64, back)?;
        let res = locked.mapper.call_rtl_delete_elm(cache_table as _, finded as _)?;
        if !res {
            return Err(MapErr::PiddbEntryDeletionFailed);
        }
        let delete_count_addr = cache_table + offset_of!(RTL_AVL_TABLE, DeleteCount) as u64;
        let delete_count = locked.mapper.read_memory_t::<ULONG>(delete_count_addr)?;
        #[cfg(feature = "logs")]
        log::debug!("delete count = {delete_count}");
        if delete_count > 0 {
            locked.mapper.write_memory_t::<ULONG>(delete_count_addr, delete_count - 1)?;
        }
        #[cfg(feature = "logs")]
        log::info!("Piddb cache cleanup completed successfully");
        Ok(())
    }
}