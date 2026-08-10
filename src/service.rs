use std::io::Error;
use windows_sys::Win32::System::Services::*;

use crate::api::API_TABLE;

bitflags::bitflags! {
    pub struct ScmAccess: u32 {
        const CONNECT           = SC_MANAGER_CONNECT;
        const CREATE_SERVICE    = SC_MANAGER_CREATE_SERVICE;
        const ENUMERATE_SERVICE = SC_MANAGER_ENUMERATE_SERVICE;
    }
}

pub struct ScManager {
    handle: SC_HANDLE,
}

fn opt_str_to_wide(ostr: Option<String>) -> Option<Vec<u16>> {
    ostr.map(|s| s.encode_utf16().chain(std::iter::once(0)).collect())
}

impl ScManager {
    pub fn open(machine: Option<String>, db_name: Option<String>, access: ScmAccess) -> Result<Self, Error> {
        let machine = opt_str_to_wide(machine);
        let db_name = opt_str_to_wide(db_name);

        let pmachine = machine.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        let pdbname = db_name.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());

        let handle = API_TABLE.open_sc_manager_w(pmachine, pdbname, access.bits());
        if handle.is_null() {
            return Err(Error::last_os_error());
        }

        Ok(Self { handle })
    }
}

impl Drop for ScManager {
    fn drop(&mut self) {
        API_TABLE.close_service_handle(self.handle);
    }
}