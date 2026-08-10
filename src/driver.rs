use std::io::Error;

use crate::service::{ScManager, Service, ServiceAccess};

pub struct WinDriver {
    service: Service,
}

impl WinDriver {
    pub fn new(name: &str, binary_path: &str) -> Result<Self, Error> {
        let scm = ScManager::open(None, None, crate::service::ScmAccess::CREATE_SERVICE)?;
        let service = scm.create_driver(name, binary_path, ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE)?;
        service.start()?;
        Ok(Self {
            service,
        })
    }

    pub fn from_service(service: Service) -> Result<Self, Error> {
        service.start()?;
        Ok(Self {
            service,
        })
    }
}

impl Drop for WinDriver {
    fn drop(&mut self) {
        let _ = self.service.stop();
    }
}