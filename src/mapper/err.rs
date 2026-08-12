use std::io::Error;
use winkernl_rs::memory::pagewalk::WalkErr;

pub enum MapErr<E> {
    InvalidPml4,
    InvalidPdpt,
    InvalidPd,
    InvalidPt,
    ReadError(E),
    WriteError(E),
    GetModule(Error),
    NotFindedCr3,
    ParsePe(goblin::error::Error),
    ReadFile(Error),
    NotFindedExport(String),
    AddressTooFar,
    AllocFailed,
    GetSymbol(String),
    LoadModule(libloading::Error),
    LoadModuleRaw(Error),
    GetFileName(Error),
    NotGoodMode,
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