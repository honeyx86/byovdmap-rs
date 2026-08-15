use std::fmt::{Debug, Display, Formatter};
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
    PidbCacheNotFound,
    PiddbCacheInvalid,
    PiddbEntryNotFound,
    PiddbDeleteEntry,
}

impl<E: Display> Display for MapErr<E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPml4 => write!(f, "Invalid PML4"),
            Self::InvalidPdpt => write!(f, "Invalid PDPT"),
            Self::InvalidPd => write!(f, "Invalid PD"),
            Self::InvalidPt => write!(f, "Invalid PT"),
            Self::ReadError(e) => write!(f, "Read error: {e}"),
            Self::WriteError(e) => write!(f, "Write error: {e}"),
            Self::GetModule(e) => write!(f, "Failed to get module: {e}"),
            Self::NotFindedCr3 => write!(f, "CR3 not found"),
            Self::ParsePe(e) => write!(f, "PE parsing error: {e}"),
            Self::ReadFile(e) => write!(f, "Failed to read file: {e}"),
            Self::NotFindedExport(name) => write!(f, "Export not found: {name}"),
            Self::AddressTooFar => write!(f, "Address is too far"),
            Self::AllocFailed => write!(f, "Allocation failed"),
            Self::GetSymbol(name) => write!(f, "Failed to get symbol: {name}"),
            Self::LoadModule(e) => write!(f, "Failed to load module: {e}"),
            Self::LoadModuleRaw(e) => write!(f, "Failed to load module: {e}"),
            Self::GetFileName(e) => write!(f, "Failed to get filename: {e}"),
            Self::NotGoodMode => write!(f, "Invalid mode"),
            Self::PidbCacheNotFound => write!(f, "PiDDB Cache lock or table not found"),
            Self::PiddbCacheInvalid => write!(f, "PiDDB Cache table points to an invalid address"),
            Self::PiddbEntryNotFound => write!(f, "Target driver entry not found in PiDDB Cache"),
            Self::PiddbDeleteEntry => write!(f, "Failed to delete driver entry in PiDDB cache"),
        }
    }
}

impl<E: Debug> Debug for MapErr<E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPml4 => write!(f, "InvalidPml4"),
            Self::InvalidPdpt => write!(f, "InvalidPdpt"),
            Self::InvalidPd => write!(f, "InvalidPd"),
            Self::InvalidPt => write!(f, "InvalidPt"),
            Self::ReadError(e) => f.debug_tuple("ReadError").field(e).finish(),
            Self::WriteError(e) => f.debug_tuple("WriteError").field(e).finish(),
            Self::GetModule(e) => f.debug_tuple("GetModule").field(e).finish(),
            Self::NotFindedCr3 => write!(f, "NotFindedCr3"),
            Self::ParsePe(e) => f.debug_tuple("ParsePe").field(e).finish(),
            Self::ReadFile(e) => f.debug_tuple("ReadFile").field(e).finish(),
            Self::NotFindedExport(name) => f.debug_tuple("NotFindedExport").field(name).finish(),
            Self::AddressTooFar => write!(f, "AddressTooFar"),
            Self::AllocFailed => write!(f, "AllocFailed"),
            Self::GetSymbol(name) => f.debug_tuple("GetSymbol").field(name).finish(),
            Self::LoadModule(e) => f.debug_tuple("LoadModule").field(e).finish(),
            Self::LoadModuleRaw(e) => f.debug_tuple("LoadModuleRaw").field(e).finish(),
            Self::GetFileName(e) => f.debug_tuple("GetFileName").field(e).finish(),
            Self::NotGoodMode => write!(f, "NotGoodMode"),
            Self::PidbCacheNotFound => write!(f, "PidbCacheNotFound"),
            Self::PiddbCacheInvalid => write!(f, "PiddbCacheInvalid"),
            Self::PiddbEntryNotFound => write!(f, "PiddbEntryNotFound"),
            Self::PiddbDeleteEntry => write!(f, "PiddbDeleteEntry"),
        }
    }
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