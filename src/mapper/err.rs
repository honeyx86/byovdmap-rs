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
    ModuleNotFound(Error),
    Cr3NotFound,
    ParsePeError(goblin::error::Error),
    ReadFileError(Error),
    ExportNotFound(String),
    AddressOutOfRange,
    AllocationFailed,
    SymbolNotFound(String),
    ModuleLoadError(libloading::Error),
    RawModuleLoadError(Error),
    FileNameError(Error),
    InvalidMode,
    PiddbCacheTableNotFound,
    PiddbCacheLockNotFound,
    PiddbCacheInvalid,
    PiddbEntryNotFound,
    PiddbEntryDeletionFailed,
    ExAcquireError,
    RuntimeDriversListNotFound,
    RuntimeDriversCountNotFound,
    FreeDriversInfoExNotFound,
    ResolveRuntimeDriversList,
    ResolveRuntimeDriversListCount,
    ResolveFreeDriverInfoEx,
    RemoveRuntDrvList,
    InvalidMagicDriverData,
    BucketListRefNotFound,
    BucketListLockRefNotFound,
    BucketListLockRelNotFound,
    KBucketListNotFound,
}

impl<E: Display> Display for MapErr<E> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPml4 => write!(f, "Invalid PML4 entry"),
            Self::InvalidPdpt => write!(f, "Invalid PDPT entry"),
            Self::InvalidPd => write!(f, "Invalid PD entry"),
            Self::InvalidPt => write!(f, "Invalid PT entry"),
            Self::ReadError(e) => write!(f, "Memory read failed: {e}"),
            Self::WriteError(e) => write!(f, "Memory write failed: {e}"),
            Self::ModuleNotFound(e) => write!(f, "Failed to find module: {e}"),
            Self::Cr3NotFound => write!(f, "CR3 not found"),
            Self::ParsePeError(e) => write!(f, "PE parsing failed: {e}"),
            Self::ReadFileError(e) => write!(f, "File read failed: {e}"),
            Self::ExportNotFound(name) => write!(f, "Export not found: {name}"),
            Self::AddressOutOfRange => write!(f, "Address out of range"),
            Self::AllocationFailed => write!(f, "Memory allocation failed"),
            Self::SymbolNotFound(name) => write!(f, "Symbol not found: {name}"),
            Self::ModuleLoadError(e) => write!(f, "Module loading failed: {e}"),
            Self::RawModuleLoadError(e) => write!(f, "Raw module loading failed: {e}"),
            Self::FileNameError(e) => write!(f, "Failed to retrieve filename: {e}"),
            Self::InvalidMode => write!(f, "Invalid operating mode"),
            Self::PiddbCacheTableNotFound => write!(f, "PiDDB cache table not found"),
            Self::PiddbCacheLockNotFound => write!(f, "PiDDB cache lock not found"),
            Self::PiddbCacheInvalid => write!(f, "PiDDB cache table address is invalid"),
            Self::PiddbEntryNotFound => write!(f, "PiDDB cache entry not found"),
            Self::PiddbEntryDeletionFailed => write!(f, "PiDDB cache entry deletion failed"),
            Self::ExAcquireError => write!(f, "Ex acquire error"),
            Self::RuntimeDriversListNotFound => write!(f, "Runtime drivers list not found"),
            Self::RuntimeDriversCountNotFound => write!(f, "Runtime drivers count not found"),
            Self::FreeDriversInfoExNotFound => write!(f, "Free drivers info Ex not found"),
            Self::ResolveRuntimeDriversList => write!(f, "Failed to resolve runtime drivers list"),
            Self::ResolveRuntimeDriversListCount => write!(f, "Failed to resolve runtime drivers list count"),
            Self::ResolveFreeDriverInfoEx => write!(f, "Failed to resolve free driver info Ex"),
            Self::RemoveRuntDrvList => write!(f, "Failed to remove runtime drivers list"),
            Self::InvalidMagicDriverData => write!(f, "Invalid magic driver data"),
            Self::BucketListRefNotFound => write!(f, "Kernel hash bucket list reference not found"),
            Self::BucketListLockRefNotFound => write!(f, "Kernel hash bucket list lock reference not found"),
            Self::KBucketListNotFound => write!(f, "Kernel hash bucket list entry not found"),
            Self::BucketListLockRelNotFound => write!(f, "Kernel hash bucket list lock relocation not found")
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
            Self::ModuleNotFound(e) => f.debug_tuple("ModuleNotFound").field(e).finish(),
            Self::Cr3NotFound => write!(f, "Cr3NotFound"),
            Self::ParsePeError(e) => f.debug_tuple("ParsePeError").field(e).finish(),
            Self::ReadFileError(e) => f.debug_tuple("ReadFileError").field(e).finish(),
            Self::ExportNotFound(name) => f.debug_tuple("ExportNotFound").field(name).finish(),
            Self::AddressOutOfRange => write!(f, "AddressOutOfRange"),
            Self::AllocationFailed => write!(f, "AllocationFailed"),
            Self::SymbolNotFound(name) => f.debug_tuple("SymbolNotFound").field(name).finish(),
            Self::ModuleLoadError(e) => f.debug_tuple("ModuleLoadError").field(e).finish(),
            Self::RawModuleLoadError(e) => f.debug_tuple("RawModuleLoadError").field(e).finish(),
            Self::FileNameError(e) => f.debug_tuple("FileNameError").field(e).finish(),
            Self::InvalidMode => write!(f, "InvalidMode"),
            Self::PiddbCacheTableNotFound => write!(f, "PiddbCacheTableNotFound"),
            Self::PiddbCacheLockNotFound => write!(f, "PiddbCacheLockNotFound"),
            Self::PiddbCacheInvalid => write!(f, "PiddbCacheInvalid"),
            Self::PiddbEntryNotFound => write!(f, "PiddbEntryNotFound"),
            Self::PiddbEntryDeletionFailed => write!(f, "PiddbEntryDeletionFailed"),
            Self::ExAcquireError => write!(f, "ExAcquireError"),
            Self::RuntimeDriversListNotFound => write!(f, "RuntimeDriversListNotFound"),
            Self::RuntimeDriversCountNotFound => write!(f, "RuntimeDriversCountNotFound"),
            Self::FreeDriversInfoExNotFound => write!(f, "FreeDriversInfoExNotFound"),
            Self::ResolveRuntimeDriversList => write!(f, "ResolveRuntimeDriversList"),
            Self::ResolveRuntimeDriversListCount => write!(f, "ResolveRuntimeDriversListCount"),
            Self::ResolveFreeDriverInfoEx => write!(f, "ResolveFreeDriverInfoEx"),
            Self::RemoveRuntDrvList => write!(f, "RemoveRuntDrvList"),
            Self::InvalidMagicDriverData => write!(f, "InvalidMagicDriverData"),
            Self::BucketListRefNotFound => write!(f, "BucketListRefNotFound"),
            Self::BucketListLockRefNotFound => write!(f, "BucketListLockRefNotFound"),
            Self::KBucketListNotFound => write!(f, "KBucketListNotFound"),
            Self::BucketListLockRelNotFound => write!(f, "BucketListLockRelNotFound")
        }
    }
}

impl<E> From<WalkErr<E>> for MapErr<E> {
    fn from(error: WalkErr<E>) -> Self {
        match error {
            WalkErr::ReadErr(e) => Self::ReadError(e),
            WalkErr::InvalidPml4(_) => Self::InvalidPml4,
            WalkErr::InvalidPdpt(_) => Self::InvalidPdpt,
            WalkErr::InvalidPde(_) => Self::InvalidPd,
            WalkErr::InvalidPte(_) => Self::InvalidPt,
        }
    }
}
