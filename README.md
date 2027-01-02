# byovdmap-rs

**byovdmap-rs** is a Rust library designed to map unsigned drivers using a signed but vulnerable driver (BYOVD).

The project is heavily inspired by [kdmapper](https://github.com/TheCruZ/kdmapper) and [KDU](https://github.com/hfiref0x/KDU).

The idea is to support different vulnerable drivers without having to reimplement the entire mapping logic for each one.

markdown

## Usage

`byovdmap-rs` can be used either as a Rust library or as a standalone executable.

### Using the library

Add the following dependency to your `Cargo.toml`:

```toml
byovdmap-rs = { git = "https://github.com/honeyx86/byovdmap-rs.git", tag = "0.4.1" }
```

### Using the binary

The standalone executable accepts an input file and several optional arguments to configure its behavior.
```
Usage: byovdmap.exe [OPTIONS] <FILE>

Arguments:
  <FILE>  Path to the input file (unsigned driver)

Options:
  -v, --vuln-driver <VULN_DRIVER>  Select the vulnerable driver to use (intel or asus) [default: intel] [alias: --driver] [possible values: intel, asus]
  -a, --alloc <ALLOC>              Select the memory allocation method [default: contiguous] [possible values: contiguous, pool]
  -f, --free-on-drop               Free allocated memory automatically when dropped
  -h, --help                       Print help
```

## How it works

To use the library with your own driver, you simply need to implement the `DriverMap` trait for your structure:

```rust
pub trait DriverMap {
    type E;
    fn type_of_primitive(&mut self) -> TypeOfRw;
    fn read_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &mut [u8]) -> Result<(), Self::E>;
    fn write_memory(&mut self, driver: &DeviceDriver, address: u64, buf: &[u8]) -> Result<(), Self::E>;
}
```

A brief explanation of each method:

- `E`: your custom error type.
- `type_of_primitive`: specifies which type of memory primitives your driver uses, either virtual or physical.
- `read_memory`: reads memory at the specified address.
- `write_memory`: writes to memory at the specified address.

**A note about `write_memory`:**

If your driver uses virtual memory primitives without impl a custom execute function, its implementation must also support writing to read-only memory pages.

## Supported drivers

Currently, only two drivers are implemented:

| Driver | Primitive type |
|---|---|
| Intel | Virtual |
| ASUS | Physical |

They are mainly provided as examples to demonstrate how different types of drivers can be integrated.

## Execute mode

You are not required to use the execution mode provided by the library.

The `execute_mode` field in `DrvOption` allows you to choose the desired execution mode.

You can therefore use the default execution mode provided by the library or define your own.

## Kernel cleanup

The library also handles several kernel structures that may contain information related to drivers:

- `Kernel Bucket List`
- `MmUnloadedDrivers`
- `PiddbCache`
- `WdFilter`

Keep in mind that cleaning up these structures does not guarantee that the driver will remain undetected.

Modern EDRs and anti-cheat systems can perform a pagewalk of kernel entries to locate RWX pages and thereby detect unsigned drivers.

Do not consider this library a way to remain undetected.

## Allocation Mode

You can choose between two allocation modes:

- **Pool**: Uses `ExAllocatePool` / `ExFreePool`.
- **Contiguous**: Uses `MmAllocateContiguousMemory` / `MmFreeContiguousMemory`.

The default mode is `contiguous`.

## Example

An example using the ASUS driver:

```rust
    #[test]
    pub fn asus_drivers() {
        const NAME: &str = "fall26";
        const PATH: &str = r"C:\code\test\asus.sys";
        let asus = AsusDriver::new(NAME, PATH).unwrap();
        let map_option = DrvOption::default();
        let asus = VulnDriverMap::new(AsusDriver, PATH.into(), asus.device_ctrl(), map_option).unwrap();
        let mut vuln = asus.map_unsigned_driver(include_bytes!("../example/bin/drvhello.dll").to_vec()).unwrap();
        let status = vuln.call_entry_point().unwrap();
        println!("call entry point: {}", status);
    }
```

## Requirements

- **HVCI (Memory Integrity)** must be disabled to use the library, unless you implement your own HVCI-compatible execution and allocation methods.
- **Microsoft Vulnerable Driver Blocklist** must be disabled when using one of the built-in Intel or ASUS driver implementations.

These requirements do not necessarily apply to custom implementations, depending on their configuration.

## Notes

The project is still under development. Currently, Intel and ASUS are the only available implementations.

Using vulnerable drivers and manipulating kernel memory can cause BSODs or make the system unstable.

Perform your tests inside a virtual machine or an isolated research environment.

## Credits

- [kdmapper](https://github.com/TheCruZ/kdmapper)
- [KDU](https://github.com/hfiref0x/KDU)
