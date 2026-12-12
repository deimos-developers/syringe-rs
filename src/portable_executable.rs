//! Translation of `SyringeEx/PortableExecutable.h` and `PortableExecutable.cpp`.
//!
//! The C++ original parses straight off an `std::ifstream`: every field is a
//! seek + read, and every import name is read one byte at a time, which costs
//! two syscalls per name. This version maps the file once and parses from the
//! byte slice, so parsing is shared-memory work with no per-field I/O, and the
//! import table can be parsed lazily: `find_dlls` only needs the headers, the
//! `.syhks00` section and its name strings, so scanning a DLL never reads the
//! rest of its image.
//!
//! Mapping instead of copying also lets `SyringeDebugger::retrieve_info` hash
//! the executable out of the same view instead of reading it a second time.

use std::cell::OnceCell;
use std::mem::zeroed;
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_BAD_EXE_FORMAT, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_DIRECTORY_ENTRY_IMPORT, IMAGE_NT_HEADERS32, IMAGE_SECTION_HEADER,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_READONLY,
    UnmapViewOfFile,
};
use windows_sys::Win32::System::SystemServices::{
    IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_IMPORT_DESCRIPTOR, IMAGE_NT_SIGNATURE,
    IMAGE_ORDINAL_FLAG32,
};
use windows_sys::Win32::System::WindowsProgramming::IMAGE_THUNK_DATA32;

use crate::support::{LastError, throw_lasterror_or};

#[derive(Clone)]
pub struct PEThunkData {
    pub u_thunk_data: IMAGE_THUNK_DATA32,
    pub b_is_ordinal: bool,
    pub address: u32,
    pub ordinal: u32,
    pub name: String,
    pub w_word: u16,
}

impl Default for PEThunkData {
    fn default() -> Self {
        Self {
            u_thunk_data: unsafe { zeroed() },
            b_is_ordinal: false,
            address: 0,
            ordinal: 0,
            name: String::new(),
            w_word: 0,
        }
    }
}

#[derive(Clone)]
pub struct PEImport {
    pub u_desc: IMAGE_IMPORT_DESCRIPTOR,
    pub name: String,
    pub thunks: Vec<PEThunkData>,
}

impl Default for PEImport {
    fn default() -> Self {
        Self {
            u_desc: unsafe { zeroed() },
            name: String::new(),
            thunks: Vec::new(),
        }
    }
}

/// Read-only view of a file backed by `CreateFileMapping`/`MapViewOfFile`.
///
/// Pages are faulted in on first access, so a caller that only inspects the
/// headers (the DLL scan) never pays for the code/relocation/resource sections,
/// and the executable hash reads straight out of the shared page cache.
struct MappedFile {
    /// Kept open until the view is unmapped.
    _file: std::fs::File,
    mapping: HANDLE,
    view: MEMORY_MAPPED_VIEW_ADDRESS,
    length: usize,
}

impl MappedFile {
    fn open(filename: &str) -> Result<Self, LastError> {
        let bad_exe = || throw_lasterror_or(ERROR_BAD_EXE_FORMAT, filename.to_string());

        let file = std::fs::File::open(filename).map_err(|_| bad_exe())?;
        let length = file
            .metadata()
            .map_err(|_| bad_exe())?
            .len()
            .try_into()
            .map_err(|_| bad_exe())?;

        if length == 0 {
            return Err(bad_exe());
        }

        let mapping = unsafe {
            CreateFileMappingW(
                file.as_raw_handle() as HANDLE,
                std::ptr::null(),
                PAGE_READONLY,
                0,
                0,
                std::ptr::null(),
            )
        };

        if mapping.is_null() {
            return Err(bad_exe());
        }

        let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0) };

        if view.Value.is_null() {
            unsafe { CloseHandle(mapping) };
            return Err(bad_exe());
        }

        Ok(Self {
            _file: file,
            mapping,
            view,
            length,
        })
    }

    fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.view.Value as *const u8, self.length) }
    }
}

impl Drop for MappedFile {
    fn drop(&mut self) {
        unsafe {
            UnmapViewOfFile(self.view);
            CloseHandle(self.mapping);
        }
    }
}

pub struct PortableExecutable {
    filename: String,
    mapping: MappedFile,
    dos_header: IMAGE_DOS_HEADER,
    pe_header: IMAGE_NT_HEADERS32,
    sections: Vec<IMAGE_SECTION_HEADER>,
    /// Parsed on first use; `None` until then, or when the import table is
    /// malformed.
    imports: OnceCell<Option<Vec<PEImport>>>,
}

impl PortableExecutable {
    pub fn new(filename: &str) -> Result<Self, LastError> {
        let mapping = MappedFile::open(filename)?;

        let mut this = Self {
            filename: filename.to_string(),
            mapping,
            dos_header: unsafe { zeroed() },
            pe_header: unsafe { zeroed() },
            sections: Vec::new(),
            imports: OnceCell::new(),
        };

        if !this.read_headers() {
            return Err(throw_lasterror_or(
                ERROR_BAD_EXE_FORMAT,
                filename.to_string(),
            ));
        }

        Ok(this)
    }

    pub fn filename(&self) -> &str {
        &self.filename
    }

    pub fn dos_header(&self) -> &IMAGE_DOS_HEADER {
        &self.dos_header
    }

    pub fn pe_header(&self) -> &IMAGE_NT_HEADERS32 {
        &self.pe_header
    }

    pub fn sections(&self) -> &[IMAGE_SECTION_HEADER] {
        &self.sections
    }

    /// The import table, parsed on first call. `None` means the table is
    /// malformed; the C++ constructor reports that as `ERROR_BAD_EXE_FORMAT`.
    pub fn imports(&self) -> Option<&[PEImport]> {
        self.imports.get_or_init(|| self.parse_imports()).as_deref()
    }

    /// The raw file contents the parser worked from.
    pub fn data(&self) -> &[u8] {
        self.mapping.as_slice()
    }

    pub fn image_base(&self) -> u32 {
        self.pe_header.OptionalHeader.ImageBase
    }

    pub fn virtual_to_raw(&self, address: u32) -> u32 {
        Self::virtual_to_raw_in(&self.sections, address)
    }

    fn virtual_to_raw_in(sections: &[IMAGE_SECTION_HEADER], address: u32) -> u32 {
        for section in sections {
            let difference = address.wrapping_sub(section.VirtualAddress);

            if difference < section.SizeOfRawData {
                return section.PointerToRawData.wrapping_add(difference);
            }
        }

        0
    }

    /// Reads `size_of::<T>()` bytes at `raw_address` straight into `value`.
    fn read_struct_in<T>(data: &[u8], raw_address: u32, value: &mut T) -> bool {
        let size = std::mem::size_of::<T>();
        let start = raw_address as usize;
        let Some(bytes) = start.checked_add(size).and_then(|end| data.get(start..end)) else {
            return false;
        };
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), value as *mut T as *mut u8, size);
        }
        true
    }

    fn read_bytes_in(data: &[u8], raw_address: u32, destination: &mut [u8]) -> bool {
        let size = destination.len();
        let start = raw_address as usize;
        let Some(bytes) = start.checked_add(size).and_then(|end| data.get(start..end)) else {
            return false;
        };
        destination.copy_from_slice(bytes);
        true
    }

    pub fn read_bytes(&mut self, raw_address: u32, size: usize, destination: &mut [u8]) -> bool {
        // C++ does `fread(dest, size, 1) == 1`, which is false when size is zero.
        if size == 0 || destination.len() < size {
            return false;
        }

        Self::read_bytes_in(self.data(), raw_address, &mut destination[..size])
    }

    /// Bytes of the NUL-terminated string at `raw_address`, capped at 0x100
    /// bytes.
    ///
    /// `None` means the address is outside the file, mirroring the failure of
    /// the original `ReadCString`; that makes a corrupt declaration with a
    /// bogus name pointer get skipped instead of turning into an empty name.
    /// A string that simply runs into the end of the file is returned
    /// truncated (the original required a full 0x100-byte read, but a truncated
    /// name only ever shows up for malformed images).
    pub fn read_c_string_bytes(&self, raw_address: u32) -> Option<&[u8]> {
        let data = self.data();
        let address = raw_address as usize;
        // `get(address..)` would accept `address == data.len()` as an empty
        // slice, but an address at the end of the file holds no string at all.
        if address >= data.len() {
            return None;
        }
        let bytes = &data[address..];
        let capped = &bytes[..bytes.len().min(0x100)];
        let end = capped
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(capped.len());
        Some(&capped[..end])
    }

    pub fn read_c_string(&self, raw_address: u32) -> Option<String> {
        self.read_c_string_bytes(raw_address)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
    }

    pub fn find_section(&self, name: &str) -> Option<&IMAGE_SECTION_HEADER> {
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > 8 {
            return None;
        }

        let mut padded = [0u8; 8];
        padded[..bytes.len()].copy_from_slice(bytes);

        self.sections.iter().find(|section| section.Name == padded)
    }

    /// Reads a NUL- or newline-terminated line of at most 0xFF bytes.
    fn read_c_line_in(data: &[u8], raw_address: u32) -> Option<String> {
        let bytes = data.get(raw_address as usize..).unwrap_or(&[]);
        let mut buffer = [0u8; 0x100];
        let mut length = 0usize;

        while length + 1 < buffer.len() {
            let Some(&byte) = bytes.get(length) else {
                break;
            };

            buffer[length] = byte;
            length += 1;

            if byte == b'\n' {
                break;
            }
        }

        buffer[length] = 0;
        let text_length = buffer.iter().position(|&byte| byte == 0).unwrap_or(length);
        Some(String::from_utf8_lossy(&buffer[..text_length]).into_owned())
    }

    fn read_headers(&mut self) -> bool {
        let data = self.data();

        let mut dos_header: IMAGE_DOS_HEADER = unsafe { zeroed() };
        if !Self::read_struct_in(data, 0, &mut dos_header) {
            return false;
        }

        if dos_header.e_magic != IMAGE_DOS_SIGNATURE {
            return false;
        }

        let mut pe_header: IMAGE_NT_HEADERS32 = unsafe { zeroed() };
        if !Self::read_struct_in(data, dos_header.e_lfanew as u32, &mut pe_header) {
            return false;
        }

        if pe_header.Signature != IMAGE_NT_SIGNATURE {
            return false;
        }

        // PE files allow at most 96 sections; reject malformed counts before
        // allocating, so a corrupt header cannot request an enormous Vec.
        let section_count = pe_header.FileHeader.NumberOfSections as usize;
        if section_count == 0 || section_count > 96 {
            return false;
        }

        // The C++ parser reads the fixed-size `IMAGE_NT_HEADERS32` right after
        // the DOS header and then keeps reading sections, so its section table
        // starts `sizeof(IMAGE_NT_HEADERS32)` bytes past `e_lfanew`.
        let mut sections: Vec<IMAGE_SECTION_HEADER> = Vec::with_capacity(section_count);
        let mut offset = (dos_header.e_lfanew as u32)
            .wrapping_add(std::mem::size_of::<IMAGE_NT_HEADERS32>() as u32);
        for _ in 0..section_count {
            let mut section: IMAGE_SECTION_HEADER = unsafe { zeroed() };
            if !Self::read_struct_in(data, offset, &mut section) {
                return false;
            }

            sections.push(section);
            offset = offset.wrapping_add(std::mem::size_of::<IMAGE_SECTION_HEADER>() as u32);
        }

        self.dos_header = dos_header;
        self.pe_header = pe_header;
        self.sections = sections;

        true
    }

    fn parse_imports(&self) -> Option<Vec<PEImport>> {
        let data = self.data();
        let import_directory =
            self.pe_header.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT as usize];

        let mut imports: Vec<PEImport> = Vec::new();
        if import_directory.Size != 0 && import_directory.VirtualAddress != 0 {
            let mut offset =
                Self::virtual_to_raw_in(&self.sections, import_directory.VirtualAddress);

            for _ in 0..0x1000 {
                let mut descriptor: IMAGE_IMPORT_DESCRIPTOR = unsafe { zeroed() };
                if !Self::read_struct_in(data, offset, &mut descriptor) {
                    return None;
                }

                offset = offset.wrapping_add(std::mem::size_of::<IMAGE_IMPORT_DESCRIPTOR>() as u32);

                if unsafe { descriptor.Anonymous.Characteristics } == 0 {
                    break;
                }

                imports.push(PEImport {
                    u_desc: descriptor,
                    ..Default::default()
                });
            }

            for import in &mut imports {
                let name_raw = Self::virtual_to_raw_in(&self.sections, import.u_desc.Name);
                import.name = Self::read_c_line_in(data, name_raw).unwrap_or_default();

                let mut offset = Self::virtual_to_raw_in(&self.sections, import.u_desc.FirstThunk);

                for _ in 0..0x1000 {
                    let mut thunk: IMAGE_THUNK_DATA32 = unsafe { zeroed() };
                    if !Self::read_struct_in(data, offset, &mut thunk) {
                        return None;
                    }

                    offset = offset.wrapping_add(std::mem::size_of::<IMAGE_THUNK_DATA32>() as u32);

                    if unsafe { thunk.u1.AddressOfData } == 0 {
                        break;
                    }

                    import.thunks.push(PEThunkData {
                        u_thunk_data: thunk,
                        ..Default::default()
                    });
                }

                let first_thunk = import.u_desc.FirstThunk;
                for (index, thunk) in import.thunks.iter_mut().enumerate() {
                    thunk.address =
                        first_thunk.wrapping_add((index as u32).wrapping_mul(std::mem::size_of::<
                            IMAGE_THUNK_DATA32,
                        >(
                        )
                            as u32));

                    let ordinal = unsafe { thunk.u_thunk_data.u1.Ordinal };
                    thunk.b_is_ordinal = (ordinal & IMAGE_ORDINAL_FLAG32) != 0;

                    if thunk.b_is_ordinal {
                        thunk.ordinal = ordinal & 0xFFFF;
                    } else {
                        let name_rva = unsafe { thunk.u_thunk_data.u1.AddressOfData };
                        let name_raw = Self::virtual_to_raw_in(&self.sections, name_rva);

                        let mut word = [0u8; 2];
                        if !Self::read_bytes_in(data, name_raw, &mut word) {
                            return None;
                        }
                        thunk.w_word = u16::from_le_bytes(word);
                        thunk.name = Self::read_c_line_in(data, name_raw.wrapping_add(2))
                            .unwrap_or_default();
                    }
                }
            }
        }

        Some(imports)
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::PortableExecutable;
    use crate::test_pe::{self, E_LFANEW_OFFSET, IMPORT_DIRECTORY, NUMBER_OF_SECTIONS_OFFSET};

    fn parse(bytes: &[u8]) -> (test_pe::TempPe, PortableExecutable) {
        test_pe::parse(bytes)
    }

    fn patched(
        patch: impl FnOnce(&mut Vec<u8>),
    ) -> (
        test_pe::TempPe,
        Result<PortableExecutable, crate::support::LastError>,
    ) {
        let mut bytes = test_pe::minimal_pe();
        patch(&mut bytes);
        let temp = test_pe::write_temp(&bytes);
        let pe = PortableExecutable::new(&temp.path_string());
        (temp, pe)
    }

    #[test]
    fn parses_headers_and_sections() {
        let bytes = test_pe::minimal_pe();
        let (_temp, pe) = parse(&bytes);

        assert_eq!(pe.image_base(), test_pe::IMAGE_BASE);
        assert_eq!(pe.sections().len(), 3);
        assert_eq!(
            pe.find_section(".text").expect(".text").VirtualAddress,
            0x1000
        );
        assert!(pe.find_section(".syhks00").is_some());
        assert!(pe.find_section(".data").is_none());
        assert!(pe.find_section("").is_none());
        assert!(pe.find_section("ninechars").is_none());
        assert_eq!(pe.filename(), _temp.path_string());
        assert_eq!(pe.data().len(), bytes.len());
    }

    #[test]
    fn virtual_to_raw_maps_only_raw_section_ranges() {
        let (_temp, pe) = parse(&test_pe::minimal_pe());

        assert_eq!(pe.virtual_to_raw(0x1000), 0x400);
        assert_eq!(pe.virtual_to_raw(0x10ff), 0x4ff);
        // Past `SizeOfRawData` in `.text`: falls through to the next section.
        assert_eq!(pe.virtual_to_raw(0x1200), 0);
        assert_eq!(pe.virtual_to_raw(0x2000), 0x600);
        assert_eq!(pe.virtual_to_raw(0x3000), test_pe::HOOKS_RAW);
        // Outside every raw section.
        assert_eq!(pe.virtual_to_raw(0x4000), 0);
        assert_eq!(pe.virtual_to_raw(0), 0);
    }

    #[test]
    fn imports_are_parsed_once_and_lazily() {
        let (_temp, pe) = parse(&test_pe::minimal_pe());

        let imports = pe.imports().expect("import table");
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].name, "KERNEL32.dll");
        assert_eq!(imports[0].thunks.len(), 2);

        let first = &imports[0].thunks[0];
        assert!(!first.b_is_ordinal);
        assert_eq!(first.name, "LoadLibraryA");
        assert_eq!(first.w_word, 0);
        assert_eq!(first.address, 0x2140);

        let second = &imports[0].thunks[1];
        assert!(second.b_is_ordinal);
        assert_eq!(second.ordinal, 5);
        assert_eq!(second.name, "");
        assert_eq!(second.address, 0x2144);

        // The cached table is returned again on the second call.
        assert_eq!(pe.imports().map(<[_]>::len), Some(1));
    }

    #[test]
    fn empty_import_directory_yields_no_imports() {
        let (temp, result) = patched(|bytes| {
            test_pe::put32(bytes, IMPORT_DIRECTORY, 0);
            test_pe::put32(bytes, IMPORT_DIRECTORY + 4, 0);
        });
        let pe = result.expect("headers are still valid");
        let _ = temp;

        assert_eq!(pe.imports().map(<[_]>::len), Some(0));
    }

    #[test]
    fn import_directory_at_zeroed_bytes_is_empty() {
        // RVA 0x2500 maps to raw 0xA00, which the fixture leaves zeroed.
        let (temp, result) = patched(|bytes| {
            test_pe::put32(bytes, IMPORT_DIRECTORY, 0x2500);
            test_pe::put32(bytes, IMPORT_DIRECTORY + 4, 0x14);
        });
        let pe = result.expect("headers are still valid");
        let _ = temp;

        assert_eq!(pe.imports().map(<[_]>::len), Some(0));
    }

    #[test]
    fn unterminated_thunk_array_is_a_parse_failure() {
        let (temp, result) = patched(|bytes| {
            // FirstThunk points at raw 0xA00; fill the rest of the file with
            // non-zero dwords so the array never terminates before EOF.
            test_pe::put32(bytes, 0x610, 0x2500);
            for offset in (0xa00..0xd00).step_by(4) {
                test_pe::put32(bytes, offset, 0x1111_1111);
            }
        });
        let pe = result.expect("headers are still valid");
        let _ = temp;

        assert!(pe.imports().is_none());
    }

    #[test]
    fn read_bytes_contract() {
        let (_temp, mut pe) = parse(&test_pe::minimal_pe());
        let mut destination = [0u8; 4];

        assert!(pe.read_bytes(0, 4, &mut destination));
        assert_eq!(destination, [b'M', b'Z', 0, 0]);
        // C++ requires `fread(dest, size, 1) == 1`, which is false for size 0.
        assert!(!pe.read_bytes(0, 0, &mut destination));
        // The destination must hold at least `size` bytes.
        assert!(!pe.read_bytes(0, 5, &mut destination));
        // Fewer than `size` bytes remain in the file.
        assert!(!pe.read_bytes(0xcff, 4, &mut destination));
        assert!(!pe.read_bytes(u32::MAX, 1, &mut destination));
    }

    #[test]
    fn read_c_string_boundaries() {
        let (_temp, pe) = parse(&test_pe::minimal_pe());
        let length = pe.data().len() as u32;

        assert_eq!(pe.read_c_string_bytes(0), Some(&b"MZ"[..]));
        assert_eq!(pe.read_c_string_bytes(0x800), Some(&b"HookOne"[..]));
        assert_eq!(pe.read_c_string_bytes(0x680), Some(&b"KERNEL32.dll"[..]));
        // One zero byte at the very end of the file.
        assert_eq!(pe.read_c_string_bytes(length - 1), Some(&b""[..]));
        // The address itself is outside the file.
        assert_eq!(pe.read_c_string_bytes(length), None);
        assert_eq!(pe.read_c_string_bytes(u32::MAX), None);

        assert_eq!(pe.read_c_string(0x800).as_deref(), Some("HookOne"));
        assert_eq!(pe.read_c_string(u32::MAX), None);
    }

    #[test]
    fn read_c_string_is_capped_at_0x100_bytes() {
        let mut bytes = test_pe::minimal_pe();
        bytes[0x900..0xa00].fill(b'A');
        let (_temp, pe) = parse(&bytes);

        let name = pe.read_c_string_bytes(0x900).expect("in range");
        assert_eq!(name.len(), 0x100);
        assert!(name.iter().all(|&byte| byte == b'A'));
    }

    #[test]
    fn rejects_empty_and_truncated_files() {
        for bytes in [&b""[..], &b"MZ"[..], &b"not an executable"[..]] {
            let temp = test_pe::write_temp(bytes);
            assert!(
                PortableExecutable::new(&temp.path_string()).is_err(),
                "{} bytes should be rejected",
                bytes.len()
            );
        }
    }

    #[test]
    fn rejects_broken_headers() {
        let cases: Vec<(&str, Box<dyn FnOnce(&mut Vec<u8>)>)> = vec![
            ("missing MZ", Box::new(|bytes| bytes[0] = 0)),
            (
                "bad PE signature",
                Box::new(|bytes| test_pe::put_bytes(bytes, test_pe::PE_SIGNATURE, b"XE\0\0")),
            ),
            (
                "e_lfanew past the end",
                Box::new(|bytes| test_pe::put32(bytes, E_LFANEW_OFFSET, 0xffff)),
            ),
            (
                "zero sections",
                Box::new(|bytes| test_pe::put16(bytes, NUMBER_OF_SECTIONS_OFFSET, 0)),
            ),
            (
                "too many sections",
                Box::new(|bytes| test_pe::put16(bytes, NUMBER_OF_SECTIONS_OFFSET, 97)),
            ),
        ];

        for (label, patch) in cases {
            let (temp, result) = patched(patch);
            assert!(result.is_err(), "a PE with {label} should be rejected");
            drop(temp);
        }
    }

    #[test]
    fn rejects_a_truncated_section_table() {
        let mut bytes = test_pe::minimal_pe();
        bytes.truncate(test_pe::SECTION_TABLE + 10);
        let temp = test_pe::write_temp(&bytes);

        assert!(PortableExecutable::new(&temp.path_string()).is_err());
    }
}
