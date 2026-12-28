use super::{
    accessor::{ArchiveEntry, ArchiveEntryKind},
    error::PbsError,
    osstr::os_str_from_bytes,
    pxar::format::validate_filename,
};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

pub const CATALOG_MAGIC: [u8; 8] = [145, 253, 96, 249, 196, 103, 88, 213];
pub const CATALOG_NAME: &str = "catalog.pcat1.didx";

const ENTRY_DIRECTORY: u8 = b'd';
const ENTRY_FILE: u8 = b'f';
const ENTRY_SYMLINK: u8 = b'l';
const ENTRY_HARDLINK: u8 = b'h';
const ENTRY_BLOCKDEV: u8 = b'b';
const ENTRY_CHARDEV: u8 = b'c';
const ENTRY_FIFO: u8 = b'p';
const ENTRY_SOCKET: u8 = b's';

pub fn encode_u64(out: &mut Vec<u8>, mut value: u64) {
    loop {
        if value < 0x80 {
            out.push(value as u8);
            break;
        }
        out.push(0x80 | (value & 0x7f) as u8);
        value >>= 7;
    }
}

pub fn encode_i64(out: &mut Vec<u8>, value: i64) {
    let negative = value < 0;
    let mut magnitude = if negative {
        (-(value + 1)) as u64
    } else {
        value as u64
    };

    loop {
        if magnitude < 0x40 {
            let sign = if negative { 0x40 } else { 0 };
            out.push(sign | magnitude as u8);
            break;
        }
        out.push(0x80 | (magnitude & 0x7f) as u8);
        magnitude >>= 7;
    }
}

enum Attribute {
    Directory { start: u64 },
    File { size: u64, mtime: i64 },
    Symlink,
    Hardlink,
    BlockDevice,
    CharDevice,
    Fifo,
    Socket,
}

struct CatalogEntry {
    name: Vec<u8>,
    attribute: Attribute,
}

struct DirectoryInfo {
    name: Vec<u8>,
    entries: Vec<CatalogEntry>,
}

impl DirectoryInfo {
    fn new(name: Vec<u8>) -> Self {
        Self {
            name,
            entries: Vec::new(),
        }
    }

    fn encode(&self, start: u64) -> Vec<u8> {
        let mut table = Vec::new();
        encode_u64(&mut table, self.entries.len() as u64);
        for entry in &self.entries {
            encode_entry(&mut table, entry, start);
        }

        let mut data = Vec::new();
        encode_u64(&mut data, table.len() as u64);
        data.extend_from_slice(&table);
        data
    }
}

fn encode_entry(table: &mut Vec<u8>, entry: &CatalogEntry, start: u64) {
    let type_byte = match entry.attribute {
        Attribute::Directory { .. } => ENTRY_DIRECTORY,
        Attribute::File { .. } => ENTRY_FILE,
        Attribute::Symlink => ENTRY_SYMLINK,
        Attribute::Hardlink => ENTRY_HARDLINK,
        Attribute::BlockDevice => ENTRY_BLOCKDEV,
        Attribute::CharDevice => ENTRY_CHARDEV,
        Attribute::Fifo => ENTRY_FIFO,
        Attribute::Socket => ENTRY_SOCKET,
    };

    table.push(type_byte);
    encode_u64(table, entry.name.len() as u64);
    table.extend_from_slice(&entry.name);

    match entry.attribute {
        Attribute::Directory { start: child_start } => {
            encode_u64(table, start - child_start);
        }
        Attribute::File { size, mtime } => {
            encode_u64(table, size);
            encode_i64(table, mtime);
        }
        _ => {}
    }
}
pub struct CatalogWriter<W> {
    writer: W,
    stack: Vec<DirectoryInfo>,
    pos: u64,
}

impl<W: Write> CatalogWriter<W> {
    pub fn new(mut writer: W) -> std::io::Result<Self> {
        writer.write_all(&CATALOG_MAGIC)?;
        Ok(Self {
            writer,
            stack: vec![DirectoryInfo::new(Vec::new())],
            pos: CATALOG_MAGIC.len() as u64,
        })
    }

    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.writer.write_all(data)?;
        self.pos += data.len() as u64;
        Ok(())
    }

    fn current(&mut self) -> std::io::Result<&mut DirectoryInfo> {
        self.stack
            .last_mut()
            .ok_or_else(|| std::io::Error::other("catalog directory stack underflow"))
    }

    pub fn start_directory(&mut self, name: &[u8]) {
        self.stack.push(DirectoryInfo::new(name.to_vec()));
    }

    pub fn end_directory(&mut self) -> std::io::Result<()> {
        let dir = self
            .stack
            .pop()
            .ok_or_else(|| std::io::Error::other("catalog directory stack underflow"))?;
        if self.stack.is_empty() {
            return Err(std::io::Error::other(
                "cannot end the catalog root directory",
            ));
        }

        let start = self.pos;
        let data = dir.encode(start);
        self.write_all(&data)?;

        self.current()?.entries.push(CatalogEntry {
            name: dir.name,
            attribute: Attribute::Directory { start },
        });
        Ok(())
    }

    fn add(&mut self, name: &[u8], attribute: Attribute) -> std::io::Result<()> {
        self.current()?.entries.push(CatalogEntry {
            name: name.to_vec(),
            attribute,
        });
        Ok(())
    }

    pub fn add_file(&mut self, name: &[u8], size: u64, mtime: i64) -> std::io::Result<()> {
        self.add(name, Attribute::File { size, mtime })
    }

    pub fn add_symlink(&mut self, name: &[u8]) -> std::io::Result<()> {
        self.add(name, Attribute::Symlink)
    }

    pub fn add_hardlink(&mut self, name: &[u8]) -> std::io::Result<()> {
        self.add(name, Attribute::Hardlink)
    }

    pub fn add_block_device(&mut self, name: &[u8]) -> std::io::Result<()> {
        self.add(name, Attribute::BlockDevice)
    }

    pub fn add_char_device(&mut self, name: &[u8]) -> std::io::Result<()> {
        self.add(name, Attribute::CharDevice)
    }

    pub fn add_fifo(&mut self, name: &[u8]) -> std::io::Result<()> {
        self.add(name, Attribute::Fifo)
    }

    pub fn add_socket(&mut self, name: &[u8]) -> std::io::Result<()> {
        self.add(name, Attribute::Socket)
    }

    pub fn finish(mut self) -> std::io::Result<W> {
        if self.stack.len() != 1 {
            return Err(std::io::Error::other(
                "unbalanced catalog directories at finish",
            ));
        }
        let root = self
            .stack
            .pop()
            .ok_or_else(|| std::io::Error::other("catalog directory stack underflow"))?;

        let start = self.pos;
        let data = root.encode(start);
        self.write_all(&data)?;
        self.write_all(&start.to_le_bytes())?;
        self.writer.flush()?;
        Ok(self.writer)
    }
}

const MAX_CATALOG_DEPTH: usize = 1024;
const MAX_CATALOG_ENTRIES: usize = 10_000_000;
const MAX_CATALOG_PATH_BYTES_BASE: usize = 256 * 1024 * 1024;
const MAX_CATALOG_PATH_BYTES_PER_ENTRY: usize = 256;

fn decode_error(msg: &'static str) -> PbsError {
    PbsError::Decode(msg.into())
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos }
    }

    fn byte(&mut self) -> Result<u8, PbsError> {
        let value = *self
            .data
            .get(self.pos)
            .ok_or_else(|| decode_error("catalog: unexpected end of data"))?;
        self.pos += 1;

        Ok(value)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], PbsError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| decode_error("catalog: length overflow"))?;
        let slice = self
            .data
            .get(self.pos..end)
            .ok_or_else(|| decode_error("catalog: slice out of range"))?;
        self.pos = end;

        Ok(slice)
    }

    fn u64(&mut self) -> Result<u64, PbsError> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.byte()?;
            if shift >= 64 {
                return Err(decode_error("catalog: varint too long"));
            }
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    fn i64(&mut self) -> Result<i64, PbsError> {
        let mut value: u64 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.byte()?;
            if shift >= 64 {
                return Err(decode_error("catalog: varint too long"));
            }
            if byte & 0x80 != 0 {
                value |= u64::from(byte & 0x7f) << shift;
                shift += 7;
            } else {
                value |= u64::from(byte & 0x3f) << shift;
                return Ok(if byte & 0x40 != 0 {
                    -(value as i64) - 1
                } else {
                    value as i64
                });
            }
        }
    }
}

enum RawKind {
    Directory { child: usize },
    File { size: u64, mtime: i64 },
    Symlink,
    Hardlink,
    Other,
}

struct RawEntry {
    name: Vec<u8>,
    kind: RawKind,
}

fn read_table(data: &[u8], block_pos: usize) -> Result<Vec<RawEntry>, PbsError> {
    let mut block = Cursor::new(data, block_pos);
    let table_len = usize::try_from(block.u64()?)
        .map_err(|_| decode_error("catalog: table length overflow"))?;
    let table = block.take(table_len)?;

    let mut cursor = Cursor::new(table, 0);
    let count = cursor.u64()?;

    let mut entries = Vec::new();
    for _ in 0..count {
        let type_byte = cursor.byte()?;
        let name_len = usize::try_from(cursor.u64()?)
            .map_err(|_| decode_error("catalog: name length overflow"))?;
        let name = cursor.take(name_len)?.to_vec();
        validate_filename(&name).map_err(|_| decode_error("catalog: invalid entry name"))?;

        let kind = match type_byte {
            ENTRY_DIRECTORY => {
                let delta = usize::try_from(cursor.u64()?)
                    .map_err(|_| decode_error("catalog: directory offset overflow"))?;
                let child = block_pos
                    .checked_sub(delta)
                    .ok_or_else(|| decode_error("catalog: directory offset underflow"))?;
                RawKind::Directory { child }
            }
            ENTRY_FILE => {
                let size = cursor.u64()?;
                let mtime = cursor.i64()?;
                RawKind::File { size, mtime }
            }
            ENTRY_SYMLINK => RawKind::Symlink,
            ENTRY_HARDLINK => RawKind::Hardlink,
            ENTRY_BLOCKDEV | ENTRY_CHARDEV | ENTRY_FIFO | ENTRY_SOCKET => RawKind::Other,
            _ => return Err(decode_error("catalog: unknown entry type")),
        };

        entries.push(RawEntry { name, kind });
    }

    Ok(entries)
}

fn push_walk(
    data: &[u8],
    block_pos: usize,
    base: &Path,
    out: &mut Vec<ArchiveEntry>,
    depth: usize,
    visited: &mut std::collections::HashSet<usize>,
    path_bytes: &mut usize,
) -> Result<(), PbsError> {
    if depth >= MAX_CATALOG_DEPTH {
        return Err(decode_error("catalog: directory nesting too deep"));
    }
    if !visited.insert(block_pos) {
        return Err(decode_error("catalog: block revisited (shared child)"));
    }

    for entry in read_table(data, block_pos)? {
        if out.len() >= MAX_CATALOG_ENTRIES {
            return Err(decode_error("catalog: emitted entry count exceeds limit"));
        }
        let path = base.join(os_str_from_bytes(&entry.name));
        if !matches!(entry.kind, RawKind::Other) {
            *path_bytes += path.as_os_str().len();
            if *path_bytes
                > MAX_CATALOG_PATH_BYTES_BASE + MAX_CATALOG_PATH_BYTES_PER_ENTRY * (out.len() + 1)
            {
                return Err(decode_error("catalog: emitted path bytes exceed limit"));
            }
        }
        match entry.kind {
            RawKind::Directory { child } => {
                out.push(ArchiveEntry {
                    path: path.clone(),
                    kind: ArchiveEntryKind::Directory,
                    size: 0,
                    mode: 0o755,
                    mtime: 0,
                    symlink: None,
                });
                push_walk(data, child, &path, out, depth + 1, visited, path_bytes)?;
            }
            RawKind::File { size, mtime } => out.push(ArchiveEntry {
                path,
                kind: ArchiveEntryKind::File,
                size,
                mode: 0o644,
                mtime,
                symlink: None,
            }),
            RawKind::Hardlink => out.push(ArchiveEntry {
                path,
                kind: ArchiveEntryKind::File,
                size: 0,
                mode: 0o644,
                mtime: 0,
                symlink: None,
            }),
            RawKind::Symlink => out.push(ArchiveEntry {
                path,
                kind: ArchiveEntryKind::Symlink,
                size: 0,
                mode: 0o777,
                mtime: 0,
                symlink: None,
            }),
            RawKind::Other => {}
        }
    }

    Ok(())
}

pub fn parse_catalog(data: &[u8]) -> Result<Vec<ArchiveEntry>, PbsError> {
    if data.get(..CATALOG_MAGIC.len()) != Some(&CATALOG_MAGIC[..]) {
        return Err(decode_error("catalog: invalid magic"));
    }

    let trailer_start = data
        .len()
        .checked_sub(8)
        .ok_or_else(|| decode_error("catalog: missing trailer"))?;
    let trailer = data
        .get(trailer_start..)
        .ok_or_else(|| decode_error("catalog: missing trailer"))?;
    let root_offset = usize::try_from(u64::from_le_bytes(
        trailer
            .try_into()
            .map_err(|_| decode_error("catalog: bad trailer"))?,
    ))
    .map_err(|_| decode_error("catalog: root offset overflow"))?;

    let mut out = Vec::new();
    let mut visited = std::collections::HashSet::new();
    visited.insert(root_offset);
    let mut path_bytes = 0;
    for entry in read_table(data, root_offset)? {
        let path = PathBuf::from(os_str_from_bytes(&entry.name));
        match entry.kind {
            RawKind::Directory { child } => push_walk(
                data,
                child,
                Path::new(""),
                &mut out,
                0,
                &mut visited,
                &mut path_bytes,
            )?,
            RawKind::File { size, mtime } => {
                if out.len() >= MAX_CATALOG_ENTRIES {
                    return Err(decode_error("catalog: emitted entry count exceeds limit"));
                }
                out.push(ArchiveEntry {
                    path,
                    kind: ArchiveEntryKind::File,
                    size,
                    mode: 0o644,
                    mtime,
                    symlink: None,
                })
            }
            _ => {}
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog(build: impl FnOnce(&mut CatalogWriter<Vec<u8>>)) -> Vec<u8> {
        let mut writer = CatalogWriter::new(Vec::new()).expect("catalog should start");
        build(&mut writer);
        writer.finish().expect("catalog should finish")
    }

    fn walk(
        data: &[u8],
        base: &str,
        mut path_bytes: usize,
    ) -> Result<(Vec<ArchiveEntry>, usize), PbsError> {
        let root = data.last_chunk().expect("catalog should have a trailer");
        let mut out = Vec::new();
        push_walk(
            data,
            u64::from_le_bytes(*root) as usize,
            Path::new(base),
            &mut out,
            0,
            &mut std::collections::HashSet::new(),
            &mut path_bytes,
        )?;

        Ok((out, path_bytes))
    }

    fn exceeds_limit(result: Result<(Vec<ArchiveEntry>, usize), PbsError>) -> bool {
        matches!(
            result,
            Err(PbsError::Decode(message)) if message == "catalog: emitted path bytes exceed limit"
        )
    }

    // push_walk

    #[test]
    fn spent_base_accepts_short_paths_and_refuses_long_ones() {
        let data = catalog(|writer| {
            for i in 0..100 {
                writer
                    .add_file(format!("file-{i}").as_bytes(), 1, 0)
                    .expect("file should be added");
            }
        });

        let (entries, _) = walk(&data, "", MAX_CATALOG_PATH_BYTES_BASE)
            .expect("short paths should fit the per-entry allowance");
        assert_eq!(entries.len(), 100);

        let base = "d".repeat(MAX_CATALOG_PATH_BYTES_PER_ENTRY * 4);
        assert!(exceeds_limit(walk(
            &data,
            &base,
            MAX_CATALOG_PATH_BYTES_BASE
        )));
    }

    #[test]
    fn sibling_subdirectories_share_the_budget() {
        let name = "f".repeat(MAX_CATALOG_PATH_BYTES_PER_ENTRY * 4);
        let walk_directories = |count: usize| {
            let data = catalog(|writer| {
                for i in 0..count {
                    writer.start_directory(format!("dir-{i}").as_bytes());
                    writer
                        .add_file(name.as_bytes(), 1, 0)
                        .expect("file should be added");
                    writer.end_directory().expect("directory should end");
                }
            });

            walk(&data, "", MAX_CATALOG_PATH_BYTES_BASE - name.len())
        };

        assert!(walk_directories(1).is_ok());
        assert!(exceeds_limit(walk_directories(10)));
    }

    #[test]
    fn skipped_entries_are_not_charged() {
        let data = catalog(|writer| {
            for i in 0..100 {
                writer
                    .add_socket(format!("socket-{i}").as_bytes())
                    .expect("socket should be added");
                writer
                    .add_fifo(format!("fifo-{i}").as_bytes())
                    .expect("fifo should be added");
            }
        });
        let base = "d".repeat(MAX_CATALOG_PATH_BYTES_PER_ENTRY * 4);

        let (entries, path_bytes) = walk(&data, &base, MAX_CATALOG_PATH_BYTES_BASE)
            .expect("skipped entries should be free");
        assert!(entries.is_empty());
        assert_eq!(path_bytes, MAX_CATALOG_PATH_BYTES_BASE);
    }

    // parse_catalog

    #[test]
    fn nested_catalog_parses_to_relative_paths() {
        let data = catalog(|writer| {
            writer.start_directory(b"root.pxar.didx");
            writer
                .add_file(b"server.properties", 10, 1)
                .expect("file should be added");
            writer.start_directory(b"world");
            writer
                .add_file(b"level.dat", 20, 2)
                .expect("file should be added");
            writer.start_directory(b"region");
            writer
                .add_file(b"r.0.0.mca", 30, 3)
                .expect("file should be added");
            writer.end_directory().expect("region should end");
            writer.end_directory().expect("world should end");
            writer.end_directory().expect("root should end");
        });

        let mut entries: Vec<_> = parse_catalog(&data)
            .expect("catalog should parse")
            .into_iter()
            .map(|entry| (entry.path.to_string_lossy().into_owned(), entry.kind))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let expected = [
            ("server.properties", ArchiveEntryKind::File),
            ("world", ArchiveEntryKind::Directory),
            ("world/level.dat", ArchiveEntryKind::File),
            ("world/region", ArchiveEntryKind::Directory),
            ("world/region/r.0.0.mca", ArchiveEntryKind::File),
        ]
        .map(|(path, kind)| (path.to_string(), kind));
        assert_eq!(entries, expected);
    }
}
