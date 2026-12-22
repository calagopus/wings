use crate::io::SafeSliceExt;
use cap_fs_ext::DirExt;
use std::{
    collections::HashMap,
    io::{BufReader, BufWriter, Error, ErrorKind, Read, Write},
    path::Path,
};

const MAGIC: &[u8] = b"btrfs-stream\0";
const VERSION: u32 = 1;
const MAX_COMMAND_SIZE: usize = 64 * 1024;
const HEADER_SIZE: usize = 10;

const COMMAND_SUBVOL: u16 = 1;
const COMMAND_SNAPSHOT: u16 = 2;
const COMMAND_CLONE: u16 = 16;
const COMMAND_END: u16 = 21;
const COMMAND_MAX: u16 = 22;

const ATTRIBUTE_UUID: u16 = 1;
const ATTRIBUTE_CTRANSID: u16 = 2;
const ATTRIBUTE_PATH: u16 = 15;
const ATTRIBUTE_FILE_OFFSET: u16 = 18;
const ATTRIBUTE_CLONE_UUID: u16 = 20;
const ATTRIBUTE_CLONE_CTRANSID: u16 = 21;
const ATTRIBUTE_CLONE_PATH: u16 = 22;
const ATTRIBUTE_CLONE_OFFSET: u16 = 23;
const ATTRIBUTE_CLONE_LEN: u16 = 24;

const CRC: crc::Crc<u32> = crc::Crc::<u32>::new(&crc::Algorithm {
    init: 0,
    xorout: 0,
    ..crc::CRC_32_ISCSI
});

fn invalid(message: impl Into<String>) -> Error {
    Error::new(ErrorKind::InvalidData, message.into())
}

fn command_crc(header: &[u8], body: &[u8]) -> Result<u32, Error> {
    let mut digest = CRC.digest();
    digest.update(header.get_slice(..6)?);
    digest.update(&[0; 4]);
    digest.update(body);

    Ok(digest.finalize())
}

fn read_array<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], Error> {
    let mut buffer = [0; N];
    reader.read_exact(&mut buffer)?;

    Ok(buffer)
}

fn path_from_bytes(bytes: &[u8]) -> Result<&Path, Error> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;

        Ok(Path::new(std::ffi::OsStr::from_bytes(bytes)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(bytes)
            .map(Path::new)
            .map_err(|err| invalid(err.to_string()))
    }
}

struct Attributes<'a>(Vec<(u16, &'a [u8])>);

impl<'a> Attributes<'a> {
    /// Accepts exactly the `expected` attributes, once each.
    fn parse(mut body: &'a [u8], expected: &[u16]) -> Result<Self, Error> {
        let mut attributes = Vec::with_capacity(expected.len());

        while !body.is_empty() {
            let kind = u16::from_le_bytes(read_array(&mut body)?);
            let len = u16::from_le_bytes(read_array(&mut body)?) as usize;
            let value = body.get_slice(..len)?;
            body = body.get_slice(len..)?;

            if !expected.contains(&kind) || attributes.iter().any(|(other, _)| *other == kind) {
                return Err(invalid(format!("unexpected btrfs send attribute {kind}")));
            }

            attributes.push((kind, value));
        }

        if attributes.len() != expected.len() {
            return Err(invalid("btrfs send command is missing attributes"));
        }

        Ok(Self(attributes))
    }

    fn get(&self, kind: u16) -> Result<&'a [u8], Error> {
        self.0
            .iter()
            .find(|(other, _)| *other == kind)
            .map(|(_, value)| *value)
            .ok_or_else(|| invalid(format!("missing btrfs send attribute {kind}")))
    }

    fn uuid(&self, kind: u16) -> Result<uuid::Uuid, Error> {
        uuid::Uuid::from_slice(self.get(kind)?).map_err(|err| invalid(err.to_string()))
    }

    fn write_command(
        &self,
        writer: &mut impl Write,
        command: u16,
        replacements: &[(u16, uuid::Uuid)],
    ) -> Result<(), Error> {
        let mut body = Vec::new();
        for (kind, value) in &self.0 {
            let value = replacements
                .iter()
                .find(|(other, _)| other == kind)
                .map_or(*value, |(_, uuid)| uuid.as_bytes().as_slice());

            body.extend_from_slice(&kind.to_le_bytes());
            body.extend_from_slice(&(value.len() as u16).to_le_bytes());
            body.extend_from_slice(value);
        }

        let mut header = Vec::with_capacity(HEADER_SIZE);
        header.extend_from_slice(&(body.len() as u32).to_le_bytes());
        header.extend_from_slice(&command.to_le_bytes());
        let crc = command_crc(&header, &body)?;
        header.extend_from_slice(&crc.to_le_bytes());

        writer.write_all(&header)?;
        writer.write_all(&body)
    }
}

pub struct StreamIdentity {
    sent: uuid::Uuid,
    assigned: uuid::Uuid,
}

struct ReceivedSubvolume {
    assigned: uuid::Uuid,
    root: cap_std::fs::Dir,
}

impl ReceivedSubvolume {
    /// `btrfs receive` opens this path outside of its chroot and follows symlinks.
    fn check_clone_source(&self, path: &[u8]) -> Result<(), Error> {
        let mut components = path.split(|byte| *byte == b'/');
        let name = components.next_back().unwrap_or_default();

        let check = |component: &[u8]| {
            if component.is_empty()
                || component == b"."
                || component == b".."
                || component.contains(&0)
            {
                return Err(invalid("btrfs clone source has an invalid path"));
            }

            Ok(())
        };

        let mut directory = self.root.try_clone()?;
        for component in components {
            check(component)?;
            directory = directory.open_dir_nofollow(path_from_bytes(component)?)?;
        }

        check(name)?;
        if !directory
            .symlink_metadata(path_from_bytes(name)?)?
            .is_file()
        {
            return Err(invalid("btrfs clone source is not a regular file"));
        }

        Ok(())
    }
}

/// Subvolumes received in one transfer, the only ones its later streams may build on.
#[derive(Default)]
pub struct ReceivedSubvolumes(HashMap<uuid::Uuid, ReceivedSubvolume>);

impl ReceivedSubvolumes {
    pub fn insert(&mut self, identity: StreamIdentity, path: &Path) -> Result<(), Error> {
        let root = cap_std::fs::Dir::open_ambient_dir(path, cap_std::ambient_authority())?;

        self.0.insert(
            identity.sent,
            ReceivedSubvolume {
                assigned: identity.assigned,
                root,
            },
        );

        Ok(())
    }

    fn get(&self, sent: uuid::Uuid) -> Result<&ReceivedSubvolume, Error> {
        self.0.get(&sent).ok_or_else(|| {
            invalid(format!(
                "btrfs stream refers to subvolume {sent}, which is not part of this transfer"
            ))
        })
    }

    /// Copies a send stream for `btrfs receive`, which looks up snapshot parents and clone
    /// sources by uuid on the whole filesystem. Every uuid is replaced by a random one, so a
    /// stream can only reach subvolumes of this transfer.
    pub fn copy_stream(
        &self,
        reader: &mut impl Read,
        writer: &mut impl Write,
    ) -> Result<StreamIdentity, Error> {
        let mut reader = BufReader::with_capacity(crate::BUFFER_SIZE, reader);
        let mut writer = BufWriter::with_capacity(crate::BUFFER_SIZE, writer);

        let magic: [u8; MAGIC.len()] = read_array(&mut reader)?;
        let version = u32::from_le_bytes(read_array(&mut reader)?);
        if magic != MAGIC || version != VERSION {
            return Err(invalid("unsupported btrfs send stream"));
        }

        writer.write_all(&magic)?;
        writer.write_all(&version.to_le_bytes())?;

        let mut identity: Option<StreamIdentity> = None;
        let mut buffer = crate::io::mem_buffer(MAX_COMMAND_SIZE);

        loop {
            let header: [u8; HEADER_SIZE] = read_array(&mut reader)?;
            let mut fields = header.as_slice();
            let len = u32::from_le_bytes(read_array(&mut fields)?) as usize;
            let command = u16::from_le_bytes(read_array(&mut fields)?);
            let crc = u32::from_le_bytes(read_array(&mut fields)?);

            if len > MAX_COMMAND_SIZE - HEADER_SIZE {
                return Err(invalid("btrfs send command is too large"));
            }

            let body = crate::io::SafeSliceMutExt::get_slice_mut(&mut buffer, ..len)?;
            reader.read_exact(body)?;
            let body = &*body;

            match (command, &identity) {
                (COMMAND_SUBVOL | COMMAND_SNAPSHOT, None) | (COMMAND_CLONE, Some(_)) => {
                    if command_crc(&header, body)? != crc {
                        return Err(invalid("btrfs send command has an invalid checksum"));
                    }
                }
                (COMMAND_SUBVOL | COMMAND_SNAPSHOT, Some(_)) => {
                    return Err(invalid("btrfs send stream contains several subvolumes"));
                }
                (_, None) => {
                    return Err(invalid("btrfs send stream does not start with a subvolume"));
                }
                (1..=COMMAND_MAX, Some(_)) => {}
                _ => return Err(invalid(format!("unknown btrfs send command {command}"))),
            }

            match (command, &identity) {
                (COMMAND_SUBVOL | COMMAND_SNAPSHOT, _) => {
                    let expected: &[u16] = if command == COMMAND_SNAPSHOT {
                        &[
                            ATTRIBUTE_PATH,
                            ATTRIBUTE_UUID,
                            ATTRIBUTE_CTRANSID,
                            ATTRIBUTE_CLONE_UUID,
                            ATTRIBUTE_CLONE_CTRANSID,
                        ]
                    } else {
                        &[ATTRIBUTE_PATH, ATTRIBUTE_UUID, ATTRIBUTE_CTRANSID]
                    };
                    let attributes = Attributes::parse(body, expected)?;

                    if attributes.get(ATTRIBUTE_PATH)? != b"subvolume" {
                        return Err(invalid("btrfs send stream has an unexpected name"));
                    }

                    let created = StreamIdentity {
                        sent: attributes.uuid(ATTRIBUTE_UUID)?,
                        assigned: uuid::Uuid::new_v4(),
                    };
                    let mut replacements = vec![(ATTRIBUTE_UUID, created.assigned)];
                    if command == COMMAND_SNAPSHOT {
                        let parent = self.get(attributes.uuid(ATTRIBUTE_CLONE_UUID)?)?;
                        replacements.push((ATTRIBUTE_CLONE_UUID, parent.assigned));
                    }

                    attributes.write_command(&mut writer, command, &replacements)?;
                    identity = Some(created);
                }
                (COMMAND_CLONE, Some(current)) => {
                    let attributes = Attributes::parse(
                        body,
                        &[
                            ATTRIBUTE_PATH,
                            ATTRIBUTE_FILE_OFFSET,
                            ATTRIBUTE_CLONE_LEN,
                            ATTRIBUTE_CLONE_UUID,
                            ATTRIBUTE_CLONE_CTRANSID,
                            ATTRIBUTE_CLONE_PATH,
                            ATTRIBUTE_CLONE_OFFSET,
                        ],
                    )?;

                    let source = attributes.uuid(ATTRIBUTE_CLONE_UUID)?;
                    let assigned = if source == current.sent {
                        current.assigned
                    } else {
                        let subvolume = self.get(source)?;
                        subvolume.check_clone_source(attributes.get(ATTRIBUTE_CLONE_PATH)?)?;

                        subvolume.assigned
                    };

                    attributes.write_command(
                        &mut writer,
                        command,
                        &[(ATTRIBUTE_CLONE_UUID, assigned)],
                    )?;
                }
                _ => {
                    writer.write_all(&header)?;
                    writer.write_all(body)?;
                }
            }

            if command == COMMAND_END {
                break;
            }
        }

        if reader.read(&mut [0])? != 0 {
            return Err(invalid("btrfs send stream continues after its end"));
        }

        writer.flush()?;

        identity.ok_or_else(|| invalid("btrfs send stream contains no subvolume"))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const MAX_BODY: usize = 65536 - 10;

    fn crc32c(data: &[u8]) -> u32 {
        data.iter().fold(0, |crc, byte| {
            (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
                (crc >> 1) ^ (0x82F6_3B78 * (crc & 1))
            })
        })
    }

    fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut bytes = kind.to_le_bytes().to_vec();
        bytes.extend((value.len() as u16).to_le_bytes());
        bytes.extend(value);
        bytes
    }

    fn number(kind: u16, value: u64) -> Vec<u8> {
        attribute(kind, &value.to_le_bytes())
    }

    fn command(kind: u16, attributes: &[Vec<u8>]) -> Vec<u8> {
        let body = attributes.concat();
        let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(kind.to_le_bytes());
        bytes.extend([0; 4]);
        bytes.extend(body);

        let crc = crc32c(&bytes);
        bytes[6..10].copy_from_slice(&crc.to_le_bytes());
        bytes
    }

    fn subvol_attributes(uuid: uuid::Uuid) -> Vec<Vec<u8>> {
        vec![
            attribute(15, b"subvolume"),
            attribute(1, uuid.as_bytes()),
            number(2, 7),
        ]
    }

    fn subvol(uuid: uuid::Uuid) -> Vec<u8> {
        command(1, &subvol_attributes(uuid))
    }

    fn snapshot_attributes(uuid: uuid::Uuid, parent: uuid::Uuid) -> Vec<Vec<u8>> {
        let mut attributes = subvol_attributes(uuid);
        attributes.push(attribute(20, parent.as_bytes()));
        attributes.push(number(21, 5));
        attributes
    }

    fn snapshot(uuid: uuid::Uuid, parent: uuid::Uuid) -> Vec<u8> {
        command(2, &snapshot_attributes(uuid, parent))
    }

    fn clone_attributes(source: uuid::Uuid, path: &[u8]) -> Vec<Vec<u8>> {
        vec![
            attribute(15, b"target"),
            number(18, 0),
            number(24, 4096),
            attribute(20, source.as_bytes()),
            number(21, 5),
            attribute(22, path),
            number(23, 8192),
        ]
    }

    fn clone_range(source: uuid::Uuid, path: &[u8]) -> Vec<u8> {
        command(16, &clone_attributes(source, path))
    }

    fn mkfile() -> Vec<u8> {
        command(3, &[attribute(15, b"target"), number(3, 257)])
    }

    fn write(body_length: usize) -> Vec<u8> {
        let mut attributes = vec![attribute(15, b"target"), number(18, 0)];
        let data_length = body_length - attributes.concat().len() - 4;
        attributes.push(attribute(19, &vec![0xAB; data_length]));
        command(15, &attributes)
    }

    fn end() -> Vec<u8> {
        command(21, &[])
    }

    fn stream(commands: &[Vec<u8>]) -> Vec<u8> {
        let mut bytes = b"btrfs-stream\0".to_vec();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(commands.concat());
        bytes
    }

    fn copy(received: &ReceivedSubvolumes, input: &[u8]) -> (StreamIdentity, Vec<u8>) {
        let mut output = Vec::new();
        let identity = received.copy_stream(&mut &input[..], &mut output).unwrap();
        (identity, output)
    }

    fn is_refused(received: &ReceivedSubvolumes, input: &[u8]) -> bool {
        received
            .copy_stream(&mut &input[..], &mut Vec::new())
            .is_err()
    }

    fn insert(
        received: &mut ReceivedSubvolumes,
        path: &std::path::Path,
    ) -> (uuid::Uuid, uuid::Uuid) {
        let (sent, assigned) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        received
            .insert(StreamIdentity { sent, assigned }, path)
            .unwrap();
        (sent, assigned)
    }

    // ReceivedSubvolumes::copy_stream
    #[test]
    fn replaces_only_the_subvolume_uuid_with_a_fresh_one() {
        let received = ReceivedSubvolumes::default();
        let sent = uuid::Uuid::new_v4();
        let input = stream(&[subvol(sent), mkfile(), write(1024), end()]);

        let (first, output) = copy(&received, &input);
        let (second, _) = copy(&received, &input);

        assert!(first.sent == sent);
        assert!(first.assigned != sent);
        assert!(first.assigned != second.assigned);
        assert!(output == stream(&[subvol(first.assigned), mkfile(), write(1024), end()]));
    }

    #[test]
    fn rewrites_references_to_the_matching_received_subvolume() {
        let directories = [tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap()];
        std::fs::write(directories[0].path().join("first"), "data").unwrap();
        std::fs::create_dir(directories[1].path().join("dir")).unwrap();
        std::fs::write(directories[1].path().join("dir/second"), "data").unwrap();

        let mut received = ReceivedSubvolumes::default();
        let (first_sent, first_assigned) = insert(&mut received, directories[0].path());
        let (second_sent, second_assigned) = insert(&mut received, directories[1].path());
        let own = uuid::Uuid::new_v4();

        let (identity, output) = copy(
            &received,
            &stream(&[
                snapshot(own, second_sent),
                clone_range(first_sent, b"first"),
                clone_range(second_sent, b"dir/second"),
                clone_range(own, b"not/on/../disk"),
                end(),
            ]),
        );

        assert!(
            output
                == stream(&[
                    snapshot(identity.assigned, second_assigned),
                    clone_range(first_assigned, b"first"),
                    clone_range(second_assigned, b"dir/second"),
                    clone_range(identity.assigned, b"not/on/../disk"),
                    end(),
                ])
        );
    }

    #[test]
    fn refuses_references_to_subvolumes_outside_the_transfer() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("file"), "data").unwrap();

        let mut received = ReceivedSubvolumes::default();
        let (_, assigned) = insert(&mut received, directory.path());
        let own = uuid::Uuid::new_v4();

        for foreign in [uuid::Uuid::new_v4(), assigned] {
            assert!(is_refused(
                &received,
                &stream(&[snapshot(own, foreign), end()])
            ));
            assert!(is_refused(
                &received,
                &stream(&[subvol(own), clone_range(foreign, b"file"), end()])
            ));
        }
    }

    #[test]
    fn refuses_clone_paths_that_are_not_regular_files_inside_the_source() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        std::fs::create_dir(root.join("dir")).unwrap();
        std::fs::write(root.join("dir/file"), "data").unwrap();
        std::os::unix::fs::symlink("dir/file", root.join("file_link")).unwrap();
        std::os::unix::fs::symlink("dir", root.join("dir_link")).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(root.join("fifo"))
                .status()
                .unwrap()
                .success()
        );

        let mut received = ReceivedSubvolumes::default();
        let (sent, _) = insert(&mut received, root);
        let with_path =
            |path: &[u8]| stream(&[subvol(uuid::Uuid::new_v4()), clone_range(sent, path), end()]);

        assert!(!is_refused(&received, &with_path(b"dir/file")));

        let absolute = root.join("dir/file");
        for path in [
            absolute.to_str().unwrap(),
            "/dir/file",
            "dir/../dir/file",
            "dir/file\0",
            "file_link",
            "dir_link/file",
            "fifo",
            "dir",
            "missing",
        ] {
            assert!(
                is_refused(&received, &with_path(path.as_bytes())),
                "{path:?}"
            );
        }
    }

    #[test]
    fn requires_exactly_one_leading_subvolume_command_with_the_fixed_path() {
        let received = ReceivedSubvolumes::default();
        let uuid = uuid::Uuid::new_v4();

        assert!(is_refused(&received, &stream(&[end()])));
        assert!(is_refused(
            &received,
            &stream(&[mkfile(), subvol(uuid), end()])
        ));
        assert!(is_refused(
            &received,
            &stream(&[subvol(uuid), subvol(uuid), end()])
        ));

        for path in ["", "other", "../subvolume", "/subvolume", "subvolume/"] {
            let mut attributes = subvol_attributes(uuid);
            attributes[0] = attribute(15, path.as_bytes());
            assert!(
                is_refused(&received, &stream(&[command(1, &attributes), end()])),
                "{path:?}"
            );
        }
    }

    #[test]
    fn requires_valid_crc_and_exact_attributes_on_rewritten_commands() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("file"), "data").unwrap();

        let mut received = ReceivedSubvolumes::default();
        let (sent, _) = insert(&mut received, directory.path());
        let own = uuid::Uuid::new_v4();

        for (kind, attributes) in [
            (1, subvol_attributes(own)),
            (2, snapshot_attributes(own, sent)),
            (16, clone_attributes(sent, b"file")),
        ] {
            let with_command = |command: Vec<u8>| match kind {
                16 => stream(&[subvol(own), command, end()]),
                _ => stream(&[command, end()]),
            };

            let valid = command(kind, &attributes);
            assert!(!is_refused(&received, &with_command(valid.clone())));

            let mut corrupt = valid;
            corrupt[6] ^= 1;
            assert!(is_refused(&received, &with_command(corrupt)));

            let mut unlisted = attributes.clone();
            unlisted.push(number(3, 257));
            assert!(is_refused(
                &received,
                &with_command(command(kind, &unlisted))
            ));

            for index in 0..attributes.len() {
                let mut duplicated = attributes.clone();
                duplicated.push(attributes[index].clone());
                assert!(
                    is_refused(&received, &with_command(command(kind, &duplicated))),
                    "command {kind}, duplicated attribute {index}"
                );

                let mut missing = attributes.clone();
                missing.remove(index);
                assert!(
                    is_refused(&received, &with_command(command(kind, &missing))),
                    "command {kind}, missing attribute {index}"
                );
            }
        }
    }

    #[test]
    fn refuses_unknown_and_oversized_commands() {
        let received = ReceivedSubvolumes::default();
        let with_command =
            |command: Vec<u8>| stream(&[subvol(uuid::Uuid::new_v4()), command, end()]);

        assert!(!is_refused(&received, &with_command(write(MAX_BODY))));
        assert!(is_refused(&received, &with_command(write(MAX_BODY + 1))));

        for kind in [23, 25, u16::MAX] {
            assert!(
                is_refused(&received, &with_command(command(kind, &[]))),
                "command {kind}"
            );
        }
    }

    #[test]
    fn refuses_bad_headers_truncation_and_trailing_data() {
        let received = ReceivedSubvolumes::default();
        let valid = stream(&[subvol(uuid::Uuid::new_v4()), mkfile(), end()]);
        assert!(!is_refused(&received, &valid));

        let mut wrong_magic = valid.clone();
        wrong_magic[0] ^= 1;
        assert!(is_refused(&received, &wrong_magic));

        let mut wrong_version = valid.clone();
        wrong_version[13] = 2;
        assert!(is_refused(&received, &wrong_version));

        for length in 0..valid.len() {
            assert!(
                is_refused(&received, &valid[..length]),
                "truncated to {length}"
            );
        }

        assert!(is_refused(&received, &[valid.as_slice(), &[0]].concat()));
        assert!(is_refused(&received, &[valid.clone(), valid].concat()));
    }
}
