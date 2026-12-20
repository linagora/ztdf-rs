//! The Zip archive that holds a TDF object: a manifest and a payload, stored.

use std::io::{Read, Write as _};

use rawzip::{CompressionMethod, ZipArchive, ZipArchiveWriter, ZipSliceArchive};

use crate::{EncryptError, Error};

/// A Zip archive in memory.
pub(crate) struct Archive<'a> {
    zip: ZipSliceArchive<&'a [u8]>,
}

fn invalid(reason: impl ToString) -> Error {
    Error::Archive(reason.to_string())
}

impl<'a> Archive<'a> {
    pub(crate) fn open(bytes: &'a [u8]) -> Result<Self, Error> {
        let zip = ZipArchive::from_slice(bytes).map_err(invalid)?;
        Ok(Self { zip })
    }

    /// The content of the one entry that carries one of `names`, checked
    /// against the size and the CRC that the archive records. It is an error if
    /// there is no such entry, if several match, if the entry is compressed
    /// (TDF archives store their entries), or if it is larger than `limit`.
    pub(crate) fn read(&self, names: &[&str], limit: u64) -> Result<Vec<u8>, Error> {
        let mut found = None;
        let mut count = 0_u64;
        for entry in self.zip.entries() {
            let entry = entry.map_err(invalid)?;
            count += 1;
            let path = entry.file_path();
            if names.iter().any(|name| name.as_bytes() == path.as_ref()) {
                if found.is_some() {
                    return Err(invalid(format!(
                        "several entries are named like {}",
                        names.join(" or ")
                    )));
                }
                found = Some((
                    entry.wayfinder(),
                    entry.compression_method(),
                    entry.uncompressed_size_hint(),
                ));
            }
        }
        if count != self.zip.entries_hint() {
            return Err(invalid(
                "the central directory is shorter than the archive says",
            ));
        }
        let Some((wayfinder, method, size)) = found else {
            return Err(invalid(format!("no entry is named {}", names.join(" or "))));
        };
        if method != CompressionMethod::STORE {
            return Err(invalid(format!(
                "the entry {} is compressed",
                names.join(" or ")
            )));
        }
        if size > limit {
            return Err(invalid(format!(
                "the entry {} is larger than {limit} bytes",
                names.join(" or ")
            )));
        }

        let entry = self.zip.get_entry(wayfinder).map_err(invalid)?;
        let data = entry.data();
        let mut content = Vec::with_capacity(data.len());
        entry
            .verifying_reader(data)
            .read_to_end(&mut content)
            .map_err(invalid)?;
        Ok(content)
    }
}

/// A Zip archive of stored entries, one after the other in the order given.
///
/// This is `rawzip`'s own writer: each entry has a data descriptor, the
/// timestamps are zero (the library needs no clock), and the 32-bit sizes and
/// offsets give way to ZIP64 where they must. OpenTDF's Go, Java and JavaScript
/// SDKs read it (docs/interop-notes.md, O20).
///
/// The archive is written into one buffer, made at the size that the archive
/// takes, or a little more: a buffer that grows by doubling holds up to twice
/// the archive once it is written, and where memory is never given back, as in
/// WebAssembly, that is what the peak of the memory is made of.
pub(crate) fn write(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, EncryptError> {
    /// What an entry takes besides its data and its name, which the archive
    /// writes twice: the local header, the data descriptor and the record of
    /// the central directory, with their ZIP64 fields, at most.
    const ENTRY_OVERHEAD: usize = 256;
    /// What the end of the archive takes, with its ZIP64 records, at most.
    const END_OVERHEAD: usize = 1024;

    let failed = |error: rawzip::Error| EncryptError::Archive(error.to_string());
    let capacity = entries
        .iter()
        .map(|(name, data)| data.len() + 2 * name.len() + ENTRY_OVERHEAD)
        .sum::<usize>()
        + END_OVERHEAD;
    let mut archive = ZipArchiveWriter::new(Vec::with_capacity(capacity));
    for (name, data) in entries {
        let (mut entry, config) = archive
            .new_file(name)
            .compression_method(CompressionMethod::STORE)
            .start()
            .map_err(failed)?;
        let mut writer = config.wrap(&mut entry);
        writer
            .write_all(data)
            .map_err(|error| EncryptError::Archive(error.to_string()))?;
        let (_, descriptor) = writer.finish().map_err(failed)?;
        entry.finish(descriptor).map_err(failed)?;
    }
    archive.finish().map_err(failed)
}
