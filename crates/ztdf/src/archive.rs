//! The Zip archive that holds a TDF object: a manifest and a payload, stored.

use std::io::Read;

use rawzip::{CompressionMethod, ZipArchive, ZipSliceArchive};

use crate::Error;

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
