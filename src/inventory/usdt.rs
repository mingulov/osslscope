// SPDX-License-Identifier: GPL-3.0-or-later
//! Optional passive discovery only. No addresses, arguments, or arbitrary
//! strings from the file leave this parser.

use super::{GapReason, elf};
use goblin::container::Ctx;
use goblin::elf::{Elf, section_header};
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

/// One entry per inspected digest, bounded by the snapshot object limit.
/// Renderers must select only the final, visible module rows.
pub(super) type Index = BTreeMap<String, Availability>;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Availability {
    Present,
    NoneFound,
    Unknown,
}

impl Availability {
    pub(super) fn word(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::NoneFound => "none_found",
            Self::Unknown => "unknown",
        }
    }
}

pub(super) fn lookup(index: &Index, digest: &str) -> Availability {
    index.get(digest).copied().unwrap_or(Availability::Unknown)
}

/// Count repeated/overlapping sections against the same budgets. An
/// incomplete scan never publishes a provisional hit or a false absence.
pub(super) fn inspect(
    bytes: &[u8],
    elf: &Elf<'_>,
    cancel: &AtomicBool,
) -> Result<Availability, GapReason> {
    use Availability::*;
    let (Ok(container), Ok(endian)) = (elf.header.container(), elf.header.endianness()) else {
        return Ok(Unknown);
    };
    if elf.section_headers.is_empty() || elf.shdr_strtab.get_at(0) != Some("") {
        return Ok(Unknown);
    }
    let ctx = Ctx::new(container, endian);
    let mut remaining = 1024 * 1024;
    let mut notes_left = 4096;
    let mut found = false;
    for section in &elf.section_headers {
        if cancel.load(Ordering::Relaxed) {
            return Err(GapReason::Deadline);
        }
        let Some(name) = elf.shdr_strtab.get_at(section.sh_name) else {
            return Ok(Unknown);
        };
        if name != ".note.stapsdt" {
            continue;
        }
        if section.sh_type != section_header::SHT_NOTE
            || section.sh_flags & u64::from(section_header::SHF_COMPRESSED) != 0
            || !matches!(section.sh_addralign, 0 | 1 | 2 | 4)
            || section.sh_size > remaining
        {
            return Ok(Unknown);
        }
        remaining -= section.sh_size;
        let Ok(mut region) = elf::file_slice(bytes, section.sh_offset, section.sh_size as usize)
        else {
            return Ok(Unknown);
        };
        while !region.is_empty() {
            if cancel.load(Ordering::Relaxed) {
                return Err(GapReason::Deadline);
            }
            if notes_left == 0 {
                return Ok(Unknown);
            }
            notes_left -= 1;
            let Some(matched) = next_note(&mut region, ctx) else {
                return Ok(Unknown);
            };
            found |= matched;
        }
    }
    Ok(if found { Present } else { NoneFound })
}

/// SystemTap's sys/sdt.h emits three 32-bit header words even for ELF64.
/// Require each 4-byte-padded field to fit this section, not just the file.
fn next_note(region: &mut &[u8], ctx: Ctx) -> Option<bool> {
    fn field<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
        let (padded, rest) = input.split_at_checked(size.checked_next_multiple_of(4)?)?;
        *input = rest;
        padded.get(..size)
    }
    let header = field(region, 12)?;
    let namesz = elf::read_word(header, 0, ctx).ok()? as usize;
    let descsz = elf::read_word(header, 4, ctx).ok()? as usize;
    let kind = elf::read_word(header, 8, ctx).ok()?;
    let owner = field(region, namesz)?;
    let desc = field(region, descsz)?;
    if kind != 3 || owner != b"stapsdt\0" {
        return Some(false);
    }
    // Skip location, base and semaphore. Validate the three terminating
    // NULs without interpreting the argument expression or any addresses.
    let strings = desc.get(3 * ctx.size()..)?.strip_suffix(&[0])?;
    let mut fields = strings.split(|&b| b == 0);
    let provider = fields.next()?;
    let name = fields.next()?;
    fields.next()?;
    if fields.next().is_some() || provider.is_empty() || name.is_empty() {
        return None;
    }
    Some(
        provider == b"crypto_auditing"
            && matches!(
                name,
                b"new_context"
                    | b"release_context"
                    | b"word_data"
                    | b"string_data"
                    | b"blob_data"
                    | b"new_context_with_data"
                    | b"data"
            ),
    )
}
