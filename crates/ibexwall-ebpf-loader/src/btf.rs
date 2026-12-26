// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! Finds `linux_binprm.filename` in the running kernel's own BTF, so the raw
//! exec tracepoint needs no rebuild when the kernel reorders its structs.
//! aya's public BTF API does not expose members, hence this reader. The
//! layout is `include/uapi/linux/btf.h`: a header, then records of 12 bytes
//! (`name_off`, `info`, `size` or `type`) followed by data whose length
//! depends on the kind. Little-endian, like every target we ship.

const KIND_STRUCT: u32 = 4;
const MAGIC: u16 = 0xEB9F;

fn word(bytes: &[u8], at: usize) -> Result<u32, String> {
    bytes
        .get(at..)
        .and_then(|rest| rest.first_chunk::<4>())
        .map(|chunk| u32::from_le_bytes(*chunk))
        .ok_or_else(|| "truncated BTF".to_string())
}

/// Bytes after the 12 common ones. An unknown kind refuses the whole blob:
/// guessing its length would desynchronize every record after it.
fn extra_len(kind: u32, vlen: usize) -> Result<usize, String> {
    Ok(match kind {
        // PTR, FWD, TYPEDEF, VOLATILE, CONST, RESTRICT, FUNC, FLOAT, TYPE_TAG
        2 | 7..=12 | 16 | 18 => 0,
        // INT, VAR, DECL_TAG
        1 | 14 | 17 => 4,
        // ARRAY
        3 => 12,
        // ENUM, FUNC_PROTO
        6 | 13 => vlen * 8,
        // STRUCT, UNION, DATASEC, ENUM64
        4 | 5 | 15 | 19 => vlen * 12,
        _ => return Err(format!("BTF kind {kind} is not understood")),
    })
}

/// The byte offset of `member` in the struct `name`.
fn member_offset(bytes: &[u8], name: &str, member: &str) -> Result<u32, String> {
    if bytes.first_chunk::<2>() != Some(&MAGIC.to_le_bytes()) {
        return Err("not a BTF blob (bad magic)".to_string());
    }
    let header = word(bytes, 4)? as usize;
    let section = |off_at: usize| -> Result<&[u8], String> {
        let start = header + word(bytes, off_at)? as usize;
        let len = word(bytes, off_at + 4)? as usize;
        bytes
            .get(start..start + len)
            .ok_or_else(|| "BTF section out of bounds".to_string())
    };
    let types = section(8)?;
    let strings = section(16)?;
    let is_named = |off: u32, wanted: &str| {
        strings.get(off as usize..).is_some_and(|rest| {
            rest.starts_with(wanted.as_bytes()) && rest.get(wanted.len()) == Some(&0)
        })
    };

    let mut at = 0;
    while at < types.len() {
        let name_off = word(types, at)?;
        let info = word(types, at + 4)?;
        let kind = (info >> 24) & 0x7f;
        let vlen = (info & 0x00ff_ffff) as usize;
        if kind == KIND_STRUCT && is_named(name_off, name) {
            for index in 0..vlen {
                let entry = at + 12 + index * 12;
                if is_named(word(types, entry)?, member) {
                    // With kind_flag the top byte is a bitfield's width.
                    let bits = word(types, entry + 8)? & 0x00ff_ffff;
                    return Ok(bits / 8);
                }
            }
            return Err(format!("{name}.{member} not found in BTF"));
        }
        at += 12 + extra_len(kind, vlen)?;
    }
    Err(format!("struct {name} not found in BTF"))
}

/// `linux_binprm.filename` on this kernel; `Err` where there is no BTF.
pub fn bprm_filename_offset() -> Result<u32, String> {
    kernel_member_offset("linux_binprm", "filename")
}

/// `task_struct.pid` on this kernel (the thread id); `Err` where there is no BTF.
pub fn task_pid_offset() -> Result<u32, String> {
    kernel_member_offset("task_struct", "pid")
}

fn kernel_member_offset(name: &str, member: &str) -> Result<u32, String> {
    let bytes = std::fs::read("/sys/kernel/btf/vmlinux")
        .map_err(|e| format!("reading /sys/kernel/btf/vmlinux: {e}"))?;
    member_offset(&bytes, name, member)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blob with the given records; names are offsets into `STRINGS`.
    fn blob(types: &[u32]) -> Vec<u8> {
        const STRINGS: &[u8] = b"\0linux_binprm\0filename\0other\0";
        let type_len = (types.len() * 4) as u32;
        let mut out = MAGIC.to_le_bytes().to_vec();
        out.extend_from_slice(&[1, 0]); // version, flags
        for field in [24, 0, type_len, type_len, STRINGS.len() as u32] {
            out.extend_from_slice(&u32::to_le_bytes(field));
        }
        out.extend(types.iter().flat_map(|t| t.to_le_bytes()));
        out.extend_from_slice(STRINGS);
        out
    }

    const BINPRM: u32 = 1;
    const FILENAME: u32 = 14;
    const OTHER: u32 = 23;

    const fn info(kind: u32, vlen: u32) -> u32 {
        (kind << 24) | vlen
    }

    #[test]
    fn every_kind_before_the_struct_is_skipped_by_its_length() {
        #[rustfmt::skip]
        let types = [
            0, info(1, 0), 4, 32,                     // INT
            0, info(2, 0), 1,                         // PTR
            0, info(3, 0), 0, 1, 1, 8,                // ARRAY
            OTHER, info(6, 2), 4, 0, 0, 0, 1,         // ENUM
            0, info(13, 1), 0, 0, 1,                  // FUNC_PROTO
            OTHER, info(14, 0), 1, 0,                 // VAR
            OTHER, info(15, 2), 8, 1,0,4, 1,4,4,      // DATASEC
            OTHER, info(17, 0), 1, u32::MAX,          // DECL_TAG
            OTHER, info(19, 2), 8, 0,0,0, 0,1,0,      // ENUM64
            OTHER, info(4, 1), 8, FILENAME, 1, 0,     // another struct
            // The wanted one, with kind_flag set and a bitfield first.
            BINPRM, info(4, 2) | 1 << 31, 112,
                OTHER, 1, 1 << 24,
                FILENAME, 2, 96 * 8,
        ];
        assert_eq!(
            member_offset(&blob(&types), "linux_binprm", "filename"),
            Ok(96)
        );
    }

    #[test]
    fn what_cannot_be_read_is_refused() {
        let find = |bytes: &[u8]| member_offset(bytes, "linux_binprm", "filename");
        assert!(find(&[0, 0]).unwrap_err().contains("magic"));
        assert!(find(&blob(&[])).unwrap_err().contains("not found"));
        assert!(
            find(&blob(&[0, info(99, 0), 0]))
                .unwrap_err()
                .contains("kind 99")
        );
        // The struct promises a member that the section does not hold.
        assert!(find(&blob(&[BINPRM, info(4, 1), 8])).is_err());
        // A prefix of a name is not the name.
        assert!(member_offset(&blob(&[BINPRM, info(4, 0), 8]), "linux", "filename").is_err());
    }

    #[test]
    fn the_running_kernel_is_read() {
        // Containers and old kernels may expose no BTF at all.
        if !std::path::Path::new("/sys/kernel/btf/vmlinux").exists() {
            return;
        }
        let offset = bprm_filename_offset().expect("this kernel's BTF");
        assert!(offset > 0 && offset < 4096, "{offset}");
        let offset = task_pid_offset().expect("this kernel's BTF");
        assert!(offset > 0 && offset < 16384, "{offset}");
    }
}
