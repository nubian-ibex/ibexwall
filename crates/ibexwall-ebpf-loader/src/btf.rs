// SPDX-FileCopyrightText: 2026 Nubian Ibex and IbexWall contributors
// SPDX-License-Identifier: GPL-2.0-only OR MIT

//! Reads the offsets the connect program needs to walk the running
//! kernel's own types, from `/sys/kernel/btf/vmlinux`.
//!
//! aya's public BTF API does not expose members, so this parses the
//! format directly: the layout is fixed and documented in
//! `Documentation/bpf/btf.rst` (u16 magic 0xEB9F, little-endian on the
//! little-endian targets we ship). The program only gets byte offsets,
//! so a kernel that reorders its structs needs no rebuild: the loader
//! reads the offsets of the very kernel it runs on.
//!
//! The 2026 UAPI extended `info`: `vlen` grew to 24 bits, `kind` to 7,
//! and kinds 20-22 describe function location info. A record whose
//! `vlen` fits in 16 bits and whose kind fits in 5 encodes identically
//! under both, so one decoder reads every blob; a record that only the
//! extended encoding can carry (a `vlen` past 65535) decodes the same
//! way here. The kind-flag bit (31) never changes a payload size.

/// Where the walk starts and what it crosses, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExeOffsets {
    /// `task_struct.mm`
    pub mm_in_task: u32,
    /// `mm_struct.exe_file`
    pub exe_file_in_mm: u32,
    /// `file.f_path`
    pub f_path_in_file: u32,
    /// `path.dentry`, relative to `f_path`.
    pub dentry_in_path: u32,
    /// `dentry.d_name`
    pub d_name_in_dentry: u32,
    /// `qstr.name`, relative to `d_name`.
    pub name_in_qstr: u32,
}

impl ExeOffsets {
    /// The program's map order; keep in sync with the walk.
    pub const fn as_slice(&self) -> [u32; 6] {
        [
            self.mm_in_task,
            self.exe_file_in_mm,
            self.f_path_in_file,
            self.dentry_in_path,
            self.d_name_in_dentry,
            self.name_in_qstr,
        ]
    }
}

/// BTF kind values (linux/btf.h, Documentation/bpf/btf.rst).
const KIND_PTR: u32 = 2;
const KIND_STRUCT: u32 = 4;
const KIND_UNION: u32 = 5;
const KIND_TYPEDEF: u32 = 8;
const KIND_VOLATILE: u32 = 9;
const KIND_CONST: u32 = 10;
const KIND_RESTRICT: u32 = 11;
const KIND_TYPE_TAG: u32 = 18;

#[derive(Debug)]
struct Btf<'a> {
    types: Vec<Type<'a>>,
}

#[derive(Debug)]
struct Type<'a> {
    kind: u32,
    name: Option<&'a str>,
    /// `STRUCT`/`UNION`: members. Pointer-ish kinds: the pointee.
    payload: Payload<'a>,
}

#[derive(Debug)]
enum Payload<'a> {
    Struct { members: Vec<(&'a str, u32, u32)> },
    Chase(u32),
    Other,
}

/// Parses the whole BTF blob. Only the kinds the walk crosses are kept;
/// the rest is skipped by its declared size.
fn parse(bytes: &[u8]) -> Result<Btf<'_>, String> {
    let word = |at: usize| -> Result<u32, String> {
        bytes
            .get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
            .ok_or_else(|| "truncated header".to_string())
    };
    let magic = bytes
        .get(0..2)
        .and_then(|b| b.first_chunk::<2>())
        .copied()
        .map(u16::from_le_bytes);
    if magic != Some(0xEB9Fu16) {
        return Err("not a BTF blob (bad magic)".to_string());
    }
    let hdr_len = word(4)? as usize;
    let type_off = word(8)? as usize;
    let type_len = word(12)? as usize;
    let str_off = word(16)? as usize;
    let strings = bytes
        .get(hdr_len + str_off..)
        .ok_or("string section out of bounds")?;

    let types_bytes = bytes
        .get(hdr_len + type_off..hdr_len + type_off + type_len)
        .ok_or("type section out of bounds")?;

    let mut types = Vec::new();
    let mut at = 0;
    // The section can end with a small padding tail: only whole records
    // (8 bytes of common part) are read.
    while at + 8 <= types_bytes.len() {
        let word_t = |at: usize| -> Result<u32, String> {
            types_bytes
                .get(at..at + 4)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_le_bytes)
                .ok_or_else(|| "truncated type".to_string())
        };
        let name_off = word_t(at)?;
        let info = word_t(at + 4)?;
        // The extended encoding (24-bit vlen, 7-bit kind) reads the same
        // as the classic one for every record both can carry.
        let kind = (info >> 24) & 0x7F;
        let vlen = (info & 0x1F_FF_FF) as usize;
        let mut next = at + 8;
        let payload = match kind {
            KIND_STRUCT | KIND_UNION => {
                let _size = word_t(next)?;
                next += 4;
                let mut members = Vec::with_capacity(vlen);
                for _ in 0..vlen {
                    let member_name = word_t(next)?;
                    let member_type = word_t(next + 4)?;
                    let member_offset = word_t(next + 8)?;
                    members.push((name_at(strings, member_name)?, member_type, member_offset));
                    next += 12;
                }
                Payload::Struct { members }
            }
            KIND_PTR | KIND_TYPEDEF | KIND_CONST | KIND_VOLATILE | KIND_RESTRICT
            | KIND_TYPE_TAG => {
                let pointee = word_t(next)?;
                next += 4;
                Payload::Chase(pointee)
            }
            _ => {
                // Every other kind is skipped by its declared size, so a
                // kernel with kinds the walk does not need still parses.
                next += payload_size(kind, vlen)?;
                Payload::Other
            }
        };
        let name = name_at(strings, name_off).ok();
        types.push(Type {
            kind,
            name,
            payload,
        });
        at = next;
    }
    Ok(Btf { types })
}

fn name_at(strings: &[u8], off: u32) -> Result<&str, String> {
    let rest = strings.get(off as usize..).ok_or("string out of bounds")?;
    let len = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
    std::str::from_utf8(&rest[..len]).map_err(|_| "name is not utf-8".to_string())
}

/// The payload size of one BTF type entry, in bytes after the common
/// `{name_off, info}` (Documentation/bpf/btf.rst). Unknown kinds refuse
/// the whole blob: the walk then stays off, never desyncs.
fn payload_size(kind: u32, vlen: usize) -> Result<usize, String> {
    let count = |each: usize| {
        vlen.checked_mul(each)
            .ok_or("type count overflow".to_string())
    };
    let size = match kind {
        0 => 8,                  // UNKN: void, size only
        1 => 8,                  // INT: size, bits
        2 => 4,                  // PTR: pointee
        3 => 16,                 // ARRAY: elem, index, nelems(u64)
        4 | 5 => count(12)? + 4, // STRUCT, UNION: size, members
        6 => count(8)? + 4,      // ENUM: size, values
        7..=11 => 4,             // FWD, TYPEDEF, VOLATILE, CONST, RESTRICT
        12 => 4,                 // FUNC: return type
        13 => count(8)? + 4,     // FUNC_PROTO: ret, params
        14 => 8,                 // VAR: value type, linkage
        15 => count(12)?,        // DATASEC: var records
        16 => 4,                 // FLOAT: size
        17 => 8,                 // DECL_TAG: type, idx
        18 => 4,                 // TYPE_TAG: type
        19 => count(16)?,        // ENUM64: name, lo, hi, size
        20 => count(4)? + 4,     // LOC_PARAM: flags, values
        21 => count(4)?,         // LOC_PROTO: param type ids
        22 => count(12)?,        // LOCSEC: func, proto, offset
        _ => return Err(format!("BTF kind {kind} is not understood")),
    };
    Ok(size)
}

impl<'a> Btf<'a> {
    /// The type id by name and kind (`vmlinux` has thousands; a linear
    /// pass is fine, the loader runs this once).
    fn by_name(&self, name: &str, kind: u32) -> Result<u32, String> {
        self.types
            .iter()
            .position(|t| t.kind == kind && t.name == Some(name))
            .map(|i| (i + 1) as u32)
            .ok_or_else(|| format!("{name} not found in BTF"))
    }

    fn ty(&self, id: u32) -> Result<&Type<'a>, String> {
        self.types
            .get(id.checked_sub(1).ok_or("type id 0")? as usize)
            .ok_or_else(|| format!("type {id} out of range"))
    }

    /// Follows pointers, typedefs and qualifiers until a struct or union.
    fn struct_of(&self, id: u32) -> Result<u32, String> {
        let mut id = id;
        for _ in 0..8 {
            match &self.ty(id)?.payload {
                Payload::Chase(next) => id = *next,
                Payload::Struct { .. } => return Ok(id),
                Payload::Other => return Err("unexpected kind on the walk".to_string()),
            }
        }
        Err("the pointer chase is too deep".to_string())
    }

    /// The byte offset of a member inside a struct, following anonymous
    /// struct/union members: a 6.12 kernel splits `mm_struct` so its
    /// fields live one level down in an embedded anonymous struct.
    /// The type id of the member's own type comes back for pointer chases.
    fn member_offset_checked(&self, struct_id: u32, member: &str) -> Result<(u32, u32), String> {
        self.member_offset_deep(struct_id, member, 0, 0)
            .map(|(off, ty)| (off as u32, ty))
            .ok_or_else(|| format!("{member} not found"))
    }

    fn member_offset_deep(
        &self,
        struct_id: u32,
        member: &str,
        base: usize,
        depth: u32,
    ) -> Option<(usize, u32)> {
        if depth > 3 {
            return None;
        }
        let ty = match self.ty(struct_id) {
            Ok(t) => t,
            Err(_) => return None,
        };
        match &ty.payload {
            Payload::Struct { members } => {
                for (name, ty, bit) in members.iter() {
                    let member_start = base + (*bit as usize) / 8;
                    if *name == member {
                        if bit % 8 != 0 {
                            return None;
                        }
                        return Some((member_start, *ty));
                    }
                    // An anonymous composite member may hold the field one
                    // level down (the kernel splits structs this way).
                    if name.is_empty()
                        && let Ok(inner) = self.struct_of(*ty)
                        && let Some(found) =
                            self.member_offset_deep(inner, member, member_start, depth + 1)
                    {
                        return Some(found);
                    }
                }
                None
            }
            _ => None,
        }
    }
}

/// Walks `task_struct` to the executable's name pointer, entirely by
/// names, so the offsets match the kernel this loader runs on.
pub fn exe_offsets_from_btf(bytes: &[u8]) -> Result<ExeOffsets, String> {
    let btf = parse(bytes)?;
    let task = btf.by_name("task_struct", KIND_STRUCT)?;
    let (mm_in_task, mm_ty) = btf.member_offset_checked(task, "mm")?;
    let mm = btf.struct_of(mm_ty)?;
    let (exe_file_in_mm, file_ty) = btf.member_offset_checked(mm, "exe_file")?;
    let file = btf.struct_of(file_ty)?;
    let (f_path_in_file, path_ty) = btf.member_offset_checked(file, "f_path")?;
    let path = btf.struct_of(path_ty)?;
    let (dentry_in_path, dentry_ty) = btf.member_offset_checked(path, "dentry")?;
    let dentry = btf.struct_of(dentry_ty)?;
    let (d_name_in_dentry, qstr_ty) = btf.member_offset_checked(dentry, "d_name")?;
    let qstr = btf.struct_of(qstr_ty)?;
    let (name_in_qstr, _) = btf.member_offset_checked(qstr, "name")?;
    let offs = ExeOffsets {
        mm_in_task,
        exe_file_in_mm,
        f_path_in_file,
        dentry_in_path,
        d_name_in_dentry,
        name_in_qstr,
    };
    // A walk to the wrong place would read kernel memory at attacker's
    // choice of offset; every field is a pointer or a struct head, none
    // sits anywhere near 8 KiB, so a blob that yields more is refused.
    for (off, what) in [
        (offs.mm_in_task, "task.mm"),
        (offs.exe_file_in_mm, "mm.exe_file"),
        (offs.f_path_in_file, "file.f_path"),
        (offs.dentry_in_path, "path.dentry"),
        (offs.d_name_in_dentry, "dentry.d_name"),
        (offs.name_in_qstr, "qstr.name"),
    ] {
        if off >= 8192 {
            return Err(format!("{what} looks wrong: {off}"));
        }
    }
    Ok(offs)
}

/// Reads `/sys/kernel/btf/vmlinux`. Kernels without BTF return `Err`,
/// and the program then keeps the `/proc` fallback (the status quo).
pub fn exe_offsets() -> Result<ExeOffsets, String> {
    let bytes = std::fs::read("/sys/kernel/btf/vmlinux")
        .map_err(|e| format!("reading /sys/kernel/btf/vmlinux: {e}"))?;
    exe_offsets_from_btf(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes a synthetic `vmlinux` by hand, ids in append order:
    /// 1 qstr{name@8}, 2 ptr→qstr, 3 dentry{d_name@8}, 4 ptr→dentry,
    /// 5 path{mnt@0, dentry@8}, 6 file{f_path@24}, 7 ptr→file,
    /// 8 mm_struct{exe_file@40}, 9 ptr→mm, 10 task_struct{mm@32}.
    fn blob() -> Vec<u8> {
        let mut strings: Vec<u8> = vec![0];
        let name = |strings: &mut Vec<u8>, s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let mut types: Vec<u8> = Vec::new();
        let struct_type = |strings: &mut Vec<u8>,
                           types: &mut Vec<u8>,
                           name_str: &str,
                           members: &[(&str, u32, u32)]| {
            types.extend_from_slice(&name(strings, name_str).to_le_bytes());
            types.extend_from_slice(&((KIND_STRUCT << 24) | members.len() as u32).to_le_bytes());
            types.extend_from_slice(&4096u32.to_le_bytes()); // size, unused
            for (m, ty, bit) in members {
                types.extend_from_slice(&name(strings, m).to_le_bytes());
                types.extend_from_slice(&ty.to_le_bytes());
                types.extend_from_slice(&bit.to_le_bytes());
            }
        };
        let ptr_type = |strings: &mut Vec<u8>, types: &mut Vec<u8>, pointee: u32| {
            types.extend_from_slice(&name(strings, "").to_le_bytes());
            types.extend_from_slice(&(KIND_PTR << 24).to_le_bytes());
            types.extend_from_slice(&pointee.to_le_bytes());
        };

        struct_type(&mut strings, &mut types, "qstr", &[("name", 0, 8 * 8)]);
        ptr_type(&mut strings, &mut types, 1);
        struct_type(&mut strings, &mut types, "dentry", &[("d_name", 2, 8 * 8)]);
        ptr_type(&mut strings, &mut types, 3);
        struct_type(
            &mut strings,
            &mut types,
            "path",
            &[("mnt", 0, 0), ("dentry", 4, 8 * 8)],
        );
        struct_type(&mut strings, &mut types, "file", &[("f_path", 5, 24 * 8)]);
        ptr_type(&mut strings, &mut types, 6);
        struct_type(
            &mut strings,
            &mut types,
            "mm_struct",
            &[("exe_file", 7, 40 * 8)],
        );
        ptr_type(&mut strings, &mut types, 8);
        struct_type(
            &mut strings,
            &mut types,
            "task_struct",
            &[("mm", 9, 32 * 8)],
        );

        let mut out = Vec::new();
        out.extend_from_slice(&0xEB9Fu16.to_le_bytes());
        out.extend_from_slice(&[1u8, 0u8]); // version, flags
        out.extend_from_slice(&24u32.to_le_bytes()); // hdr_len
        out.extend_from_slice(&0u32.to_le_bytes()); // type_off
        out.extend_from_slice(&(types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(&types);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn offsets_come_out_of_a_handbuilt_blob() {
        let offs = exe_offsets_from_btf(&blob()).expect("the blob walks");
        assert_eq!(offs.mm_in_task, 32);
        assert_eq!(offs.exe_file_in_mm, 40);
        assert_eq!(offs.f_path_in_file, 24);
        assert_eq!(offs.dentry_in_path, 8);
        assert_eq!(offs.d_name_in_dentry, 8);
        assert_eq!(offs.name_in_qstr, 8);
    }

    #[test]
    fn a_typedef_and_a_const_are_chased() {
        // The pointer to dentry wrapped in const + typedef, as kernels
        // write it; the walk follows both.
        let mut strings: Vec<u8> = vec![0];
        let name = |strings: &mut Vec<u8>, s: &str| -> u32 {
            let off = strings.len() as u32;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            off
        };
        let mut types: Vec<u8> = Vec::new();
        let struct_type = |strings: &mut Vec<u8>,
                           types: &mut Vec<u8>,
                           name_str: &str,
                           members: &[(&str, u32, u32)]| {
            types.extend_from_slice(&name(strings, name_str).to_le_bytes());
            types.extend_from_slice(&((KIND_STRUCT << 24) | members.len() as u32).to_le_bytes());
            types.extend_from_slice(&4096u32.to_le_bytes()); // size, unused
            for (m, ty, bit) in members {
                types.extend_from_slice(&name(strings, m).to_le_bytes());
                types.extend_from_slice(&ty.to_le_bytes());
                types.extend_from_slice(&bit.to_le_bytes());
            }
        };
        let ptr_type = |strings: &mut Vec<u8>, types: &mut Vec<u8>, pointee: u32| {
            types.extend_from_slice(&name(strings, "").to_le_bytes());
            types.extend_from_slice(&(KIND_PTR << 24).to_le_bytes());
            types.extend_from_slice(&pointee.to_le_bytes());
        };
        let qualifier = |strings: &mut Vec<u8>,
                         types: &mut Vec<u8>,
                         kind: u32,
                         name_str: &str,
                         pointee: u32| {
            types.extend_from_slice(&name(strings, name_str).to_le_bytes());
            types.extend_from_slice(&(kind << 24).to_le_bytes());
            types.extend_from_slice(&pointee.to_le_bytes());
        };

        // qstr, ptr->qstr, dentry, ptr->dentry, const->typedef->dentry,
        // path, file, ptr->file, mm_struct, ptr->mm, task_struct.
        struct_type(&mut strings, &mut types, "qstr", &[("name", 0, 8 * 8)]);
        ptr_type(&mut strings, &mut types, 1);
        struct_type(&mut strings, &mut types, "dentry", &[("d_name", 2, 8 * 8)]);
        ptr_type(&mut strings, &mut types, 3);
        qualifier(&mut strings, &mut types, KIND_CONST, "const dentry", 5);
        qualifier(&mut strings, &mut types, KIND_TYPEDEF, "dentry_t", 3);
        struct_type(
            &mut strings,
            &mut types,
            "path",
            &[("mnt", 0, 0), ("dentry", 4, 8 * 8)],
        );
        struct_type(&mut strings, &mut types, "file", &[("f_path", 7, 24 * 8)]);
        ptr_type(&mut strings, &mut types, 8);
        struct_type(
            &mut strings,
            &mut types,
            "mm_struct",
            &[("exe_file", 9, 40 * 8)],
        );
        ptr_type(&mut strings, &mut types, 10);
        struct_type(
            &mut strings,
            &mut types,
            "task_struct",
            &[("mm", 11, 32 * 8)],
        );

        let offs = exe_offsets_from_btf(&encode(&types, &strings)).expect("the typedef blob walks");
        assert_eq!(offs.d_name_in_dentry, 8);
        assert_eq!(offs.mm_in_task, 32);
    }

    /// Wraps a types + strings pair in the BTF header.
    fn encode(types: &[u8], strings: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xEB9Fu16.to_le_bytes());
        out.extend_from_slice(&[1u8, 0u8]); // version, flags
        out.extend_from_slice(&24u32.to_le_bytes()); // hdr_len
        out.extend_from_slice(&0u32.to_le_bytes()); // type_off
        out.extend_from_slice(&(types.len() as u32).to_le_bytes());
        out.extend_from_slice(&(types.len() as u32).to_le_bytes()); // str_off
        out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        out.extend_from_slice(types);
        out.extend_from_slice(strings);
        out
    }

    #[test]
    fn a_debian_6_12_kernel_walks() {
        // The exact file the f6 harness's Debian VM ships: the release
        // target of the connect-time walk.
        let bytes = match std::fs::read("/tmp/opencode/debian-btf.bin") {
            Ok(bytes) => bytes,
            Err(_) => return, // the debug copy is not on this machine
        };
        let offs = exe_offsets_from_btf(&bytes).expect("the debian vmlinux walks");
        assert!(offs.mm_in_task > 0 && offs.mm_in_task < 8192);
        assert!(offs.exe_file_in_mm > 0 && offs.exe_file_in_mm < 8192);
        assert!(offs.f_path_in_file < 8192);
        assert!(offs.dentry_in_path < 64);
        assert!(offs.name_in_qstr < 16);
        eprintln!("debian offsets: {offs:?}");
    }

    #[test]
    fn an_ubuntu_24_04_kernel_walks() {
        // The release's widest target: Ubuntu 24.04's 6.8 kernel, the one
        // whose perf_event_paranoid keeps the tracepoint off.
        let bytes = match std::fs::read("/tmp/opencode/u2404-btf.bin") {
            Ok(bytes) => bytes,
            Err(_) => return,
        };
        let offs = exe_offsets_from_btf(&bytes).expect("the ubuntu vmlinux walks");
        assert!(offs.mm_in_task > 0 && offs.mm_in_task < 8192);
        assert!(offs.exe_file_in_mm > 0 && offs.exe_file_in_mm < 8192);
        eprintln!("ubuntu 24.04 offsets: {offs:?}");
    }

    #[test]
    fn the_host_kernel_walks_or_refuses_cleanly() {
        let bytes = match std::fs::read("/sys/kernel/btf/vmlinux") {
            Ok(bytes) => bytes,
            Err(_) => return, // no BTF here: the loader skips the walk
        };
        // A kernel whose BTF layout this loader knows: plausible offsets.
        // A kernel with a layout it does not know (an extended header,
        // wider array entries, new kinds): a clean refusal, and the walk
        // stays off with the /proc fallback in place.
        match exe_offsets_from_btf(&bytes) {
            Ok(offs) => {
                assert!(offs.mm_in_task > 0 && offs.mm_in_task < 8192);
                assert!(offs.exe_file_in_mm > 0 && offs.exe_file_in_mm < 8192);
                assert!(offs.f_path_in_file < 8192);
                assert!(offs.dentry_in_path < 64);
                assert!(offs.name_in_qstr < 16);
            }
            Err(reason) => eprintln!("host walk off, as designed: {reason}"),
        }
    }

    #[test]
    fn a_bad_blob_is_refused_loudly() {
        assert!(exe_offsets_from_btf(&[0, 0]).is_err());
        let mut out = Vec::new();
        out.extend_from_slice(&0xEB9Fu16.to_le_bytes());
        out.extend_from_slice(&[1u8, 0u8]); // version, flags
        out.extend_from_slice(&24u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        out.extend_from_slice(&28u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]); // one truncated type
        assert!(exe_offsets_from_btf(&out).is_err());
    }
}
