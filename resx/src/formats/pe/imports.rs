use super::constants::IMAGE_DIRECTORY_ENTRY_IMPORT;
use super::types::{read_u16, read_u32, read_u64, ImportDll, ImportEntry, PeFile, MAX_PE_ENTRIES};
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct DelayImportDll {
    pub dll: String,
    pub entries: Vec<ImportEntry>,
    /// At least one address used the other form from the descriptor's RvaBased bit.
    pub mixed_addressing: bool,
}

fn delay_addresses(pe: &PeFile, value: u32, rva_based: bool) -> Vec<(u32, bool)> {
    if value == 0 {
        return Vec::new();
    }
    let rva = Some(value);
    let va = u64::from(value)
        .checked_sub(pe.image_base)
        .and_then(|delta| u32::try_from(delta).ok());
    let ordered = if rva_based { [rva, va] } else { [va, rva] };
    let mut result = Vec::new();
    for (index, candidate) in ordered.into_iter().enumerate() {
        if let Some(candidate) = candidate {
            if !result.iter().any(|(seen, _)| *seen == candidate) {
                result.push((candidate, index != 0));
            }
        }
    }
    result
}

/// Read both standard delay-load address forms. A field using the opposite form
/// is accepted only when its target is file-backed and structurally valid.
pub fn read_delay_imports(pe: &PeFile, raw: &[u8]) -> Vec<DelayImportDll> {
    let (rva, size) = pe.data_dir(13);
    if rva == 0 {
        return Vec::new();
    }
    let Some(directory) = (if size == 0 {
        pe.rva_bytes(raw, rva)
    } else {
        pe.rva_slice(raw, rva, size as usize)
    }) else {
        return Vec::new();
    };
    let width = if pe.arch == 64 { 8 } else { 4 };
    let ordinal_flag = if width == 8 { 1u64 << 63 } else { 1u64 << 31 };
    let mut remaining = MAX_PE_ENTRIES;
    let mut out = Vec::new();
    for descriptor in directory.as_chunks::<32>().0.iter().take(4096) {
        if remaining == 0 || descriptor.iter().all(|&byte| byte == 0) {
            break;
        }
        let attrs = read_u32(descriptor, 0);
        if attrs & !1 != 0 {
            continue;
        }
        let rva_based = attrs & 1 != 0;
        let name = delay_addresses(pe, read_u32(descriptor, 4), rva_based)
            .into_iter()
            .find_map(|(candidate, mixed)| {
                let name = pe.rva_string(raw, candidate)?;
                (name.len() <= 260
                    && !name.is_empty()
                    && name.bytes().all(|byte| byte.is_ascii_graphic()))
                .then_some((name, mixed))
            });
        let Some((dll, name_mixed)) = name else {
            continue;
        };
        let iat = delay_addresses(pe, read_u32(descriptor, 12), rva_based)
            .into_iter()
            .find(|(candidate, _)| pe.rva_slice(raw, *candidate, width).is_some());
        let Some((iat, iat_mixed)) = iat else {
            continue;
        };
        let lookup_value = read_u32(descriptor, 16);
        let lookups = delay_addresses(
            pe,
            if lookup_value == 0 {
                read_u32(descriptor, 12)
            } else {
                lookup_value
            },
            rva_based,
        );
        let mut recovered = None;
        for (lookup, lookup_mixed) in lookups {
            let Some(table) = pe.rva_bytes(raw, lookup) else {
                continue;
            };
            let mut entries = Vec::new();
            let mut mixed = name_mixed || iat_mixed || lookup_mixed;
            let mut terminated = false;
            for (index, slot) in table.chunks_exact(width).take(remaining).enumerate() {
                let value = if width == 8 {
                    read_u64(slot, 0)
                } else {
                    u64::from(read_u32(slot, 0))
                };
                if value == 0 {
                    terminated = true;
                    break;
                }
                let Some(slot_rva) = u32::try_from(index * width)
                    .ok()
                    .and_then(|n| iat.checked_add(n))
                else {
                    break;
                };
                if pe.rva_slice(raw, slot_rva, width).is_none() {
                    break;
                }
                let by_ord = value & ordinal_flag != 0;
                let entry = if by_ord {
                    if value & !(ordinal_flag | 0xffff) != 0 {
                        break;
                    }
                    let ordinal = (value & 0xffff) as u16;
                    ImportEntry {
                        name: format!("#{ordinal}"),
                        ordinal,
                        hint: 0,
                        by_ord,
                        slot_rva,
                    }
                } else {
                    let Ok(value) = u32::try_from(value) else {
                        break;
                    };
                    let hint_name = delay_addresses(pe, value, rva_based).into_iter().find_map(
                        |(candidate, alternate)| {
                            let hint = pe.rva_slice(raw, candidate, 2)?;
                            let name = candidate
                                .checked_add(2)
                                .and_then(|at| pe.rva_string(raw, at))?;
                            (name.len() <= 4096
                                && !name.is_empty()
                                && name.bytes().all(|byte| byte.is_ascii_graphic()))
                            .then_some((read_u16(hint, 0), name, alternate))
                        },
                    );
                    let Some((hint, name, alternate)) = hint_name else {
                        break;
                    };
                    mixed |= alternate;
                    ImportEntry {
                        name,
                        ordinal: 0,
                        hint,
                        by_ord,
                        slot_rva,
                    }
                };
                entries.push(entry);
            }
            if terminated && !entries.is_empty() {
                recovered = Some((entries, mixed));
                break;
            }
        }
        if let Some((entries, mixed_addressing)) = recovered {
            remaining -= entries.len();
            out.push(DelayImportDll {
                dll,
                entries,
                mixed_addressing,
            });
        }
    }
    out
}

pub fn read_imports(pe: &PeFile, raw: &[u8]) -> Vec<ImportDll> {
    let (rva, size) = pe.data_dir(IMAGE_DIRECTORY_ENTRY_IMPORT);
    let Some(directory) = (if size == 0 {
        pe.rva_bytes(raw, rva)
    } else {
        pe.rva_slice(raw, rva, size as usize)
    })
    .filter(|_| rva != 0) else {
        return Vec::new();
    };
    let width = if pe.arch == 64 { 8usize } else { 4usize };
    let ordinal_flag = if width == 8 { 1u64 << 63 } else { 1u64 << 31 };
    let mut remaining = MAX_PE_ENTRIES;
    let mut string_budget = 4 * 1024 * 1024usize;
    let mut dlls = Vec::new();
    for descriptor in directory.as_chunks::<20>().0.iter().take(4096) {
        if remaining == 0 || string_budget == 0 {
            break;
        }
        if descriptor.iter().all(|byte| *byte == 0) {
            break;
        }
        let ilt = read_u32(descriptor, 0);
        let name_rva = read_u32(descriptor, 12);
        let iat = read_u32(descriptor, 16);
        if iat == 0 {
            continue;
        }
        let Some(name) = pe.rva_string(raw, name_rva).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(budget) = string_budget.checked_sub(name.len()) else {
            break;
        };
        string_budget = budget;
        let Some(thunks) = pe.rva_bytes(raw, if ilt != 0 { ilt } else { iat }) else {
            continue;
        };
        let mut entries = Vec::new();
        for (index, bytes) in thunks.chunks_exact(width).take(remaining).enumerate() {
            let value = if width == 8 {
                read_u64(bytes, 0)
            } else {
                u64::from(read_u32(bytes, 0))
            };
            if value == 0 {
                break;
            }
            remaining -= 1;
            let Some(slot_rva) = u32::try_from(index * width)
                .ok()
                .and_then(|delta| iat.checked_add(delta))
            else {
                break;
            };
            if pe.rva_slice(raw, slot_rva, width).is_none() {
                break;
            }
            let by_ord = value & ordinal_flag != 0;
            let (entry_name, ordinal, hint) = if by_ord {
                let ordinal = (value & 0xffff) as u16;
                (format!("#{ordinal}"), ordinal, 0)
            } else {
                let Some(hint_rva) = u32::try_from(value).ok() else {
                    break;
                };
                let Some(hint_bytes) = pe.rva_slice(raw, hint_rva, 2) else {
                    break;
                };
                let Some(entry_name) = hint_rva
                    .checked_add(2)
                    .and_then(|rva| pe.rva_string(raw, rva))
                    .filter(|s| !s.is_empty())
                else {
                    break;
                };
                (entry_name, 0, read_u16(hint_bytes, 0))
            };
            let Some(budget) = string_budget.checked_sub(entry_name.len()) else {
                string_budget = 0;
                break;
            };
            string_budget = budget;
            entries.push(ImportEntry {
                name: entry_name,
                ordinal,
                hint,
                by_ord,
                slot_rva,
            });
        }
        dlls.push(ImportDll { dll: name, entries });
    }
    dlls
}

pub fn resolve_iat_slot(pe: &PeFile, raw: &[u8], slot_rva: u32) -> Option<(String, String)> {
    for dll in read_imports(pe, raw) {
        if let Some(entry) = dll
            .entries
            .into_iter()
            .find(|entry| entry.slot_rva == slot_rva)
        {
            return Some((dll.dll, entry.name));
        }
    }
    read_delay_imports(pe, raw).into_iter().find_map(|dll| {
        dll.entries
            .into_iter()
            .find(|entry| entry.slot_rva == slot_rva)
            .map(|entry| (dll.dll, entry.name))
    })
}

pub fn import_slot_map_by_rva(pe: &PeFile, raw: &[u8]) -> HashMap<u32, (String, String)> {
    let mut slots = HashMap::new();
    for dll in read_imports(pe, raw) {
        for entry in dll.entries {
            slots.insert(entry.slot_rva, (dll.dll.clone(), entry.name));
        }
    }
    for dll in read_delay_imports(pe, raw) {
        for entry in dll.entries {
            slots
                .entry(entry.slot_rva)
                .or_insert((dll.dll.clone(), entry.name));
        }
    }
    slots
}

pub fn import_slot_map_by_va(pe: &PeFile, raw: &[u8]) -> HashMap<u64, (String, String)> {
    let mut slots = HashMap::new();
    for dll in read_imports(pe, raw) {
        let name = dll
            .dll
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&dll.dll)
            .to_ascii_lowercase();
        let name = name.strip_suffix(".dll").unwrap_or(&name);
        for entry in dll.entries {
            if let Some(va) = pe.image_base.checked_add(u64::from(entry.slot_rva)) {
                slots.insert(va, (name.to_owned(), entry.name));
            }
        }
    }
    for dll in read_delay_imports(pe, raw) {
        let lower = dll
            .dll
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&dll.dll)
            .to_ascii_lowercase();
        let name = lower.strip_suffix(".dll").unwrap_or(&lower);
        for entry in dll.entries {
            if let Some(va) = pe.image_base.checked_add(u64::from(entry.slot_rva)) {
                slots.entry(va).or_insert((name.to_owned(), entry.name));
            }
        }
    }
    slots
}

pub fn find_iat_slots_by_name(
    pe: &PeFile,
    raw: &[u8],
    target_name: &str,
) -> Vec<(u32, String, String)> {
    let mut out = Vec::new();
    for dll in read_imports(pe, raw) {
        for entry in dll.entries {
            if entry.name.eq_ignore_ascii_case(target_name.trim()) {
                out.push((entry.slot_rva, dll.dll.clone(), entry.name));
            }
        }
    }
    for dll in read_delay_imports(pe, raw) {
        for entry in dll.entries {
            if entry.name.eq_ignore_ascii_case(target_name.trim()) {
                out.push((entry.slot_rva, dll.dll.clone(), entry.name));
            }
        }
    }
    out
}
