use std::io::Write;

use crate::core::color::Colors;
use crate::core::config::Config;
use crate::core::json::versioned_items;
use crate::core::output::print_iat;
use crate::core::search::find_dll_path;
use crate::formats::pe::{parse_pe, read_delay_imports, read_imports};

pub fn run(dll_arg: &str, cfg: &Config, w: &mut dyn Write, c: &Colors) -> Result<(), String> {
    let dll_path = find_dll_path(dll_arg, cfg)?;
    let dll_name = dll_path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let raw = crate::core::input::read_image(&dll_path).map_err(|e| format!("read file: {}", e))?;
    let pe = parse_pe(&raw).map_err(|e| e.0)?;
    let imps = read_imports(&pe, &raw);
    let delays = read_delay_imports(&pe, &raw);

    if cfg.json {
        use serde_json::json;
        let j: Vec<_> = imps
            .iter()
            .map(|d| {
                json!({
                    "dll":     d.dll,
                    "imports": d.entries.iter().map(|e| json!({
                    "name":    e.name,
                    "ordinal": e.ordinal,
                    "hint":    e.hint,
                    "by_ord":  e.by_ord,
                    "slot_rva": format!("0x{:08X}", e.slot_rva),
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        let mut report = versioned_items("imports", j);
        if !delays.is_empty() {
            report["delay_imports"] = json!(delays
                .iter()
                .map(|d| json!({
                    "dll": d.dll,
                    "mixed_addressing": d.mixed_addressing,
                    "imports": d.entries.iter().map(|e| json!({
                        "name": e.name,
                        "ordinal": e.ordinal,
                        "hint": e.hint,
                        "by_ord": e.by_ord,
                        "slot_rva": format!("0x{:08X}", e.slot_rva),
                    })).collect::<Vec<_>>()
                }))
                .collect::<Vec<_>>());
        }
        let out = serde_json::to_string_pretty(&report).unwrap_or_default();
        writeln!(w, "{}", out).ok();
    } else {
        print_iat(w, &imps, &dll_name, c);
        if !delays.is_empty() {
            writeln!(w, "\nDelay-loaded imports:").ok();
            for dll in &delays {
                writeln!(
                    w,
                    "  {}{}",
                    dll.dll,
                    if dll.mixed_addressing {
                        " (mixed VA/RVA fields)"
                    } else {
                        ""
                    }
                )
                .ok();
                for entry in &dll.entries {
                    writeln!(w, "    {} @ IAT RVA 0x{:08X}", entry.name, entry.slot_rva).ok();
                }
            }
        }
    }
    Ok(())
}
