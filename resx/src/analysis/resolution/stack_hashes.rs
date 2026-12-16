//! Recover table-backed API hashes initialized on the stack and called through
//! a parallel pointer field. Field spacing is inferred from multiple entries.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{Instruction, Mnemonic, OpKind, Register};

use super::{
    hashes, image,
    machine::{Context, Facts, Via},
    ResolutionReport, ResolvedApi,
};

#[derive(Clone, Copy)]
struct Store {
    offset: i64,
    site: u32,
    value: u64,
}
#[derive(Clone, Copy)]
struct Call {
    offset: i64,
    site: u32,
}

fn stack_offset(insn: &Instruction, rsp: i64) -> Option<i64> {
    (insn.memory_base() == Register::RSP && insn.memory_index() == Register::None)
        .then(|| rsp.checked_add(insn.memory_displacement64() as i64))
        .flatten()
}

fn paired_fields(
    stores: &[Store],
    calls: &[Call],
    walker_sites: &[u32],
    known: &std::collections::HashMap<u64, String>,
) -> Vec<(Store, Call)> {
    let mut pairs: BTreeMap<i64, Vec<(Store, Call)>> = BTreeMap::new();
    for store in stores
        .iter()
        .copied()
        .filter(|s| known.contains_key(&s.value))
    {
        for call in calls.iter().copied().filter(|c| c.site > store.site) {
            let delta = call.offset - store.offset;
            if !(4..=64).contains(&delta)
                || !walker_sites
                    .iter()
                    .any(|site| store.site < *site && *site < call.site)
            {
                continue;
            }
            pairs.entry(delta).or_default().push((store, call));
        }
    }
    let mut ranked: Vec<_> = pairs
        .into_values()
        .filter_map(|pairs| {
            let distinct: BTreeSet<_> = pairs.iter().map(|(store, _)| store.value).collect();
            (distinct.len() >= 2).then_some((distinct.len(), pairs))
        })
        .collect();
    ranked.sort_by_key(|(count, _)| std::cmp::Reverse(*count));
    let Some((best_count, best)) = ranked.first() else {
        return Vec::new();
    };
    if ranked.get(1).is_some_and(|(count, _)| count == best_count) {
        return Vec::new();
    }
    best.clone()
}

pub(super) fn recover(
    functions: &[image::Function],
    facts: &[Facts],
    ctx: &Context<'_>,
    out: &mut ResolutionReport,
) {
    if ctx.pe.arch != 64 {
        return;
    }
    let mut names: Option<Vec<&str>> = None;
    for (function, fact) in functions.iter().zip(facts) {
        let walker_sites: Vec<u32> = fact
            .resolutions
            .iter()
            .filter_map(|res| matches!(res.via, Via::ExportWalk(_)).then_some(res.site))
            .collect();
        if walker_sites.is_empty() {
            continue;
        }
        let mut rsp = 0i64;
        let mut stores = Vec::new();
        let mut calls = Vec::new();
        for insn in image::decode(ctx.pe, ctx.raw, function) {
            let site = insn.ip().wrapping_sub(ctx.pe.image_base) as u32;
            match insn.mnemonic() {
                Mnemonic::Push => rsp = rsp.saturating_sub(8),
                Mnemonic::Pop => rsp = rsp.saturating_add(8),
                _ => {}
            }
            if insn.op0_kind() == OpKind::Register
                && insn.op0_register() == Register::RSP
                && insn.op_count() == 2
            {
                let amount = match insn.op1_kind() {
                    OpKind::Immediate8
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32
                    | OpKind::Immediate32to64 => insn.immediate(1) as i64,
                    _ => 0,
                };
                if amount <= 1_048_576 {
                    match insn.mnemonic() {
                        Mnemonic::Sub => rsp = rsp.saturating_sub(amount),
                        Mnemonic::Add => rsp = rsp.saturating_add(amount),
                        _ => {}
                    }
                }
            }
            if insn.op0_kind() != OpKind::Memory {
                continue;
            }
            let Some(offset) = stack_offset(&insn, rsp) else {
                continue;
            };
            if insn.mnemonic() == Mnemonic::Mov
                && insn.memory_size().size() == 4
                && insn.op1_kind() == OpKind::Immediate32
            {
                stores.push(Store {
                    offset,
                    site,
                    value: u64::from(insn.immediate32()),
                });
            } else if insn.mnemonic() == Mnemonic::Call && insn.memory_size().size() == 8 {
                calls.push(Call { offset, site });
            }
        }
        if stores.len() < 2 || calls.len() < 2 {
            continue;
        }
        let dictionary = ctx.exports.dictionary();
        let names = names.get_or_insert_with(|| {
            let mut names: Vec<&str> = dictionary.apis.keys().map(String::as_str).collect();
            names.sort_unstable();
            names
        });
        if names.is_empty() {
            continue;
        }
        let values: Vec<u64> = stores.iter().map(|store| store.value).collect();
        let Some(inversion) = hashes::invert(&values, &hashes::Hints::default(), names) else {
            continue;
        };
        if inversion.names.len() < 2 {
            continue;
        }
        let best = paired_fields(&stores, &calls, &walker_sites, &inversion.names);
        let mut used_calls = BTreeSet::new();
        for (store, call) in &best {
            if !used_calls.insert(call.site) || out.targets.contains_key(&call.site) {
                continue;
            }
            let Some(api) = inversion.names.get(&store.value) else {
                continue;
            };
            let module = dictionary.module_of(api).map(str::to_owned);
            let index = out.resolved.len();
            out.targets.insert(call.site, index);
            out.resolved.push(ResolvedApi {
                site: store.site,
                function: function.rva,
                method: "stack hash table and export-table walk".to_owned(),
                module,
                module_source: "inferred from export name".to_owned(),
                api: Some(api.clone()),
                api_source: format!("{} hash 0x{:X}", inversion.algorithm, store.value),
                call_sites: vec![call.site],
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inferred_field_spacing_requires_two_names_and_resolver_order() {
        let stores = [
            Store {
                offset: -0x80,
                site: 0x10,
                value: 0xA1,
            },
            Store {
                offset: -0x50,
                site: 0x20,
                value: 0xB2,
            },
        ];
        let calls = [
            Call {
                offset: -0x68,
                site: 0x40,
            },
            Call {
                offset: -0x38,
                site: 0x60,
            },
        ];
        let known = [
            (0xA1, "VirtualAlloc".to_owned()),
            (0xB2, "VirtualFree".to_owned()),
        ]
        .into_iter()
        .collect();
        let found = paired_fields(&stores, &calls, &[0x30, 0x50], &known);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].1.offset - found[0].0.offset, 0x18);
        assert!(paired_fields(&stores, &calls, &[], &known).is_empty());
        let one = [(0xA1, "VirtualAlloc".to_owned())].into_iter().collect();
        assert!(paired_fields(&stores, &calls, &[0x30, 0x50], &one).is_empty());
    }
}
