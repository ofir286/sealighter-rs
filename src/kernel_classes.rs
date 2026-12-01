//! Which events of a shared kernel GUID belong to which `kernel_traces` class.
//!
//! The NT Kernel Logger delivers events by *group GUID*, and several classes enable events
//! of the same group (`file_io`, `file_init_io`, `vamap` and `disk_file_io` all produce
//! `FileIo` events, `process` and `process_counter` produce `Process` events, ...). ferrisetw
//! routes a record to every provider whose GUID matches, so without a second check an event
//! is handed to every configured class of its group and written once per `trace_name`.
//!
//! [`plan_opcode_filters`] gives each configured trace an [`OpcodeFilter`] built from the
//! documented event types (opcodes) each class enables (`EVENT_TRACE_PROPERTIES.EnableFlags`
//! in the Windows SDK documentation). An event reaches a trace only if the opcode belongs to
//! the trace's class. Opcodes that no configured class of the group claims (undocumented
//! event types) go to the first configured trace of the group, so they are neither lost nor
//! repeated. Classes alone on their GUID have no table and receive every event.

/// Set of event opcodes (`0..=255`).
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct OpcodeSet([u64; 4]);

impl OpcodeSet {
    fn insert(&mut self, opcode: u8) {
        self.0[usize::from(opcode >> 6)] |= 1u64 << (opcode & 63);
    }

    fn contains(&self, opcode: u8) -> bool {
        self.0[usize::from(opcode >> 6)] & (1u64 << (opcode & 63)) != 0
    }

    fn union_with(&mut self, other: &OpcodeSet) {
        for (a, b) in self.0.iter_mut().zip(other.0) {
            *a |= b;
        }
    }

    fn from_slice(opcodes: &[u8]) -> OpcodeSet {
        let mut set = OpcodeSet::default();
        for &o in opcodes {
            set.insert(o);
        }
        set
    }
}

/// Decides whether an event of a kernel trace's GUID belongs to that trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpcodeFilter {
    /// Opcodes enabled by this trace's class.
    own: OpcodeSet,
    /// Opcodes enabled by any configured class of the same GUID.
    claimed_in_group: OpcodeSet,
    /// This is the first configured trace of its GUID (receives unclaimed opcodes).
    first_in_group: bool,
}

impl OpcodeFilter {
    /// `true` if an event with `opcode` is to be written for this trace.
    pub fn accepts(&self, opcode: u8) -> bool {
        self.own.contains(opcode)
            || (self.first_in_group && !self.claimed_in_group.contains(opcode))
    }
}

/// `(GUID group, opcodes)` of a class that shares its GUID with other classes. `None` for
/// classes alone on their GUID (they need no filter) and for unknown names.
fn class_events(provider_name: &str) -> Option<(&'static str, &'static [u8])> {
    Some(match provider_name {
        // FileIo {90cbdc39-4a3e-11d1-84f4-0000f80464e3}
        // FileIo_Name: Name, FileCreate, FileDelete, FileRundown
        "disk_file_io" => ("FileIo", &[0, 32, 35, 36]),
        // FileIo_OpEnd
        "file_io" => ("FileIo", &[76]),
        // FileIo_Create, SimpleOp (cleanup, close, flush), ReadWrite, Info, DirEnum
        "file_init_io" => (
            "FileIo",
            &[64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 77],
        ),
        // MapFile, UnMapFile, MapFileDCStart, MapFileDCEnd
        "vamap" | "vamap_provider" => ("FileIo", &[37, 38, 39, 40]),
        // Process {3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c}: start, end, DCStart, DCEnd, defunct
        "process" => ("Process", &[1, 2, 3, 4, 39]),
        // PerfCtr, PerfCtrRundown
        "process_counter" => ("Process", &[32, 33]),
        // Thread {3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c}
        "thread" => ("Thread", &[1, 2, 3, 4]),
        // ReadyThread
        "thread_dispatch" => ("Thread", &[50]),
        // CSwitch
        "context_switch" => ("Thread", &[36]),
        // DiskIo {3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c}: read, write, flush
        "disk_io" => ("DiskIo", &[10, 11, 14]),
        // read init, write init, flush init, redirected init
        "disk_init_io" | "disk_io_init" => ("DiskIo", &[12, 13, 15, 16]),
        // driver major function call/return, completion routine, complete request/return
        "driver" => ("DiskIo", &[34, 35, 37, 52, 53]),
        // PageFault_V2 {3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c}: TF, DZF, COW, GPF, HPF, AV
        "memory_page_fault" => ("PageFault", &[10, 11, 12, 13, 14, 15]),
        // HardFault
        "memory_hard_fault" => ("PageFault", &[32]),
        // VirtualAlloc, VirtualFree
        "virtual_alloc" => ("PageFault", &[98, 99]),
        // PerfInfo {ce1dbfb4-137e-4da6-87b0-3f59aa102cbc}: SysCallEnter, SysCallExit
        "system_call" => ("PerfInfo", &[51, 52]),
        // SampledProfile
        "profile" => ("PerfInfo", &[46]),
        // ISR
        "interrupt" => ("PerfInfo", &[67]),
        // threaded DPC, DPC, timer DPC
        "dpc" => ("PerfInfo", &[66, 68, 69]),
        _ => return None,
    })
}

/// One filter per entry of `provider_names` (the `kernel_traces[].provider_name` values in
/// config order); `None` for a class that needs no filtering (alone on its GUID).
pub fn plan_opcode_filters<'a>(
    provider_names: impl IntoIterator<Item = &'a str>,
) -> Vec<Option<OpcodeFilter>> {
    let classes: Vec<Option<(&'static str, OpcodeSet)>> = provider_names
        .into_iter()
        .map(|name| class_events(name).map(|(group, ops)| (group, OpcodeSet::from_slice(ops))))
        .collect();

    classes
        .iter()
        .enumerate()
        .map(|(i, class)| {
            let (group, own) = class.as_ref()?;
            let mut claimed_in_group = OpcodeSet::default();
            let mut first_in_group = true;
            for (j, other) in classes.iter().enumerate() {
                if let Some((other_group, other_ops)) = other {
                    if other_group == group {
                        claimed_in_group.union_with(other_ops);
                        if j < i {
                            first_in_group = false;
                        }
                    }
                }
            }
            Some(OpcodeFilter {
                own: *own,
                claimed_in_group,
                first_in_group,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(names: &[&str]) -> Vec<Option<OpcodeFilter>> {
        plan_opcode_filters(names.iter().copied())
    }

    /// How many of the configured traces receive an event with `opcode`.
    fn receivers(filters: &[Option<OpcodeFilter>], opcode: u8) -> usize {
        filters
            .iter()
            .filter(|f| f.as_ref().is_none_or(|f| f.accepts(opcode)))
            .count()
    }

    #[test]
    fn each_file_io_event_goes_to_exactly_one_of_the_four_classes() {
        let filters = plan(&["file_io", "file_init_io", "vamap", "disk_file_io"]);
        // Documented FileIo opcodes: every one has exactly one owner.
        for opcode in [0u8, 32, 35, 36, 37, 38, 39, 40].into_iter().chain(64..=77) {
            assert_eq!(receivers(&filters, opcode), 1, "opcode {opcode}");
        }
        // Undocumented opcodes (seen on Server 2022: 79, 84, 86) are not repeated either.
        for opcode in [79u8, 84, 86, 200] {
            assert_eq!(receivers(&filters, opcode), 1, "opcode {opcode}");
        }
        assert!(filters[0].unwrap().accepts(76)); // file_io: OpEnd
        assert!(!filters[0].unwrap().accepts(64));
        assert!(filters[1].unwrap().accepts(64)); // file_init_io: Create
        assert!(!filters[1].unwrap().accepts(76));
        assert!(filters[2].unwrap().accepts(37)); // vamap: MapFile
        assert!(filters[3].unwrap().accepts(32)); // disk_file_io: FileCreate name
    }

    #[test]
    fn unclaimed_opcodes_go_to_the_first_configured_trace_of_the_group() {
        let filters = plan(&["file_init_io", "file_io"]);
        assert!(filters[0].unwrap().accepts(84));
        assert!(!filters[1].unwrap().accepts(84));
        let filters = plan(&["file_io", "file_init_io"]);
        assert!(filters[0].unwrap().accepts(84));
        assert!(!filters[1].unwrap().accepts(84));
    }

    #[test]
    fn a_single_class_receives_every_event_of_its_group() {
        let filters = plan(&["process"]);
        for opcode in 0..=255u8 {
            assert!(filters[0].unwrap().accepts(opcode), "opcode {opcode}");
        }
    }

    #[test]
    fn the_same_class_twice_delivers_to_both_traces() {
        let filters = plan(&["file_io", "file_io"]);
        assert_eq!(receivers(&filters, 76), 2);
        // Unclaimed opcodes still go to one trace only.
        assert_eq!(receivers(&filters, 84), 1);
    }

    #[test]
    fn groups_do_not_interfere() {
        let filters = plan(&["process", "file_io", "process_counter", "registry"]);
        assert!(filters[0].unwrap().accepts(1));
        assert!(!filters[0].unwrap().accepts(32));
        assert!(filters[2].unwrap().accepts(32));
        assert!(!filters[2].unwrap().accepts(1));
        // `registry` is alone on its GUID: no filter, every event.
        assert!(filters[3].is_none());
        // file_io has the FileIo group to itself here: it also takes unclaimed opcodes.
        assert!(filters[1].unwrap().accepts(64));
    }

    #[test]
    fn page_fault_and_perf_info_classes_split_their_events() {
        let filters = plan(&["memory_page_fault", "memory_hard_fault", "virtual_alloc"]);
        for opcode in [10u8, 14, 15, 32, 98, 99] {
            assert_eq!(receivers(&filters, opcode), 1, "opcode {opcode}");
        }
        let filters = plan(&["system_call", "profile", "interrupt", "dpc"]);
        for opcode in [46u8, 51, 52, 66, 67, 68, 69] {
            assert_eq!(receivers(&filters, opcode), 1, "opcode {opcode}");
        }
        let filters = plan(&["thread", "thread_dispatch", "context_switch"]);
        for opcode in [1u8, 2, 3, 4, 36, 50] {
            assert_eq!(receivers(&filters, opcode), 1, "opcode {opcode}");
        }
        let filters = plan(&["disk_io", "disk_init_io", "driver"]);
        for opcode in [10u8, 11, 12, 13, 14, 15, 34, 35, 37, 52, 53] {
            assert_eq!(receivers(&filters, opcode), 1, "opcode {opcode}");
        }
    }

    #[test]
    fn unknown_names_and_aliases() {
        assert_eq!(plan(&["no_such_class"]), vec![None]);
        let filters = plan(&["disk_init_io", "disk_io_init"]);
        assert_eq!(receivers(&filters, 12), 2);
        let filters = plan(&["vamap", "vamap_provider"]);
        assert_eq!(receivers(&filters, 37), 2);
    }

    /// Classes in one group here must share a GUID in ferrisetw, and a class with a table must
    /// be the only reason to filter: every other kernel name must be alone on its GUID.
    #[cfg(windows)]
    #[test]
    fn groups_match_the_ferrisetw_guids() {
        use std::collections::HashMap;
        let mut by_guid: HashMap<u128, Vec<&str>> = HashMap::new();
        for name in crate::provider_names::KERNEL_PROVIDER_NAMES {
            let kp = crate::controller::kernel_provider_flags(name).expect("listed name");
            by_guid.entry(kp.guid.to_u128()).or_default().push(name);
        }
        for names in by_guid.values() {
            let groups: Vec<Option<&str>> = names
                .iter()
                .map(|n| class_events(n).map(|(g, _)| g))
                .collect();
            if names.len() > 1 {
                assert!(
                    groups.iter().all(|g| g.is_some() && *g == groups[0]),
                    "classes sharing a GUID need one group and a table: {names:?} -> {groups:?}"
                );
            } else {
                assert_eq!(groups[0], None, "{names:?} is alone on its GUID");
            }
        }
    }
}
