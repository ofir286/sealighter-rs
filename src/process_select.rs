//! Resolve `session_properties.symbol_resolve_process` (a process image name) to one PID.
//!
//! The matching and selection logic is pure ([`select_process`]) so it is covered by unit
//! tests; only the Toolhelp enumeration and the terminal picker are Windows-specific.

use std::fmt;

/// One running process as seen in a Toolhelp snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessCandidate {
    pub pid: u32,
    pub parent_pid: u32,
    /// Executable file name only (no directory), e.g. `lsass.exe`.
    pub image_name: String,
}

/// Why a process name could not be turned into a PID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessSelectError {
    /// No running process has the configured name.
    NotFound { name: String },
    /// Several processes match and there is no terminal to ask on.
    NonInteractive { name: String, pids: Vec<u32> },
    /// The user declined to pick one of several matching processes.
    Cancelled { name: String },
    /// The picker or the process enumeration itself failed.
    Failed { name: String, reason: String },
}

impl fmt::Display for ProcessSelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { name } => write!(
                f,
                "no running process named '{name}' found for symbol_resolve_process"
            ),
            Self::NonInteractive { name, pids } => {
                let list = pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                write!(
                    f,
                    "{} running processes are named '{name}' (PIDs: {list}) and no interactive \
                     terminal is available to pick one; set symbol_resolve_pid to the intended PID \
                     instead of symbol_resolve_process",
                    pids.len()
                )
            }
            Self::Cancelled { name } => write!(
                f,
                "no process was selected for symbol_resolve_process '{name}'; \
                 set symbol_resolve_pid to skip the prompt"
            ),
            Self::Failed { name, reason } => write!(
                f,
                "could not resolve symbol_resolve_process '{name}': {reason}"
            ),
        }
    }
}

impl std::error::Error for ProcessSelectError {}

/// Asks which of several candidates is the target.
pub trait Chooser {
    /// Return the index into `candidates` of the chosen process, or `None` to cancel.
    fn choose(
        &mut self,
        name: &str,
        candidates: &[ProcessCandidate],
    ) -> Result<Option<usize>, String>;
}

/// Lower-case `name` and drop a trailing `.exe`, so `LSASS`, `lsass` and `lsass.exe` compare equal.
fn normalize_name(name: &str) -> String {
    let lower = name.trim().to_lowercase();
    match lower.strip_suffix(".exe") {
        Some(stem) => stem.to_string(),
        None => lower,
    }
}

/// Whether the configured name denotes the executable `image_name`: a case-insensitive
/// comparison of the whole file name, with or without `.exe`. No substring matching.
pub fn name_matches(configured: &str, image_name: &str) -> bool {
    let wanted = normalize_name(configured);
    !wanted.is_empty() && wanted == normalize_name(image_name)
}

/// Pick the PID for `name` out of `processes`.
///
/// Zero matches is [`ProcessSelectError::NotFound`]; one match is returned as is; several
/// are sorted by PID and put to `chooser`, unless `interactive` is false, which is
/// [`ProcessSelectError::NonInteractive`] (the chooser is never called).
pub fn select_process(
    name: &str,
    processes: &[ProcessCandidate],
    interactive: bool,
    chooser: &mut dyn Chooser,
) -> Result<ProcessCandidate, ProcessSelectError> {
    let mut matches: Vec<ProcessCandidate> = processes
        .iter()
        .filter(|p| name_matches(name, &p.image_name))
        .cloned()
        .collect();
    matches.sort_by_key(|p| p.pid);

    match matches.len() {
        0 => Err(ProcessSelectError::NotFound {
            name: name.to_string(),
        }),
        1 => Ok(matches.remove(0)),
        _ if !interactive => Err(ProcessSelectError::NonInteractive {
            name: name.to_string(),
            pids: matches.iter().map(|p| p.pid).collect(),
        }),
        count => match chooser.choose(name, &matches) {
            Ok(Some(index)) if index < count => Ok(matches.swap_remove(index)),
            Ok(Some(index)) => Err(ProcessSelectError::Failed {
                name: name.to_string(),
                reason: format!("picker returned index {index} for {count} candidates"),
            }),
            Ok(None) => Err(ProcessSelectError::Cancelled {
                name: name.to_string(),
            }),
            Err(reason) => Err(ProcessSelectError::Failed {
                name: name.to_string(),
                reason,
            }),
        },
    }
}

/// One picker line: PID, parent PID, start time and the full image path when known.
pub fn format_candidate(
    candidate: &ProcessCandidate,
    image_path: Option<&str>,
    started: Option<&str>,
) -> String {
    format!(
        "PID {:>6}  PPID {:>6}  started {}  {}",
        candidate.pid,
        candidate.parent_pid,
        started.unwrap_or("unknown"),
        image_path.unwrap_or(&candidate.image_name)
    )
}

/// Render a Windows FILETIME (100 ns ticks since 1601-01-01 UTC) as `YYYY-MM-DD HH:MM:SS UTC`.
pub fn format_filetime_utc(filetime: u64) -> Option<String> {
    const UNIX_EPOCH_AS_FILETIME: u64 = 116_444_736_000_000_000;
    let unix_seconds = filetime.checked_sub(UNIX_EPOCH_AS_FILETIME)? / 10_000_000;
    let dt = time::OffsetDateTime::from_unix_timestamp(i64::try_from(unix_seconds).ok()?).ok()?;
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    ))
}

/// Enumerate running processes with a Toolhelp snapshot.
#[cfg(windows)]
fn list_running_processes() -> Result<Vec<ProcessCandidate>, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut processes = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
            .map_err(|e| format!("CreateToolhelp32Snapshot failed: {e}"))?;
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut has_entry = Process32FirstW(snapshot, &mut entry).is_ok();
        while has_entry {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            processes.push(ProcessCandidate {
                pid: entry.th32ProcessID,
                parent_pid: entry.th32ParentProcessID,
                image_name: String::from_utf16_lossy(&entry.szExeFile[..len]),
            });
            has_entry = Process32NextW(snapshot, &mut entry).is_ok();
        }
        let _ = CloseHandle(snapshot);
    }
    Ok(processes)
}

/// Process creation time, when the process can be opened with limited query rights.
#[cfg(windows)]
fn process_start_time(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let result = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user);
        let _ = CloseHandle(handle);
        result.ok()?;
        let ticks = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        format_filetime_utc(ticks)
    }
}

/// [`Chooser`] backed by a `dialoguer` list on the console. The highlighted default is an
/// explicit "cancel" entry, so pressing Enter without moving never picks a process.
#[cfg(windows)]
struct TerminalChooser {
    theme: dialoguer::theme::ColorfulTheme,
}

#[cfg(windows)]
impl Chooser for TerminalChooser {
    fn choose(
        &mut self,
        name: &str,
        candidates: &[ProcessCandidate],
    ) -> Result<Option<usize>, String> {
        let mut items = vec!["Cancel (do not pick a process)".to_string()];
        items.extend(candidates.iter().map(|candidate| {
            let path = crate::filters::lookup_process_name(u64::from(candidate.pid));
            let started = process_start_time(candidate.pid);
            format_candidate(candidate, path.as_deref(), started.as_deref())
        }));
        let picked = dialoguer::Select::with_theme(&self.theme)
            .with_prompt(format!(
                "{} processes named '{name}' are running; pick the symbol resolution target",
                candidates.len()
            ))
            .items(&items)
            .default(0)
            .interact_opt()
            .map_err(|e| e.to_string())?;
        Ok(match picked {
            None | Some(0) => None,
            Some(index) => Some(index - 1),
        })
    }
}

/// Resolve `name` to a PID among the running processes, asking on the console when
/// several match and stdin and stderr are both terminals.
#[cfg(windows)]
pub fn resolve_pid_by_name(name: &str) -> Result<u32, ProcessSelectError> {
    use std::io::IsTerminal;

    let processes = list_running_processes().map_err(|reason| ProcessSelectError::Failed {
        name: name.to_string(),
        reason,
    })?;
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    let mut chooser = TerminalChooser {
        theme: crate::prompt_theme::prompt_theme(),
    };
    select_process(name, &processes, interactive, &mut chooser).map(|p| p.pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, parent_pid: u32, image_name: &str) -> ProcessCandidate {
        ProcessCandidate {
            pid,
            parent_pid,
            image_name: image_name.to_string(),
        }
    }

    /// Chooser that returns a scripted answer and records what it was shown.
    struct Scripted {
        answer: Result<Option<usize>, String>,
        shown: Vec<Vec<u32>>,
    }

    impl Scripted {
        fn new(answer: Result<Option<usize>, String>) -> Self {
            Self {
                answer,
                shown: Vec::new(),
            }
        }
    }

    impl Chooser for Scripted {
        fn choose(
            &mut self,
            _name: &str,
            candidates: &[ProcessCandidate],
        ) -> Result<Option<usize>, String> {
            self.shown.push(candidates.iter().map(|c| c.pid).collect());
            self.answer.clone()
        }
    }

    fn system() -> Vec<ProcessCandidate> {
        vec![
            proc(4, 0, "System"),
            proc(820, 700, "lsass.exe"),
            proc(900, 700, "svchost.exe"),
            proc(1200, 700, "notepad.exe"),
            proc(400, 700, "notepad.exe"),
            proc(5000, 1200, "mynotepad.exe"),
        ]
    }

    #[test]
    fn not_found_names_the_process() {
        let mut chooser = Scripted::new(Ok(Some(0)));
        let err = select_process("calc.exe", &system(), true, &mut chooser).unwrap_err();
        assert_eq!(
            err.to_string(),
            "no running process named 'calc.exe' found for symbol_resolve_process"
        );
        assert!(chooser.shown.is_empty());
    }

    #[test]
    fn single_match_is_used_without_asking() {
        let mut chooser = Scripted::new(Ok(None));
        let picked = select_process("lsass.exe", &system(), true, &mut chooser).unwrap();
        assert_eq!(picked.pid, 820);
        assert!(chooser.shown.is_empty());
    }

    #[test]
    fn single_match_does_not_need_a_terminal() {
        let mut chooser = Scripted::new(Ok(None));
        let picked = select_process("lsass.exe", &system(), false, &mut chooser).unwrap();
        assert_eq!(picked.pid, 820);
    }

    #[test]
    fn matching_ignores_case() {
        let mut chooser = Scripted::new(Ok(None));
        for name in ["LSASS.EXE", "Lsass.Exe", "lsass.exe"] {
            let picked = select_process(name, &system(), true, &mut chooser).unwrap();
            assert_eq!(picked.pid, 820, "{name}");
        }
        let picked = select_process("system", &system(), true, &mut chooser).unwrap();
        assert_eq!(picked.pid, 4);
    }

    #[test]
    fn exe_suffix_is_optional_on_both_sides() {
        let mut chooser = Scripted::new(Ok(None));
        assert_eq!(
            select_process("lsass", &system(), true, &mut chooser)
                .unwrap()
                .pid,
            820
        );
        assert_eq!(
            select_process("System.exe", &system(), true, &mut chooser)
                .unwrap()
                .pid,
            4
        );
        assert!(name_matches("  lsass.exe ", "LSASS"));
    }

    #[test]
    fn substrings_do_not_match() {
        let mut chooser = Scripted::new(Ok(None));
        for name in ["lsa", "sass", "ass.exe", "svc", "notepad.ex", ".exe", ""] {
            let result = select_process(name, &system(), true, &mut chooser);
            assert!(
                matches!(result, Err(ProcessSelectError::NotFound { .. })),
                "{name:?} -> {result:?}"
            );
        }
        // `mynotepad.exe` must not be offered for `notepad`.
        let mut chooser = Scripted::new(Ok(Some(0)));
        select_process("notepad", &system(), true, &mut chooser).unwrap();
        assert_eq!(chooser.shown, vec![vec![400, 1200]]);
    }

    #[test]
    fn multiple_matches_are_sorted_and_the_scripted_choice_wins() {
        let mut chooser = Scripted::new(Ok(Some(1)));
        let picked = select_process("notepad.exe", &system(), true, &mut chooser).unwrap();
        assert_eq!(chooser.shown, vec![vec![400, 1200]]);
        assert_eq!(picked.pid, 1200);
        assert_eq!(picked.parent_pid, 700);

        let mut chooser = Scripted::new(Ok(Some(0)));
        let picked = select_process("notepad.exe", &system(), true, &mut chooser).unwrap();
        assert_eq!(picked.pid, 400);
    }

    #[test]
    fn multiple_matches_without_a_terminal_list_the_pids() {
        let mut chooser = Scripted::new(Ok(Some(0)));
        let err = select_process("notepad.exe", &system(), false, &mut chooser).unwrap_err();
        assert_eq!(
            err,
            ProcessSelectError::NonInteractive {
                name: "notepad.exe".to_string(),
                pids: vec![400, 1200],
            }
        );
        let text = err.to_string();
        assert!(text.contains("400, 1200"), "{text}");
        assert!(text.contains("symbol_resolve_pid"), "{text}");
        assert!(chooser.shown.is_empty(), "the picker must not run");
    }

    #[test]
    fn cancelling_the_picker_is_an_error() {
        let mut chooser = Scripted::new(Ok(None));
        let err = select_process("notepad.exe", &system(), true, &mut chooser).unwrap_err();
        assert!(
            matches!(err, ProcessSelectError::Cancelled { .. }),
            "{err:?}"
        );
    }

    #[test]
    fn picker_failures_and_bad_indexes_are_errors() {
        let mut chooser = Scripted::new(Err("io error".to_string()));
        let err = select_process("notepad.exe", &system(), true, &mut chooser).unwrap_err();
        assert!(err.to_string().contains("io error"), "{err}");

        let mut chooser = Scripted::new(Ok(Some(2)));
        let err = select_process("notepad.exe", &system(), true, &mut chooser).unwrap_err();
        assert!(matches!(err, ProcessSelectError::Failed { .. }), "{err:?}");
    }

    #[test]
    fn candidate_line_shows_pid_parent_start_and_path() {
        let candidate = proc(820, 700, "lsass.exe");
        let line = format_candidate(
            &candidate,
            Some(r"C:\Windows\System32\lsass.exe"),
            Some("2021-01-01 00:00:00 UTC"),
        );
        assert_eq!(
            line,
            r"PID    820  PPID    700  started 2021-01-01 00:00:00 UTC  C:\Windows\System32\lsass.exe"
        );
        let bare = format_candidate(&candidate, None, None);
        assert!(bare.contains("started unknown"), "{bare}");
        assert!(bare.ends_with("lsass.exe"), "{bare}");
    }

    #[test]
    fn filetime_formats_as_utc() {
        assert_eq!(
            format_filetime_utc(116_444_736_000_000_000).as_deref(),
            Some("1970-01-01 00:00:00 UTC")
        );
        assert_eq!(
            format_filetime_utc(132_539_328_000_000_000).as_deref(),
            Some("2021-01-01 00:00:00 UTC")
        );
        assert_eq!(format_filetime_utc(0), None);
    }
}
