---
name: sealighter-rs
description: Builds, configures and runs sealighter, a Rust ETW (Event Tracing for Windows) tool that turns a JSON config into ETW sessions and writes filtered events as JSON. Use when asked to capture ETW events, trace process/file/registry/kernel activity, collect kernel stack traces, resolve symbols in stacks, or set up sealighter-rs.
---

# sealighter-rs

sealighter reads one JSON config describing ETW sessions and providers, parses each event to JSON, filters it, and writes it to stdout (pretty) or a JSON Lines file. It is Windows only.

Use it to capture user-mode provider events, NT Kernel Logger classes (process, image_load, registry, system_call, ...), kernel stack traces, and classic EventLog-channel provider events.
Do NOT use it on non-Windows systems (it is Windows only, ETW; it does not build on Linux or macOS), or on machines the user does not own or administer.

## Preflight

Run in PowerShell:

```powershell
$PSVersionTable.PSVersion; [Environment]::OSVersion.Version   # Windows 8 / Server 2012 or later, x64
cargo --version; rustc --version                              # edition 2021; Cargo.toml has no rust-version; use current stable MSVC
git --version
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
```

- Building and `--help` / `--config-schema` need no Administrator. Running kernel traces, kernel stacks and most providers does.
- First build downloads git crates (the `ferrisetw` fork and `symbol_finder`) from GitHub; network is required.
- If Rust is missing, tell the user to install it from rustup.rs; do not install it silently.

## Get and build

```powershell
git clone https://github.com/ofir286/sealighter-rs
cd sealighter-rs
cargo build --release
```

Binary: `target\release\sealighter.exe`. `cargo build --release --no-default-features` drops remote PDB symbol resolution (`symbol_resolve_pid` or `symbol_resolve_process` then fails at startup with `symbol_resolve_pid requires sealighter to be built with the symbol-finder feature`, or `symbol_resolve_process requires ...`).

## Discover config fields (never use the wizard)

`sealighter --new-config` needs an interactive console and exits with an error when stdin/stderr are redirected. Write the JSON yourself:

```powershell
.\target\release\sealighter.exe --help config                    # all sections and fields
.\target\release\sealighter.exe --help config user_traces        # one section
.\target\release\sealighter.exe --help config user_traces.filters.any_of
.\target\release\sealighter.exe --help config user_traces.level  # one field, full description
.\target\release\sealighter.exe --config-schema > sealighter.schema.json   # JSON Schema (draft 2020-12)
```

Each field shows type, required/optional, default and allowed values. Unknown keys are rejected at every level, so only use fields these commands list. An optional top-level `"$schema": "./sealighter.schema.json"` key is accepted and ignored (editor validation only). The config needs at least one entry in `user_traces` or `kernel_traces`.

## Pick an example config by goal

Copy the closest `example_config*.json` from the repo root (main examples) or `advanced/` (advanced ones), then edit the fields named below.

| Goal | Start from | Change |
|---|---|---|
| Process creation with command line | `example_config.json` (user-mode Kernel-Process event 1 + `enrich_process_command_line_fields: ["ProcessID"]`); `advanced/example_config_kernel_process.json` (kernel `process` class, `opcode_is: [1]` = start, `3` = rundown, `2` = end; `CommandLine` is a property, reliable even for processes that exit at once) | Kernel class: `opcode_is`, PID properties `ProcessId` and `ParentId` (not `ProcessID`), no event ids; needs free kernel logger slots (about 8 system-wide) and Administrator |
| Process start/exit via the user-mode provider | `example_config_enrich_process.json` (Microsoft-Windows-Kernel-Process) | `event_id_is` (1 start, 2 exit); `keywords_any` 16. These events carry no `CommandLine` on current builds; use `enrich_process_command_line*` (live lookup, misses short-lived processes) or the kernel `process` class |
| Same, to a file | `example_config_file.json` | `output_filename` |
| Module/DLL loads, file output | `example_config_kernel_trace.json` (kernel `image_load`, `opcode_is: 3` = rundown) | `provider_name`, `opcode_is` |
| Raw payload bytes | `advanced/example_config_dump_raw.json` | `dump_raw_event: true` gives `raw` hex (lowercase) and an empty `properties`; `header.provider_name` is the configured provider |
| Kernel stack traces | `advanced/example_config_kernel_stacktrace.json` (`virtual_alloc`, opcode 98) | `provider_name`, `report_stacktrace_opcodes` and a matching `opcode_is` filter. Not every opcode yields stacks: `image_load` opcode 10 gets none (events are written without `stack_trace`, one warning per trace and opcode), and `file_io` only emits completion events, so use `file_init_io` for opcode 64. Verified: `process` 1, `registry` 10/11, `file_init_io` 64 |
| Syscall stacks | `advanced/example_config_kernel_stacktrace.json` as the shape, with provider `system_call` | `report_stacktrace_opcodes: [51]` (`SysCallEnter`) and a matching `opcode_is`; see README "Kernel stack trace correlation" |
| Symbols, local DbgHelp | `example_config_symbols.json` | `resolve_symbols`, `symbol_resolve_fields`; set `_NT_SYMBOL_PATH`. DbgHelp downloads PDBs only if `symsrv.dll` sits next to `dbghelp.dll`, which Windows Server editions lack in `System32` (frames then stay export-level names); use remote mode there. With `symsrv.dll` and a cold cache, startup can take more than 10 minutes without progress output; Ctrl+C still stops it at once (exit 0) |
| Symbols, remote target via PDBs | `example_config_symbols.json` plus `session_properties.symbol_resolve_pid` (PID) or `session_properties.symbol_resolve_process` (image name such as `"lsass.exe"`, with or without `.exe`, case-insensitive, whole name only) and optional `symbol_cache_dir`; `advanced/example_config_lsass_symbols.json` is a by-name example | needs the `symbol-finder` build feature and network. Set only one of the two keys (both is a config error). If several running processes share the name, sealighter shows an interactive picker that you cannot answer, and without a console it aborts and lists the PIDs; prefer `symbol_resolve_pid` (look the PID up first, e.g. `Get-Process lsass`) whenever more than one process may have that name |
| Classic SCM service events | no example file: add a classic provider by GUID, e.g. `{"trace_name":"Services","provider_name":"{555908D1-A6D7-4695-8E1E-26931D2012F4}","filters":{"any_of":{"event_id_is":[7045]}}}` | `event_id_is`: 7045 service installed, 7036 state change, 7040 start type changed. For 7036/7000 `properties` are `param1` (service), `param2` (state), not named fields |
| Provider state rundown | `advanced/example_config_capture_state.json` | `capture_state: true` (owned sessions only) |
| Process name / command line in output | `example_config_enrich_process.json`, `example_config.json` | `enrich_process_name`, `enrich_process_command_line`, `enrich_process_command_line_fields`, `enrich_process_name_fields`. Whenever any enrichment or process-identity filter is configured, sealighter also starts the internal `<name>-ProcessCache` and `<name>-ProcessCacheKernel` (kernel `process` class, one kernel logger slot) sessions that feed the PID cache with names and command lines. The kernel one is started after the user's own sessions, so with one free kernel slot your `kernel_traces` session gets it; if it cannot start, it logs one warning and uses the user-mode cache only (live command-line lookups, missing for already-exited processes). When the cache has no value yet and the live lookup fails, a lookup waits up to 1.5 s for the cache session to register that PID (a burst of new processes delays the handling session by that long per process, no event is lost). If your own kernel session fails with `Insufficient system resources` (exit 11), all ~8 kernel logger slots are taken: stop other kernel sessions (`logman query -ets`) |
| Filters (ids, properties, process, command line) | `advanced/example_config_filters_advanced.json`, `advanced/example_config_command_line_filter.json`, `advanced/example_config_process_name_pid_property.json` | predicates below |
| Decode token groups | `advanced/example_config_token_groups.json` (Threat Intelligence event 36, tapped AutoLogger session) | `decode_token_groups: true`, `tap_session` + `security_trace_bypass`; needs elevation and the TI AutoLogger session set up as for `example_config_ti.json` |
| Buffering repeated events | `advanced/example_config_advanced.json` | `buffers` (`event_id`, `max_before_buffering`, `properties_to_match`; a `fields` key is ignored with a warning). Groups are written every `session_properties.buffering_timout_seconds` (spelled like that; default 30) and at shutdown, each with `header.buffered_count`; every flush also restarts the `max_before_buffering` pass-through counters |
| Larger ETW buffers on a busy provider | any example | `session_properties`: `buffer_size` (KB, 1-1024), `minimum_buffers`, `maximum_buffers`, `flush_timer` (seconds); they apply to the owned and `<name>-Kernel` sessions, not to `tap_session` or the internal sessions (`-ProcessCache`, `-ProcessCacheKernel`, `-SymbolModules`) |

`example_config_tap_session.json` is a plain tap (`tap_session`) of the existing `EventLog-Security` session with the Security-Auditing provider; the tapped session must exist. `advanced/example_config_process_name_pid_property.json` and `advanced/example_config_lsass_symbols.json` tap `0MyThreatIntelTrace` with `security_trace_bypass`, which needs an AutoLogger session this skill does not set up (see Safety rules); without it, change `tap_session` to a session the user owns and drop `security_trace_bypass`, or start from an owned-session example.

Minimal user-mode config (`provider_name` is the name of any provider registered on the machine, e.g. `Microsoft-Windows-WMI-Activity`, matched case-insensitively and listed by `logman query providers`; a GUID with or without braces always works; built-in names are shown by `--help config user_traces.provider_name`):

```json
{
  "session_properties": { "output_format": "file", "output_filename": "events.jsonl" },
  "user_traces": [
    { "trace_name": "Procs", "provider_name": "Microsoft-Windows-Kernel-Process",
      "keywords_any": 16, "filters": { "any_of": { "event_id_is": [1, 2] } } }
  ]
}
```

Minimal kernel config: `"kernel_traces": [ { "trace_name": "Procs", "provider_name": "process" } ]` (all kernel entries share one session). Classes on one kernel event group (`file_io`, `file_init_io`, `vamap`, `disk_file_io`; `process`/`process_counter`; `thread`/`thread_dispatch`/`context_switch`; `disk_io`/`disk_init_io`/`driver`; the page-fault and perf-info classes) each get only the opcodes their class enables, so an event is written once per matching `trace_name` (table in the README, "Classes that share an event group").

### Filters

`filters` has `any_of`, `all_of`, `none_of` groups (non-empty groups are AND-ed; an empty group such as `"any_of": {}` passes every event and logs a startup warning, unlike the original, which matches nothing; an array of property filters in `all_of` is ANDed, use `any_of` for OR). Predicates: `event_id_is`, `opcode_is`, `process_id_is`, `version_is`, `activity_id_is` (single value or array); `property_is` / `property_equals` / `property_contains` / `property_starts_with` / `property_ends_with` plus `i`-prefixed case-insensitive forms (objects, or arrays of objects, with all three of `name`, `value`, `type`; a missing key, an unknown `type` or a non-string `value` in a string predicate is a startup config error, exit 4, naming trace, group and predicate); `any_field_contains`; `process_name_contains` / `process_name_is` (case-insensitive, like Windows paths; full image path; DOS `C:\Windows\...` and NT `\Device\HarddiskVolumeN\...` forms both match, a bare file name only matches with `_contains`); `command_line_contains` / `command_line_is`; `max_events_total`; `max_events_id`. Filters run after parsing; `event_id_is` therefore also works for classic providers, where `header.event_id` is the real ID from the payload.

## Run

Run elevated (ask the user first, see Safety). From an Administrator PowerShell:

```powershell
$env:RUST_LOG = "info"        # optional: error|warn|info|debug|trace
# plain output (no ANSI colours): add --no-color to any command, or set $env:NO_COLOR = "1"
# add --property-types (any position) to also write the property_types object in events (off by default)
.\target\release\sealighter.exe .\my_config.json
```

- Pass exactly one argument: the config path. Logs go to stderr and JSON events go to stdout (with `output_format: "stdout"`), so `2>log.txt` separates them; for a quick capture use a `file` output instead.
- Stop with Ctrl+C (or Ctrl+Break): owned sessions stop, buffered groups flush (they also flush every `buffering_timout_seconds`), pending stack events are written without `stack_trace`. Ctrl+C also works during startup, including the remote-symbol rundown wait and the 60 s PDB prefetch: the wait is abandoned in well under a second, all sessions started so far (including the internal `-SymbolModules`, `-ProcessCache` and `-ProcessCacheKernel` ones) are stopped, and the exit code is 0. A second Ctrl+C stops the started sessions by name and exits immediately without flushing buffered groups. Killing the process (not Ctrl+C) loses the buffered groups collected since the last flush and can leave the internal `<session_name>-SymbolModules` session running (`logman stop <name> -ets`).
- If a session with the same name already exists (owned or `<session_name>-Kernel`), sealighter stops it silently and creates a fresh one; the run continues with no error. A live sealighter that owned that session stops receiving events, so use a different `session_name` per concurrent run.
- `output_format: "file"` appends to `output_filename` (created if missing).

## Read the output

One JSON object per line in the file (JSON Lines):

```json
{ "header": { "event_id": 1, "task_name": "ProcessStart", "thread_id": 4321, "timestamp": "2026-01-01T12:00:00.123456789Z",
    "event_opcode": 0, "event_version": 3, "process_id": 1234, "provider_name": "Microsoft-Windows-Kernel-Process",
    "provider_guid": "{22FB2CD6-...}", "activity_id": "{0000...}", "trace_name": "Procs" },
  "properties": { } }
```

Optional: `stack_trace` (array of `0x<ADDR>` or `0x<ADDR> -> module!name+0xdisp`), `raw`, `header.enriched_process_name` (DOS path), `header.enriched_process_command_line`, `header.correlation_process_id`, `header.buffered_count`, and for classic providers `header.classic` (`real_event_id`, `source_name`, `event_message` with unexpanded `%1`.. placeholders, `sid_string`, ...; `channel` is always `""`).

```powershell
Get-Content events.jsonl | ForEach-Object { $_ | ConvertFrom-Json } | Select-Object -First 5
jq -c '{t:.header.timestamp, id:.header.event_id, pid:.header.process_id, img:.properties.ImageName}' events.jsonl
jq -c 'select(.header.event_id==7045) | .header.classic.event_message' events.jsonl
jq -c 'select(.stack_trace) | .stack_trace[:5]' events.jsonl
```

Property names vary per provider; inspect a few events (or run once with `dump_raw_event`) before writing property filters.

## Troubleshooting

Exit codes (src/errors.rs, src/controller.rs, src/main.rs):

| Exit | Message / cause | Fix |
|---|---|---|
| 1 | `Error: unknown option ...` (`-h` is accepted like `--help`), `expected exactly one config file`, bad help topic/section, or a `--new-config` failure (e.g. no console) | Fix the command line; the error lists valid sections |
| 3 | `Failed to set Ctrl+C handler` | Retry from a normal console |
| 4 | `Invalid filters: trace '<name>', filters.<group>.<predicate>: ...` (a property filter lacks name, value or type, or has an unsupported type; fix it), `Failed to parse config: ...` (e.g. `unknown field \`x\`, expected ...` with `The most similar field is`), `Invalid session_properties: symbol_resolve_pid and symbol_resolve_process are mutually exclusive ...` (or `buffer_size must be between 1 and 1024`, `minimum_buffers must not exceed maximum_buffers`, `buffering_timout_seconds must be at least 1`), `Failed to initialize symbol resolver`, or a `symbol_resolve_process` failure: `no running process named '<x>' found for symbol_resolve_process`, `N running processes are named '<x>' (PIDs: ...) and no interactive terminal is available to pick one`, or `no process was selected ...` (picker cancelled) | Fix the key named in the error; check `--help config <section>`; for `symbol_resolve_process` start the target first, or set `symbol_resolve_pid` to one of the listed PIDs instead |
| 7 | `No user or kernel providers in config file` | Add a `user_traces` or `kernel_traces` entry |
| 8 | `Invalid output_format: ...` | Use `stdout` or `file` |
| 11 | `Failed to start owned ETW session ...` (Access is denied: Administrator rights required), `Failed to start kernel ETW session`, `Failed to start tapped ETW session ...` or `Error processing events from session '<name>': Access is denied` (a tap without Administrator rights; the run exits instead of idling), `Cannot tap ETW session '<name>': no such session is running` (check `logman query -ets`; aborts the whole run even when other sessions are configured), `No ETW sessions were created successfully` | Run elevated; check provider/kernel names and `tap_session`. A leftover same-name owned or kernel session is not an error: it is stopped and replaced |
| 12 | `Error: Config file doesn't exist: <path>` | Fix the path |
| 13 | `When output_format == 'file', also set 'output_filename'` or `Failed to open output file ...` | Set `output_filename`; check the directory is writable |
| 14 | `Failed to resolve provider: '<name>'` / `Failed to resolve kernel provider: '<name>'` | A user-mode name must be a GUID or a provider registered on this machine (the message lists up to 5 registered names that start with, contain, or are a close edit-distance match of the given name; check with `logman query providers`). A kernel name must come from `--help config kernel_traces.provider_name` (those names are unchanged) |
| 15 | `Tapped ETW session '<name>' failed; exiting` after `Error processing events from session` (not access denied) | The processing thread of a tapped session ended with an error; check the logged error and that the session still runs (`logman query -ets`) |

Other symptoms:

| Symptom | Fix |
|---|---|
| `Failed to tap into existing ETW session -- it may not exist or may require elevated privileges` (warning) | A `tap_session` that is not running at startup is exit 11 instead, and so is a refused tap (Access is denied). This warning is for any other failure to connect after that check. Check the name and elevation; the other sessions keep running |
| Warning `report_stacktrace is true but report_stacktrace_opcodes is empty` | Set `report_stacktrace_opcodes` |
| No `stack_trace` on kernel events | Not elevated, or `SeSystemProfilePrivilege`/`TraceSetInformation` failed; check logs at `RUST_LOG=debug` |
| `header.process_id` is `4294967295` | Expected for some kernel events; use `header.correlation_process_id` or enrich by property |
| Remote symbols stay plain hex | Needs network for PDB download; late-loaded modules resolve after their PDB is cached; only one target (`symbol_resolve_pid` or `symbol_resolve_process`) is supported. Startup prefetch is limited to 60 s (about 250 PDBs): `PDB prefetch timed out after 60 s: C cached, D downloaded, M missing (HTTP 404), R refused, T transient ...; P more PDBs keep downloading in the background` is normal on a cold cache, the rest keep downloading in the background; use a persistent `symbol_cache_dir` |
| Output arrives late or only part of the calls show up with remote symbols on a busy target | Older versions symbolized every event before filtering, with a full PDB scan per address; now only written events are symbolized and each module's PDB is read once (first lookup per module is slower). Filters and `buffers[].properties_to_compare` see addresses as hex, not as `0x... -> symbol`. Still: narrow the filters, resolve symbols only on traces that need it, warm the PDB cache first |
| Remote-symbol startup takes a long time with a warm cache | The info log lines `Remote symbol startup: ... finished` and `PDB prefetch starting/complete` carry `elapsed_ms` and the counts of `cached`, `known_missing` (HTTP 404), `known_refused` (HTTP 401/403/410), `backing_off` and `to_download` PDBs; `PDB prefetch complete: ...` (and the timeout warning) lists cached, downloaded, missing, refused and transient counts, and each failed PDB has a `PDB prefetch failure` warning with the reason and the next allowed attempt. Failed downloads are remembered in `<symbol cache>/.missing/` (one file per PDB): HTTP 404 and refusals (401/403/410) for 24 hours, temporary failures (timeout, connection error, 5xx, 429, empty body) with a backoff of 5 minutes, 30 minutes, then 24 hours; a success clears the entry. Only the first runs pay for them. To force a retry, delete `<symbol cache>/.missing/` (ask the user first) |
| No events with a `keywords_any` that looks right (for example `4294967295` on `Microsoft-Windows-DNS-Client`) | ETW matches keyword bits; many providers use high bits only, so a 32-bit mask selects nothing. Use the provider's real value (`wevtutil gp <provider> /ge:true /gm:true`), `0`, or `18446744073709551615` |
| No events or no `stack_trace` after setting `enable_ex2_keywords` | Each EnableTraceEx2 call replaces the previous enable settings (last mask wins, `report_stacktrace` is dropped). Use one combined mask and not `report_stacktrace` |
| Config file works but no events | Filters too strict (try without `filters`); wrong `keywords_any`/`level` |

## Safety rules

- Ask the user before running anything that needs Administrator (running sealighter, kernel traces, stack tracing).
- Ask before large downloads: first `cargo build` fetches git crates, remote symbol mode downloads PDBs from the Microsoft symbol server into `symbol_cache_dir` (default `./cache`).
- Do not import registry files or modify AutoLoggers; this skill does not require it.
- Tapped sessions (`tap_session`) read another session's data; only use them on sessions the user owns.
- Do not run ETW capture against systems the user does not own or administer, and warn that output (command lines, file paths) can contain sensitive data; keep output files local.
- Stop long captures with Ctrl+C rather than killing the process, and tell the user where the output file is.
