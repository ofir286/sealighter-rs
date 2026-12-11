# sealighter-rs

Rust rewrite of [Sealighter](https://github.com/pathtofile/Sealighter) for ETW research. A JSON config describes ETW sessions and providers; sealighter parses each event to JSON, filters it, and writes it to stdout or a file.

Walkthrough article: https://ofir286.github.io/posts/sealighter-rs-intro/
Background on rundown events: https://ofir286.github.io/posts/rundown-events/

Prebuilt Windows x64 binary (statically linked, unsigned): [Releases](https://github.com/ofir286/sealighter-rs/releases/latest). Verify it against the published SHA-256.

> **Disclosure:** this project, including this README, is written entirely by AI. I designed the features and behaviour, and tested the results. Treat the documentation as a good reference, but if something looks off, trust the tool's actual behaviour and please open an issue. For a human-written overview of what matters, see the [walkthrough article](https://ofir286.github.io/posts/sealighter-rs-intro/).

Documentation map: [Requirements](#requirements) · [Build](#build) · [Run](#run) · [Config Overview](#config-overview) · [Filters](#filters) · [Output Shape](#output-shape) · [Process Identity Enrichment](#process-identity-enrichment) · [Tapped Sessions](#tapped-sessions) · [SecurityTrace Bypass](#securitytrace-bypass-threat-intelligence-provider) · [Token Group Decoding](#token-group-decoding) · [Symbol Resolution](#symbol-resolution) · [Kernel Traces](#kernel-traces) · [Provider State Rundown](#provider-state-rundown-capture_state) · [Buffering](#buffering) · [Logging](#logging) · [Discovering config fields](#discovering-config-fields) · [Interactive config wizard](#interactive-config-wizard) · [Examples](#examples) · [Differences from the original Sealighter](#differences-from-the-original-sealighter) · [Credits](#credits) · [License](#license)

The original Sealighter's documentation applies to the shared parts: [filtering](https://github.com/pathtofile/Sealighter/blob/master/docs/FILTERING.md), [configuration](https://github.com/pathtofile/Sealighter/blob/master/docs/CONFIGURATION.md), [buffering](https://github.com/pathtofile/Sealighter/blob/master/docs/BUFFERING.md), [scenarios](https://github.com/pathtofile/Sealighter/blob/master/docs/SCENARIOS.md); differences are listed under [Differences from the original Sealighter](#differences-from-the-original-sealighter).

- Owned user-mode sessions, tapped (existing) sessions, and one NT Kernel Logger / system-logger session
- JSON output to stdout (pretty-printed) or a JSON Lines file
- Log messages (tracing) go to stderr; JSON events go to stdout (with `output_format: "stdout"`), so `sealighter config.json > events.json` captures only events
- Errors: starting a session without Administrator rights prints a friendly "Administrator rights are required" message (plus the original error) and exits with code 11; a `tap_session` naming a session that is not running fails at startup with exit code 11 (list sessions with `logman query -ets`). A tap that is refused for lack of Administrator rights (`Access is denied` when connecting or on the processing thread) also prints the hint and exits with code 11; any other error on a tapped session's processing thread ends the run with exit code 15 instead of leaving it idle
- Best-effort schema-based property parsing; raw `UserData` hex output
- Post-parse filters (header, property, process name, command line) and event buffering
- User-mode and kernel stack traces, with symbol resolution (local DbgHelp, or PDB-based for a remote process chosen by PID or by image name)
- Process name / command line enrichment from PIDs
- Extra provider keywords via `EnableTraceEx2`; provider state rundown via `EVENT_CONTROL_CODE_CAPTURE_STATE`
- Token group decoding

## Requirements

- Windows only (ETW). The crate does not build on other operating systems: the `ferrisetw` fork and the `windows` crates fail to compile on Linux. Windows 8 / Server 2012 or later (the ferrisetw fork starts named kernel sessions in system-logger mode only there). The code targets x64; `security_trace_bypass` supports x64 and ARM64 only.
- Administrator for kernel sessions, `SeSystemProfilePrivilege` (kernel stack tracing), `EnumDeviceDrivers` (kernel symbols) and most security-related providers.
- Rust: edition 2021. `Cargo.toml` declares no `rust-version`; the code uses `let ... else` and `Option::is_some_and` (Rust 1.70 or later) and depends on `windows` 0.61, which may require something newer. Use a current stable MSVC toolchain.
- Network access to GitHub when building (the `ferrisetw` fork and `symbol_finder` are git dependencies).

Symbol resolution requirements:

- **Local mode** (default, neither `symbol_resolve_pid` nor `symbol_resolve_process`): `dbghelp.dll` (shipped with Windows) matching the sealighter architecture, and Administrator to register kernel drivers (`EnumDeviceDrivers`). DbgHelp's symbol path comes from `_NT_SYMBOL_PATH`, e.g. `SRV*C:\symbols*https://msdl.microsoft.com/download/symbols`. DbgHelp downloads PDBs only when `symsrv.dll` sits next to the loaded `dbghelp.dll`; it is not in `System32` on Windows Server editions (see [Symbol resolution notes](#symbol-resolution-notes)).
- **Remote mode** (`symbol_resolve_pid` or `symbol_resolve_process` set): the `symbol-finder` Cargo feature (on by default). No DbgHelp, no `OpenProcess` for symbol lookups, and `_NT_SYMBOL_PATH` is not used. PDBs are downloaded from `https://msdl.microsoft.com/download/symbols` on first use, so network access (or a pre-seeded cache) is required. The cache directory is `symbol_cache_dir`, else the `SYMBOL_FINDER_CACHE` environment variable, else `./cache`.

## Build

```powershell
cargo build --release
```

The default feature set includes `symbol-finder`, which enables the remote PDB symbol backend. It is built on the [`symbol_finder`](https://github.com/ofir286/symbol_finder) library (`symbol_finder = { git = "https://github.com/ofir286/symbol_finder" }`), which provides PDB download, PE/CodeView parsing, the PE `SizeOfImage` reader and the per-module symbol table with RVA lookup. The crate is an optional dependency: it is compiled in only when the feature is on (with it, the local DbgHelp backend also uses its `pe_size_of_image`).

To build without the remote backend (local DbgHelp symbol resolution only):

```powershell
cargo build --release --no-default-features
```

In that build the `symbol_finder` crate is not compiled in at all (DbgHelp reads module sizes from the images itself), and a config that sets `symbol_resolve_pid` (or `symbol_resolve_process`) and enables `resolve_symbols` fails at startup with `symbol_resolve_pid requires sealighter to be built with the symbol-finder feature` (`symbol_resolve_process requires ...` for the name form). `symbol_cache_dir` has no effect.

## Run

```powershell
cargo run -- .\example_config.json
```

To run a config, pass the path to a JSON config as the only argument. The config must define at least one entry in `user_traces` or `kernel_traces`. Other command lines print help, print the config schema, or write a config interactively; see [Discovering config fields](#discovering-config-fields) and [Interactive config wizard](#interactive-config-wizard).

- Stop with Ctrl+C (or Ctrl+Break). Owned sessions are stopped and drained: sealighter stops the internal process-identity cache sessions first, aborts any pending wait for the cache (see [Process Identity Enrichment](#process-identity-enrichment)), stops the remaining owned sessions, and waits (at most 10 s per group of sessions) until each session's processing thread has handed every event ETW had already buffered to the handlers, so the last events before Ctrl+C are written instead of being dropped. A processing thread that is still busy after 10 s is abandoned with a warning. Then buffered events are flushed ([Buffering](#buffering)), and events still waiting for a StackWalk record are written without `stack_trace`. The handler is installed before the slow startup steps, so a Ctrl+C during startup is not lost: it aborts the symbol resolver initialization, the process-rundown wait and the PDB prefetch in well under a second (the blocking work keeps running on a detached thread that does not delay exit), skips the session steps not started yet, stops every session already started (including the internal `<session_name>-SymbolModules`, `<session_name>-ProcessCache` and `<session_name>-ProcessCacheKernel` sessions) like a normal stop, and exits with code 0. A second Ctrl+C stops the started sessions by name, best effort, and exits immediately with code 0 without flushing buffered events.
- If a session with the configured name already exists (an owned session, or the `<session_name>-Kernel` session), for example one left behind by a killed run, sealighter stops it silently and creates a fresh one. The run continues: there is no error and no exit code 11 for this case. If another running sealighter owns that session it stops receiving events (it logs `Stopped processing events from session ...`) while the new instance takes over, so use a different `session_name` for each concurrent run.
- `output_format: "file"` appends to `output_filename` and creates the file if it does not exist.

## Config Overview

For the original's configuration reference, see also the original's documentation: [CONFIGURATION.md](https://github.com/pathtofile/Sealighter/blob/master/docs/CONFIGURATION.md).

Top-level structure:

```json
{
  "session_properties": { },
  "user_traces": [ ],
  "kernel_traces": [ ]
}
```

Every key must be a supported field (an optional top-level `"$schema"` string for editors is accepted and ignored). An unrecognized key fails config parsing and the process exits. When a supported field is a close spelling match, the error names it, the way Git suggests `status` for `stats`. `sealighter --help config` prints the fields of the binary you have; see [Discovering config fields](#discovering-config-fields).

### `session_properties`

| Field | Type | Default | Description |
|---|---|---|---|
| `session_name` | string | `"Sealighter-Trace"` | Name of the owned user-mode ETW session. Derived sessions: `<name>-Kernel` (kernel traces), `<name>-ProcessCache`, `<name>-ProcessCacheKernel` and `<name>-SymbolModules` (internal, see below). |
| `output_format` | `"stdout"` \| `"file"` | `"stdout"` | Where to write JSON events. |
| `output_filename` | string | — | Output file path. Required when `output_format` is `"file"`. |
| `symbol_resolve_pid` | u32 | — | PID of a process whose modules drive symbol resolution (remote mode). Mutually exclusive with `symbol_resolve_process`. See [Symbol Resolution](#symbol-resolution). Requires the `symbol-finder` feature. |
| `symbol_resolve_process` | string | — | Image name of the process that drives remote symbol resolution, e.g. `"lsass.exe"`; resolved to a PID at startup. Alternative to `symbol_resolve_pid` (setting both is a config error). See [Symbol Resolution](#symbol-resolution). Requires the `symbol-finder` feature. |
| `symbol_cache_dir` | string | `SYMBOL_FINDER_CACHE`, else `./cache` | Directory for PDBs downloaded in remote mode. For offline use, pre-seed `{cache}/{pdbname}/{signature}/{pdbname}`. |
| `buffer_size` | u32 (KB, 1-1024) | `32` | ETW buffer size of every session sealighter owns (the user session and `<name>-Kernel`). Larger buffers lose fewer events on busy providers. The original's default is 256. Not applied to tapped sessions (an info line says so) or the internal `-ProcessCache` / `-ProcessCacheKernel` / `-SymbolModules` sessions. |
| `minimum_buffers` | u32 (>= 1) | ETW default | Minimum number of ETW buffers of every owned session. When only one of `minimum_buffers` / `maximum_buffers` is set, the other is taken from the original's defaults (12 / 48), adjusted so that minimum <= maximum. |
| `maximum_buffers` | u32 (>= 1) | ETW default | Maximum number of ETW buffers (buffer pool size) of every owned session; must not be below `minimum_buffers`. |
| `flush_timer` | u32 (seconds) | `1` | How long ETW holds a partly filled buffer before delivering it, for every owned session. `0` is treated as `1`. |
| `buffering_timout_seconds` | u32 (seconds, >= 1) | `30` | Seconds between flushes of the `buffers` groups. Spelled exactly as in the original; no alias with the correct spelling is accepted. See [Buffering](#buffering). |

### `user_traces` entry

| Field | Type | Description |
|---|---|---|
| `trace_name` | string | Name for this entry. Written to `header.trace_name`; also the key for `buffers`. |
| `provider_name` | string | The name of any provider registered on this machine (case-insensitive, e.g. `"Microsoft-Windows-WMI-Activity"`; see [Provider names](#provider-names)) or a GUID, with or without braces, e.g. `"{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"`. A name that is neither a GUID nor registered is an error (exit code 14); the message lists up to 5 registered names that start with or contain the given name, or else the ones closest by whole-name edit distance (a typo such as `Microsoft-Windows-WMI-Acivity` suggests `Microsoft-Windows-WMI-Activity`; names that merely share a word like `Microsoft` are never suggested). |
| `keywords_any` | u64 | ETW `MatchAnyKeyword` passed when enabling the provider. |
| `keywords_all` | u64 | ETW `MatchAllKeyword` passed when enabling the provider. |
| `level` | u64 | ETW level, default `255` (`0xff`). Truncated to 8 bits. |
| `trace_flags` | u64 | Extra `EnableParameters.EnableProperty` bits for the provider. |
| `report_stacktrace` | bool | Sets `EVENT_ENABLE_PROPERTY_STACK_TRACE` when sealighter enables the provider on the owned session. Stack addresses in the event's extended data are written to `stack_trace`. On tapped sessions sealighter does not enable the provider, but this flag still controls output: stack addresses the session owner captured are written to `stack_trace` only when `report_stacktrace` is `true`; otherwise they are not parsed or emitted. |
| `resolve_symbols` | bool | Symbolize `stack_trace` frames and pointer-typed properties. See [Symbol Resolution](#symbol-resolution). |
| `symbol_resolve_fields` | string[] | Property names to symbolize in addition to pointer-typed ones. |
| `dump_raw_event` | bool | Skip property parsing; write the raw `UserData` as lowercase hex under `"raw"`. |
| `tap_session` | string | Name of an existing ETW session to attach to instead of using the owned session. |
| `security_trace_bypass` | bool | With `tap_session`, installs a temporary `ControlTraceW` hook before attaching to AutoLogger sessions protected by SecurityTrace. Requires Administrator and the AutoLogger registry key; 64-bit Windows (x64, ARM64). Default `false`. See [SecurityTrace Bypass](#securitytrace-bypass-threat-intelligence-provider). |
| `enable_ex2_keywords` | u64[] | Additional `EnableTraceEx2(ENABLE_PROVIDER)` calls on owned sessions, one per non-zero mask, each with `keywords_any = mask`, `keywords_all = 0`, the entry's `level`, and `EnableProperty = 0`. ETW **replaces** the provider's enable settings on every call; it does not OR the masks. The last mask wins, and `EnableProperty = 0` drops `trace_flags` and `report_stacktrace` from the initial enable (verified: with `report_stacktrace` no event carried a `stack_trace` afterwards). To widen the keywords, pass one combined mask (the OR of the groups, e.g. `[112]` for `16 \| 32 \| 64`), and do not combine this option with `report_stacktrace`. `capture_state: true` re-applies the entry's own `keywords_any`, `keywords_all`, `level` and `EnableProperty` afterwards, which replaces the `enable_ex2_keywords` mask again. |
| `capture_state` | bool | Request a provider state rundown. Owned sessions only. See [Provider State Rundown](#provider-state-rundown-capture_state). |
| `enrich_process_name` | bool | Write the process image path for the effective header PID to `header.enriched_process_name`. See [Process Identity Enrichment](#process-identity-enrichment). |
| `enrich_process_name_fields` | string[] | Property names whose values are PIDs; each result goes to `properties.enriched_process_name_<field>`. |
| `enrich_process_command_line` | bool | Write the command line for the effective header PID to `header.enriched_process_command_line`. |
| `enrich_process_command_line_fields` | string[] | Property names whose values are PIDs; each result goes to `properties.enriched_process_command_line_<field>`. |
| `decode_token_groups` | bool | Decode token group fields into structured JSON. See [Token Group Decoding](#token-group-decoding). |
| `filters` | object | `any_of`, `all_of`, `none_of`. See [Filters](#filters). |
| `buffers` | object[] | Event buffering rules. See [Buffering](#buffering). |

**Keyword masks.** `keywords_any` and `keywords_all` follow ETW matching: an event is delivered only if its keyword shares at least one bit with `keywords_any` (and has every bit of `keywords_all`). Many providers keep their keywords in the high bits, so a 32-bit mask can select nothing and the trace stays silent. Example: `Microsoft-Windows-DNS-Client` events 3006 and 3020 carry keyword `0x8000000000000000`, so `keywords_any: 4294967295` (`0xFFFFFFFF`) yields zero events, while `9223372036854775808` (that exact bit), `0` (no keyword filter) and `18446744073709551615` (`0xFFFFFFFFFFFFFFFF`, all bits) work. List a provider's keyword values with `wevtutil gp <provider> /ge:true /gm:true` (the `keywords:` line of each event) and write the value as a decimal number: JSON has no hex literals.

### Provider names

Any provider registered on the machine can be named; a GUID (with or without braces) always works. A `provider_name` is resolved in this order:

1. a GUID literal;
2. the built-in names below (resolved without querying the machine);
3. the providers registered on the machine, enumerated once with the Windows TDH API (`TdhEnumerateProviders`) the first time a name is neither a GUID nor a built-in name. The match is a case-insensitive exact comparison of the provider name. List the registered names with `logman query providers`.

A name that resolves in none of these steps stops the start with exit code 14; the message says the provider must be registered on this machine and lists up to 5 registered names that are close to the one given.

Built-in names:

`Microsoft-Windows-Kernel-Process`, `Microsoft-Windows-Kernel-Registry`, `Microsoft-Windows-Kernel-File`, `Microsoft-Windows-Kernel-Network`, `Microsoft-Windows-DNS-Client`, `Microsoft-Windows-Security-Auditing`, `Microsoft-Windows-Threat-Intelligence`, `Microsoft-Windows-DotNETRuntime`, `Microsoft-Windows-PowerShell`, `Microsoft-Windows-WinINet`, `Microsoft-Windows-LDAP-Client`, `Microsoft-Windows-Sysmon`, `Microsoft-Windows-TaskScheduler`, `Microsoft-Windows-RPC`, `Microsoft-Windows-TCPIP`, `Microsoft-Windows-WMI-Activity`, `Microsoft-Windows-Kernel-Audit-API-Calls`.

Kernel provider names (`kernel_traces`) are a fixed list, unchanged; see [Kernel Traces](#kernel-traces).

### `kernel_traces` entry

Each entry enables one NT Kernel Logger provider class on the shared kernel session.

| Field | Type | Description |
|---|---|---|
| `trace_name` | string | Name for this entry. Written to `header.trace_name`; also the key for `buffers`. |
| `provider_name` | string | Kernel provider token from the [table](#kernel-traces). |
| `dump_raw_event` | bool | Skip property parsing; write the raw `UserData` as lowercase hex under `"raw"`. |
| `report_stacktrace` | bool | Enable kernel stack tracing for this provider. Only takes effect together with a non-empty `report_stacktrace_opcodes`. See [Kernel stack trace correlation](#kernel-stack-trace-correlation). |
| `report_stacktrace_opcodes` | u8[] | Event opcodes (per provider) to capture stacks for, registered through `TraceSetInformation`. If `report_stacktrace` is `true` and this list is empty, sealighter logs a warning and captures no stacks. |
| `resolve_symbols` | bool | Symbolize `stack_trace` frames and pointer-typed properties. |
| `symbol_resolve_fields` | string[] | Property names to symbolize in addition to pointer-typed ones. |
| `filters` | object | See [Filters](#filters). |
| `buffers` | object[] | See [Buffering](#buffering). |
| `enrich_process_name` | bool | As for user traces. |
| `enrich_process_name_fields` | string[] | As for user traces. |
| `enrich_process_command_line` | bool | As for user traces. |
| `enrich_process_command_line_fields` | string[] | As for user traces. |
| `decode_token_groups` | bool | As for user traces. |

## Filters

For the original's filter syntax, see also the original's documentation: [FILTERING.md](https://github.com/pathtofile/Sealighter/blob/master/docs/FILTERING.md).

Filters run after parsing, on the event JSON. A `filters` object has up to three groups, each holding the predicates below:

| Group | Logic |
|---|---|
| `any_of` | Passes if at least one predicate in the group matches. |
| `all_of` | Passes only if every predicate matches. |
| `none_of` | Passes only if no predicate matches. |

The non-empty groups are AND-ed. Predicates that were not set do not count. A group with no predicates (for example `"any_of": {}`) is ignored: it passes every event, and sealighter logs a startup warning naming the trace and the group (the original Sealighter matches nothing for such a group). Every entry of an array-valued predicate is its own predicate within the group, except where noted below (header predicates and `process_name_*` / `command_line_*` match any value in the array). So an array of property filters in `all_of` is ANDed (every listed filter must match); use `any_of` when one match should be enough.

Evaluation order per event: non-identity filters, then process-name / command-line filters, then [buffering](#buffering), then enrichment.

### Header predicates

A single value or an array; an array matches if any value matches.

| Predicate | Matches against | Example |
|---|---|---|
| `event_id_is` | `header.event_id` | `1` or `[1, 2, 5]` |
| `opcode_is` | `header.event_opcode` | `34` or `[34, 36]` |
| `process_id_is` | `header.process_id` | `1234` or `[1234, 5678]` |
| `version_is` | `header.event_version` | `0` or `[0, 1]` |
| `activity_id_is` | `header.activity_id` (case-insensitive GUID string) | `"{...}"` or `["{...}", "{...}"]` |

### Property predicates

Each predicate is an object (or array of objects) with `name`, `value` and `type`. All three keys are required, and `type` must be one of `STRING`, `STRINGA`, `STRINGW`, `INT8`, `UINT8`, `INT16`, `UINT16`, `INT32`, `UINT32`, `INT64`, `UINT64`, `FLOAT`, `DOUBLE`, `BOOLEAN`, `BINARY`, `GUID`, `FILETIME`, `SYSTEMTIME`, `SID`, `WBEMSID`, `POINTER` or `OTHER` (any letter case). A missing key, an unknown `type`, or a non-string `value` in a string predicate is a config error at startup (exit code 4, as in the original); the message names the trace, the filter group, the predicate and the problem. `type` is not otherwise used: values are compared as they appear in the output JSON.

```json
{ "name": "StatusCode", "value": 0, "type": "uint32" }
```

| Predicate | Match behaviour |
|---|---|
| `property_is` | Equality of the JSON value; numbers are compared as floating point. |
| `property_equals` | Case-sensitive string equality. |
| `property_iequals` | Case-insensitive string equality. |
| `property_contains` | Case-sensitive substring. |
| `property_icontains` | Case-insensitive substring. |
| `property_starts_with` | Case-sensitive prefix. |
| `property_istarts_with` | Case-insensitive prefix. |
| `property_ends_with` | Case-sensitive suffix. |
| `property_iends_with` | Case-insensitive suffix. |

The string predicates need a string `value` and only match properties that are strings in the output JSON. A missing property never matches.

Two conditions that must both hold (`all_of`):

```json
"all_of": {
  "property_is": { "name": "StatusCode", "value": 0, "type": "uint32" },
  "property_icontains": { "name": "FileName", "value": "\\Windows\\", "type": "string" }
}
```

Several conditions of the same kind use an array:

```json
"all_of": {
  "property_icontains": [
    { "name": "FileName", "value": "\\Windows\\", "type": "string" },
    { "name": "FileName", "value": ".dll", "type": "string" }
  ]
}
```

### General-purpose predicates

| Predicate | Type | Description |
|---|---|---|
| `any_field_contains` | string or string[] | Case-insensitive substring search over property **names** and string property **values** (not the header). Each string is a separate predicate, so strings are AND-ed in `all_of` and OR-ed in `any_of`. |
| `max_events_total` | u64 | Passes the first N events evaluated by this predicate. |
| `max_events_id` | object or object[] | `{ "id_is": <event_id>, "max_events": <N> }`. Passes the first N events with that event ID. Events with any other ID fail this predicate, so use it in `any_of`, or alone, rather than in `all_of` with other IDs. |

### Process-name predicates

| Predicate | Type | Description |
|---|---|---|
| `process_name_contains` | string or string[] | The resolved process image path contains any of the strings (case-insensitive). |
| `process_name_is` | string or string[] | The resolved process image path equals any of the strings (case-insensitive). Compare with the full path, as a DOS path (`C:\Windows\System32\whoami.exe`) or an NT device path (`\Device\HarddiskVolume3\Windows\System32\whoami.exe`); both match the same process. A bare file name never equals a full path: use `process_name_contains` for that. |
| `process_name_pid_property` | string | Not a predicate: the property to read the PID from instead of the header PID. Accepts numbers and strings (`"1234"`, `"0x4D2"`). If it is set in any group, it applies to all `process_name_*` predicates of the trace. |

If the process name cannot be resolved the predicate is false (so it passes in `none_of`).

PID source, in order:

1. `properties[process_name_pid_property]`, if configured and present.
2. `header.process_id`, if valid (not `0` or `0xFFFFFFFF`, with a valid thread ID).
3. `header.correlation_process_id`, after StackWalk correlation.

Names and command lines come from a PID cache filled by the internal `<session_name>-ProcessCache` (user-mode) and `<session_name>-ProcessCacheKernel` (kernel `process` class) sessions (see [Process Identity Enrichment](#process-identity-enrichment)). ETW reports image names as NT device paths (`\Device\HarddiskVolumeN\...`). Sealighter converts them to DOS paths (`C:\Windows\...`) when it caches them, using a drive-letter map built once at startup (`GetLogicalDriveStringsW` + `QueryDosDeviceW`), so `enriched_process_name` is a DOS path too. The same conversion is applied to configured `process_name_*` values, and matching is case-insensitive. Drives mounted after startup and devices without a drive letter (for example network redirector paths) keep their NT form. When ETW reports only a short image name (not a path; the kernel `process` class's `ImageFileName` is always one), sealighter queries the live process once to get the full path when it registers the entry, and keeps the short name when the process is already gone (a short name never replaces a full path). On a cache miss the lookup queries the process directly (`OpenProcess` + `QueryFullProcessImageNameW`) and caches the result; this can happen on the event callback thread.

When a kernel trace has stack correlation enabled and the header PID is invalid, `process_name_*` and `command_line_*` filters (and header enrichment) are deferred until the StackWalk record supplies `correlation_process_id`. If `process_name_pid_property` or `process_command_line_pid_property` resolves on the event, the filter runs immediately. If no StackWalk record arrives within 2 s, an event with a deferred process-identity filter is dropped (debug log), not guessed.

### Command-line predicates

| Predicate | Type | Description |
|---|---|---|
| `command_line_contains` | string or string[] | The resolved command line contains any of the strings (case-insensitive). An array is an OR: one match is enough. |
| `command_line_is` | string or string[] | The resolved command line equals any of the strings (case-insensitive). An array is an OR. |
| `process_command_line_pid_property` | string | Not a predicate: the property to read the PID from for command-line predicates. Read per filter group: put it in the group whose command-line predicate should use it. Falls back to `process_name_pid_property`, then the header / correlation PID. |

Array values of `process_name_contains` / `process_name_is` are likewise an OR.

Command lines come from the PID cache, which the kernel `process` class session `<session_name>-ProcessCacheKernel` fills at process creation (opcode 1) and at its start-up rundown (opcode 3, DCStart). That source is reliable even for processes that exit immediately. When it is not available (see [Process Identity Enrichment](#process-identity-enrichment)), or the process was never seen, the command line comes from a live `NtQueryInformationProcess` (`ProcessCommandLineInformation`) lookup made when the event is handled, and is cached after the first hit. If the cache has no value yet and the live lookup fails (the process already exited), the lookup waits up to 1.5 s for `-ProcessCacheKernel` to register the PID (see [Process Identity Enrichment](#process-identity-enrichment)). Observed on Windows Server 2022 (build 20348): the user-mode Kernel-Process `ProcessStart` (v3) and `ProcessRundown` (v1) carry no `CommandLine` property, so only the kernel `process` class can supply it from the event; a live lookup cannot see a process that has already exited. Command lines of any length up to 1 MiB are supported (the lookup retries with a larger buffer when the initial 4096-byte one is too small).

## Output Shape

Each event is one JSON object:

```json
{
  "header": {
    "event_id": 1,
    "event_name": "",
    "task_name": "ProcessStart",
    "thread_id": 4321,
    "timestamp": "2026-01-01T12:00:00.123456789Z",
    "event_flags": 0,
    "event_opcode": 0,
    "event_version": 3,
    "process_id": 1234,
    "provider_name": "Microsoft-Windows-Kernel-Process",
    "provider_guid": "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}",
    "activity_id": "{00000000-0000-0000-0000-000000000000}",
    "trace_name": "ProcTrace01"
  },
  "properties": { }
}
```

(Values are illustrative.) `property_types` is not written by default; with `--property-types` on the command line every event also has a `property_types` object next to `properties` (see below). Optional fields:

- `header.provider_name` and `header.task_name` come from the event schema and stay `""` when no schema is available. With `dump_raw_event` the schema is not looked up: `provider_name` is then the provider as written in the config (the kernel class name or the user provider name; empty when the config gives a GUID) and `task_name` stays `""`.
- `header.timestamp` is RFC 3339, converted from QPC ticks using a clock anchored at startup. Tapped sessions that deliver FILETIME values are formatted directly.
- `stack_trace`: array of strings. Without symbol resolution each entry is `0x<ADDR>`; with it, `0x<ADDR> -> <symbol>`, or plain `0x<ADDR>` when the address does not resolve.
- `header.correlation_process_id` / `header.correlation_thread_id`: set for kernel events with invalid header IDs after StackWalk correlation.
- `header.enriched_process_name` / `header.enriched_process_command_line` and `properties.enriched_*_<field>`: see [Process Identity Enrichment](#process-identity-enrichment).
- `header.buffered_count`: only on events written by a buffer flush (the timed flush or the shutdown flush).
- `raw`: lowercase hex of `UserData`, when `dump_raw_event` is set. Nothing is parsed in that mode, so `properties` is an empty object (and `property_types`, with `--property-types`).
- `properties.RelatedActivityId` (and, with `--property-types`, its `property_types` entry) when the event has a related activity ID.

Property parsing is best effort. Sealighter first probes about 60 well-known property names (string, GUID, pointer, bool, integer, float, binary, in that order), then serializes the remaining schema properties. A field that cannot be parsed is skipped. Every event has a `properties` object, and with `--property-types` a `property_types` object too (it is never written otherwise; sealighter still uses it internally for pointer symbolization, filters and enrichment). They are empty when nothing could be parsed (events whose schema cannot be resolved, `dump_raw_event`), except for the Object Manager `DuplicateHandle` event (opcode 34), which has a built-in layout. `property_types` (only with `--property-types`) holds sealighter's own labels, not ETW in-types; the labels below appear only with that flag. From the code, the labels that can occur are `STRING`, `GUID`, `POINTER` (a `0x...` hex string), `POINTER_SYMBOL` (a pointer resolved to `module!symbol+offset`), `BOOLEAN`, `UINT64`, `INT64`, `DOUBLE`, `UINT16`, `UINT8`, `BINARY`, `NULL`, `ARRAY`, `OBJECT`, plus `TOKEN_GROUPS` and `TOKEN_TRUST_LEVEL` with `decode_token_groups`. Integer properties that the serializer fills in are labelled only `UINT64` or `INT64` (by JSON value, not by ETW width), and in the probe pass every 4 or 8 byte value is read as a pointer first, so it is labelled `POINTER`. `UINT32` appears only in the built-in `DuplicateHandle` layout (`SourceHandle`, `TargetHandle`, `TargetProcessId`); `INT8`, `INT16`, `INT32` and `FLOAT` are not produced.

For classic EventLog-channel providers (for example Service Control Manager), sealighter decodes the classic event data after parsing. `header.event_id` is then the real event ID from the payload (for example `7045`), not the raw record ID (`0`), and the header gains a `header.classic` object:

```json
"classic": {
  "time_created": 133000000000000000,
  "real_event_id": 7045,
  "qualifier": 16384,
  "source_name": "Service Control Manager",
  "sid_string": "S-1-5-18",
  "raw_sid": "010100000000000512000000",
  "channel": "",
  "event_message": "A service was installed in the system. ..."
}
```

`time_created` is a FILETIME from the payload; `raw_sid` is lowercase hex. `header.classic` exists only for classic events; other events keep the record ID in `header.event_id`.

- `channel` is `""` on every classic event: the classic payload carries no channel name and the schema lookup does not supply one. Do not rely on it.
- `event_message` is the message template with unexpanded `%1`, `%2`, ... placeholders. The replacement strings are in `properties`.
- `properties` uses the schema's property names where the schema-based pass can serialize the event (7045: `ServiceName` holds the service **display name**, `ImagePath`, ...). For some events (observed for 7036 and 7000) that pass yields nothing; `header.classic` is then still written from the payload metadata, and `properties` holds the replacement strings decoded from the raw payload as `param1`, `param2`, ... (type `STRING`). For 7036 these are the service name and the new state (`running` / `stopped`). Binary data that follows the strings in the payload is not decoded.

`event_id_is`, `max_events_id` and `buffers[].event_id` are evaluated after parsing (sealighter installs no kernel-level event ID filter), so they match classic events by the real ID. Other predicates, including `opcode_is`, use the raw header values. `any_field_contains` searches `properties` only, so `header.classic` cannot be filtered on. Example: a trace entry for the Service Control Manager by GUID with `{"provider_name":"{555908D1-A6D7-4695-8E1E-26931D2012F4}","filters":{"any_of":{"event_id_is":[7045]}}}`.

## Process Identity Enrichment

Sealighter can resolve PIDs to process image paths and command lines and write them into the emitted JSON, using the same PID cache as the `process_name_*` / `command_line_*` filters.

### Config fields (on a `user_traces` or `kernel_traces` entry)

| Field | Type | Description |
|---|---|---|
| `enrich_process_name` | bool | Resolve the effective header PID and write the result to `header.enriched_process_name`. The effective PID is `header.process_id` when valid, otherwise `header.correlation_process_id`. |
| `enrich_process_name_fields` | string[] | Property names whose values are PIDs. Each result is written to `properties.enriched_process_name_<field>`. |
| `enrich_process_command_line` | bool | Same as `enrich_process_name`, for `header.enriched_process_command_line`. |
| `enrich_process_command_line_fields` | string[] | Same as `enrich_process_name_fields`, for `properties.enriched_process_command_line_<field>`. |

PID values may be numbers or strings (`"1234"`, `"0x308"`). Nothing is written when the PID cannot be resolved.

When any enrichment field or process-identity filter is set on any trace, sealighter starts two internal sessions:

- `<session_name>-ProcessCache` (user-mode): Kernel-Process, keyword `0x10`, event IDs 1 (`ProcessStart`) and 15 (`ProcessRundown`), followed by a `CAPTURE_STATE` request. It supplies the full image path; on current builds these events carry no command line. The rundown fills the cache with already-running processes before the first event arrives.
- `<session_name>-ProcessCacheKernel` (NT Kernel Logger, `process` class only): opcode 1 (start) and opcode 3 (DCStart, delivered automatically when the session starts; no `CAPTURE_STATE` needed) register `ProcessId`, `CommandLine` and the short `ImageFileName`. Opcodes 2 and 4 (end) are ignored. It is started in addition to a `<session_name>-Kernel` session, even when the config already has a kernel_traces `process` trace.

Slot cost and fallback: kernel logger sessions are scarce system-wide (about 8, with some taken by the OS or other tools), and `-ProcessCacheKernel` uses one of them (so a config with `kernel_traces` uses two, three with a remote symbol session). It is started last, after the owned, tapped and `<session_name>-Kernel` sessions, so with a single free slot your own `kernel_traces` session gets it and the optional cache session is the one that falls back. If it cannot be started (slots exhausted, or no Administrator rights), sealighter logs one warning and continues with the user-mode cache only, which is the previous behaviour: command lines then come from live lookups and are missing for processes that already exited. If your own kernel session cannot start because no slot is free, the error says so and points to `logman query -ets` to find the sessions holding them.

Waiting for the cache: the cache sessions flush their real-time buffers on their own 1 s timers, so the cache entry of a new process can arrive up to about a second after the start event that is being enriched or filtered, and a live lookup fails once the process has exited. When the cache has no value and the live lookup fails, the lookup therefore waits until the cache session registers that PID, for at most 1.5 s (command lines only when `-ProcessCacheKernel` is running; names when either cache session is running). The wait blocks the processing thread of the session whose event is being handled, so a burst of new short-lived processes delays that session's events by up to about 1.5 s per process but loses none (events queue in the ETW buffers; raise `buffer_size` / `maximum_buffers` for very busy providers). A PID whose wait timed out (a protected process, or one never seen) is not waited for again for 10 s, and processes that were already running when sealighter started (rundown entries) are never waited for. At shutdown every pending wait is aborted and later lookups only check the cache once, so the events still buffered in the sessions drain without waiting per event.

Both sessions deliver a start event for a new process, in either order and up to about a second apart, and a start event handled by one of your traces is a third source. The cache therefore never relies on arrival time. Each entry is a process generation (one owner of a PID), identified by the timestamp of its start event: the two cache sources share no identifying field (the kernel `process` class has `UniqueProcessKey`, Kernel-Process has `ProcessSequenceNumber`/`CreateTime`), but the kernel logs the start events of one create at the same moment on one clock, so their timestamps agree within a few milliseconds, while two owners of a PID are at least a process lifetime apart.

- A start event whose timestamp is within 20 ms of an existing generation of that PID merges into its entry, in either order and however late it is delivered: empty fields are filled, a full image path replaces a short file name (a short file name never replaces a full path) and a command line is set when provided. A start event of a different generation gets its own entry: a newer one never inherits the previous process's name or command line, however short the gap between the two owners, and a late-delivered older one is kept below the newest entry and never changes it. Up to 8 generations per PID are kept; entries without a timestamp (created by a live lookup or a rundown) count as the oldest generation.
- A Microsoft-Windows-Kernel-Process start event (event ID 1) handled by any of your traces opens its generation in the cache (stamped with its own header timestamp) before the event's own filters and enrichment run, with the same rule as above: it merges into the entry a cache session already delivered instead of wiping it, and it leaves a newer owner alone when the handler lags behind the cache sessions. The cache sessions flush on their own 1 s timers and may deliver the new process only after the start event, so without this the start event of a reused PID would be filtered and enriched with the previous owner's command line or name. The event's own `ImageName` is registered at once (so `process_name_*` filters on the start event see the new name); the command line is not in the event, so the lookup finds none, tries the live query and then the bounded wait for the cache sessions described above. No process stop events are used: the entry of an exited process stays until its generation is dropped from the history. This applies when the trace parsed the event's properties (not with `dump_raw_event`, which leaves `properties` empty).
- Filters and `enrich_*` fields resolve the generation that owned the PID when the event being handled was logged (its header timestamp), not the newest one, and a live lookup is rejected when that process was created after the event. A handler that lags behind the cache sessions (output delay under load) therefore never reads the name or command line of a later process that reused the PID; an event older than every known generation of its PID resolves to nothing.
- A rundown event only fills fields that are still empty (and upgrades a short file name to a full path) in the generation that was running at its time; it never overwrites an existing value and never lands on a newer owner of the PID.
- Entries are not removed when processes exit (memory grows with the number of distinct PIDs seen, at most 8 generations each). Remaining limitations: if the start event is never seen (the process started before sealighter and has no rundown entry), its identity comes from the live lookup at the time the event is handled. Two owners of one PID whose start events are less than 20 ms apart would be treated as one generation.

> **Kernel traces without stack correlation:** classic kernel events such as `image_load` DCStart carry the PID in a `ProcessId` property, while `header.process_id` is `0xFFFFFFFF`. Use `enrich_process_name_fields: ["ProcessId"]`, or enable stack correlation so `enrich_process_name: true` can use the correlated PID.

### Example

```json
{
  "trace_name": "ThreatIntelEnriched",
  "provider_name": "Microsoft-Windows-Threat-Intelligence",
  "tap_session": "ExampleTapSession",
  "enrich_process_name": true,
  "enrich_process_name_fields": ["CallerProcessId", "TargetProcessId"]
}
```

Output (abbreviated):

```json
{
  "header": {
    "process_id": 1234,
    "enriched_process_name": "C:\\Windows\\System32\\svchost.exe"
  },
  "properties": {
    "CallerProcessId": 5678,
    "enriched_process_name_CallerProcessId": "C:\\Windows\\System32\\lsass.exe",
    "TargetProcessId": 9012,
    "enriched_process_name_TargetProcessId": "C:\\Windows\\System32\\notepad.exe"
  }
}
```

Enrichment runs after filtering and buffering, so dropped or buffered events are not enriched.

## Tapped Sessions

`tap_session` on a `user_traces` entry attaches to an existing ETW session (`OpenTraceW`) instead of using the owned session:

```json
{
  "trace_name": "ThreatIntelTrace",
  "provider_name": "Microsoft-Windows-Threat-Intelligence",
  "tap_session": "ExampleTapSession"
}
```

- Sealighter only consumes. It does not enable the provider on a tapped session, so `keywords_any`, `keywords_all`, `level`, `trace_flags`, `enable_ex2_keywords` and `capture_state` have no effect there; you receive what the session owner enabled. `resolve_symbols` on a tapped session logs a warning at startup (symbols depend on how the owner configured the session: stacks only exist if the owner enabled them). `report_stacktrace` does not enable stacks either, but it decides whether captured stacks are parsed and written to `stack_trace` (default `false`: not emitted).
- Entries with the same `tap_session` share one connection. A `tap_session` that is not running when sealighter starts aborts the whole run with exit code 11 (`Cannot tap ETW session '<name>': no such session is running`) before any session is created, even when other owned or tapped sessions are configured. A tap that fails after that check is handled by cause. `Access is denied` (no Administrator rights) when connecting, or on the session's processing thread (`Error processing events from session '<name>': Access is denied. Administrator rights are required ...`), ends the run with exit code 11. Any other error on the processing thread of a tapped session ends the run with exit code 15; the shutdown flush still runs. Any other failure to connect is logged as a warning, and the other sessions keep running. Sealighter waits up to 0.5 s after connecting so a refused tap is reported instead of the `running` line.
- Tapped sessions are not stopped at shutdown; the connection is closed.

## SecurityTrace Bypass (Threat Intelligence Provider)

Some ETW AutoLogger sessions subscribe to privileged providers — most notably
`Microsoft-Windows-Threat-Intelligence` — with **SecurityTrace** protection.
Windows denies any non-PPL process from querying these sessions via
`ControlTraceW`, which causes `OpenTraceW` (used internally by `tap_session`)
to fail with `ERROR_ACCESS_DENIED`.

Sealighter implements the bypass technique described in the
[OriginHQ SecurityTrace blog post](https://www.originhq.com/blog/securitytrace-etw-ppl)
(credit: Connor McGarr / [@33y0re](https://twitter.com/33y0re)):
before attaching to the session it patches `sechost.dll!ControlTraceW`
with an absolute jump (14 bytes on x64, 16 bytes on ARM64) that intercepts
`EVENT_TRACE_CONTROL_QUERY` calls and returns session properties reconstructed
from the AutoLogger registry key — bypassing the kernel access check entirely.
The hook stays active for the entire tapped-session lifetime (including
`ProcessTrace`) and is removed on shutdown.

### Prerequisites

1. **Administrator privileges** — required to read the AutoLogger registry key
   and to write-patch `sechost.dll` in the current process's address space.
2. **AutoLogger registry key** — import [`threat_intel_auto_logger.reg`](threat_intel_auto_logger.reg)
   from this repository (run as Administrator). The provider subkey sets
   `EnableProperty` to `EVENT_ENABLE_PROPERTY_STACK_TRACE` (`0x4`), so Threat
   Intelligence events include a kernel stack. The SecurityTrace bypass cannot
   turn this on after the session is already running.
3. **Reboot** — the AutoLogger session (`0MyThreatIntelTrace`) must already be
   running. Windows starts it automatically at boot once the registry key is
   present. `EnableProperty` is read only at that start, so a reboot is required
   after changing the key.
4. **64-bit Windows** — x64 or ARM64 (`aarch64-pc-windows-msvc`). The hook
   overwrites the start of `ControlTraceW` with an absolute indirect jump.

### Setup steps

```powershell
# 1. Import the AutoLogger registry key (run as Administrator)
reg import .\threat_intel_auto_logger.reg

# 2. Reboot so the AutoLogger session is started at boot-time by Windows

# 3. Run sealighter with the bypass config (as Administrator)
.\sealighter.exe .\example_config_ti.json
```

Stacks arrive as `EVENT_EXTENDED_ITEM_STACK_TRACE64` extended data. Sealighter
writes them to `stack_trace` while parsing the event. They are kernel frames
from the notify routine that logged the event. `report_stacktrace` on a tapped
session does not request them; that flag is applied only when Sealighter starts
the session itself.

### Config

Set `security_trace_bypass: true` together with `tap_session` pointing at
`0MyThreatIntelTrace`:

```json
{
  "session_properties": {
    "session_name": "Sealighter-Trace",
    "output_format": "stdout"
  },
  "user_traces": [
    {
      "trace_name": "ThreatIntelTrace",
      "provider_name": "Microsoft-Windows-Threat-Intelligence",
      "tap_session": "0MyThreatIntelTrace",
      "security_trace_bypass": true,
      "keywords_any": 18446744073709551615,
      "enrich_process_name": true
    }
  ]
}
```

> **Note on event parsing:** Threat Intelligence events are manifest-less. If
> properties appear empty, add `"dump_raw_event": true` to inspect the raw
> `UserData` bytes, then use the
> [TDH API](https://learn.microsoft.com/en-us/windows/win32/etw/retrieving-event-data-using-tdh)
> to implement full schema-based parsing.

## Token Group Decoding

With `decode_token_groups: true`, sealighter decodes raw token structures in event properties into structured JSON. Decoding is keyed on property names, not on a provider or event ID; the Threat Intelligence provider (event ID 36 in [`advanced/example_config_token_groups.json`](advanced/example_config_token_groups.json)) emits them. A property is decoded only if it is a `0x...` hex string; the entry count is read from the matching `<field>Count` property (`PreviousTokenGroupsCount`, etc.).

| Field | Structure | Output shape |
|---|---|---|
| `PreviousTokenGroups` | `SID_AND_ATTRIBUTES[]` | `{ sid, attributes, flags }` per entry |
| `CurrentTokenGroups` | `SID_AND_ATTRIBUTES[]` | `{ sid, attributes, flags }` per entry |
| `PreviousTokenTrustLevel` | SID array | `{ sid }` per entry |
| `CurrentTokenTrustLevel` | SID array | `{ sid }` per entry |

`flags` lists the `SE_GROUP_*` bits set in `attributes`: `MANDATORY`, `ENABLED_BY_DEFAULT`, `ENABLED`, `OWNER`, `USE_FOR_DENY_ONLY`, `INTEGRITY`, `INTEGRITY_ENABLED`, `RESOURCE`, `LOGON_ID`. With `--property-types`, the `property_types` entry becomes `TOKEN_GROUPS` or `TOKEN_TRUST_LEVEL`.

Example output:

```json
"PreviousTokenGroups": [
  { "sid": "S-1-5-18",     "attributes": 0,  "flags": [] },
  { "sid": "S-1-5-32-544", "attributes": 14, "flags": ["ENABLED_BY_DEFAULT", "ENABLED", "OWNER"] },
  { "sid": "S-1-1-0",      "attributes": 7,  "flags": ["MANDATORY", "ENABLED_BY_DEFAULT", "ENABLED"] },
  { "sid": "S-1-5-11",     "attributes": 7,  "flags": ["MANDATORY", "ENABLED_BY_DEFAULT", "ENABLED"] },
  { "sid": "S-1-16-16384", "attributes": 96, "flags": ["INTEGRITY", "INTEGRITY_ENABLED"] }
]
```

## Symbol Resolution

With `resolve_symbols: true`, sealighter symbolizes `stack_trace` frames and pointer-typed properties (from the well-known-name pass). Properties named in `symbol_resolve_fields` are also symbolized when the value is a number (`u64`, or `i64 >= 0`), a hex string (`"0x..."`), or a decimal string. Resolved values are written as `0x<ADDR> -> <symbol>`; the type in `property_types` (with `--property-types`) becomes `POINTER_SYMBOL` for `symbol_resolve_fields` entries.

Symbols are resolved last. An event is parsed with every address as plain hex (`stack_trace` frames, pointer-typed properties, `symbol_resolve_fields`), then filtered, buffered and enriched, and only an event that is about to be written is symbolized. For kernel events with stack correlation that is when the StackWalk record arrives and the event is emitted (StackWalk records without a pending event, and events a deferred filter rejects, cost no lookups); for buffered groups it is when the group is flushed (every `buffering_timout_seconds` and at shutdown). Events dropped by a filter or suppressed by buffering never reach the resolver. As a consequence `filters` and `buffers[].properties_to_compare` see pointer properties and `stack_trace` frames as hex (`0x7FFD1234ABCD`), never as `0x... -> symbol`; a predicate on symbol text does not match. The written output is the same as before.

Results are cached per address (successful lookups only; the cache is emptied when it reaches 262,144 entries). Lookups run on the ETW callback thread. Local DbgHelp lookups are serialized; remote lookups use a per-module symbol table (see the remote-mode steps below) and do not take a global lock.

### Local mode (neither `symbol_resolve_pid` nor `symbol_resolve_process`)

- DbgHelp is initialized for **sealighter's own process** (`SymInitialize` with `fInvadeProcess = true`), then every loaded kernel driver is registered at its runtime base (`EnumDeviceDrivers`; needs Administrator, otherwise a warning is logged and kernel addresses stay unresolved).
- User-mode addresses are therefore looked up against the modules loaded in sealighter, not in the process that produced the event.
- Output format: `name+0xDISP` (no module name; displacement always printed), for example `0x7FF8A1B2C3D4 -> NtOpenKeyEx+0x14`.
- DbgHelp only downloads PDBs for `SRV*` entries when `symsrv.dll` is in the same directory as the loaded `dbghelp.dll`. Without it, frames resolve to nearest export names only (see [Symbol resolution notes](#symbol-resolution-notes)).

### Remote mode (`symbol_resolve_pid` or `symbol_resolve_process`)

The target is either a PID (`symbol_resolve_pid`) or a process image name (`symbol_resolve_process`). The two are mutually exclusive; a config that sets both fails validation with an error naming both keys (exit code 4).

`symbol_resolve_process` is resolved to a PID once at startup, before any ETW session is started, from a Toolhelp snapshot of the running processes. The value is compared with the executable file name (no directory) of each process, case-insensitively and as a whole name: `"lsass.exe"`, `"LSASS.EXE"` and `"lsass"` all match `lsass.exe`, while `"lsa"` or `"ass.exe"` match nothing (no substring matching). From there the PID goes through exactly the same path as `symbol_resolve_pid`. It is only looked up when some provider sets `resolve_symbols`.

| Matching processes | Result |
|---|---|
| none | Startup aborts with exit code 4: `no running process named 'x' found for symbol_resolve_process`. |
| one | Its PID is used and logged at info level (`Resolved symbol_resolve_process to a PID`). |
| several, stdin and stderr are a console | An interactive list (arrow keys, Enter) sorted by PID shows the PID, parent PID, process start time (UTC) and full image path where they can be read. The highlighted default is `Cancel`, so Enter alone never picks a process; cancelling (or Esc) aborts startup with exit code 4. |
| several, no console (piped or redirected stdin or stderr, services, agents) | No prompt. Startup aborts with exit code 4 and an error that lists the candidate PIDs and tells you to set `symbol_resolve_pid` instead. |

A PID is only a snapshot: if the process restarts after startup, remote symbolization keeps using the PID that was chosen at startup, as with `symbol_resolve_pid`. Only the interactive list opens a process (`PROCESS_QUERY_LIMITED_INFORMATION`, to read each candidate's path and start time); nothing is read from process memory.

Sealighter does not read the target process's memory or open it for symbol resolution. It rebuilds a module list from ETW and disk:

1. An internal kernel session `<session_name>-SymbolModules` enables `image_load` and `process`. Rundown DCStart events (opcode 3) for the target PID give each module's base, size and file name at startup. Afterwards the module list stays current from live image Load (opcode 10) and Unload (opcode 2) events of that PID: an unloaded module stops resolving, and a different image mapped at the same or an overlapping address replaces the old one. Process Start events for the target PID drop modules announced before them, which handles PID reuse. Process module ranges use the event `ImageSize` (the PE `SizeOfImage` of the file if the event reports 0).
2. Each file name (`\??\`, `\SystemRoot\`, `\Device\HarddiskVolumeN\...` forms) is converted to a DOS path. A module whose file does not exist is skipped (debug log).
3. The PDB name, GUID and age are read from the PE file's CodeView record **on disk**. The on-disk file must therefore match the image mapped in the target.
4. Kernel drivers from `EnumDeviceDrivers` are added to a separate kernel module list; their ranges use the PE `SizeOfImage` of the driver file.
5. Startup waits up to 5 s for the module list to stop growing (500 ms quiet period), then downloads PDBs for all registered modules (60 s limit). Failures are logged as warnings and tracing continues with a partial cache. If the limit is hit the log says `PDB prefetch timed out after 60 s: C cached, D downloaded, M missing (HTTP 404), R refused (HTTP 401/403/410), T transient (will retry later, next in ...); P more PDBs keep downloading in the background ...` (the counts by reason are described under step 7; `P` counts PDBs still in flight); on a cold cache and a modest link this is the normal outcome, and frames in modules whose PDB is not cached yet print as plain hex until it is. When the prefetch finishes in time the log says `PDB prefetch complete: <the same counts>` with the fields `downloaded`, `cached`, `missing`, `refused`, `transient` and `elapsed_ms`. Every failed PDB also gets its own warning `PDB prefetch failure` with the HTTP status or network error, the reason class and when the next attempt is allowed. PDBs for modules loaded after startup are downloaded in the background, one at a time, the first time the module is seen (each PDB is attempted once per run). Addresses in such a module print as plain hex until the PDB is cached, then resolve on later lookups.
6. At resolve time the address is matched to a module (`O(log n)` lookup in the module list), converted to an RVA (`address - base`), and looked up in that module's symbol table (`symbol_finder::SymbolTable`). The table (public, procedure and data symbols of the cached PDB) is read lazily on the first lookup inside the module, not at startup, and kept for the run; every later lookup is a binary search. `symbol_finder::resolve_rva` would reopen and scan the whole PDB for every address, which costs milliseconds to seconds per address, so it is not used on the hot path. A module whose PDB is not cached is checked again after 1 s; an unreadable PDB logs a warning and is retried after 30 s.
7. Startup progress is logged at info level with timings: `Remote symbol startup: module rundown wait finished`, `... kernel module registration finished`, `PDB prefetch starting` (modules, unique PDBs, how many are `cached`, `known_missing` (HTTP 404), `known_refused` (HTTP 401/403/410), `backing_off` (earlier temporary failure, not yet due) and `to_download`), `PDB prefetch complete` and `Remote symbol startup: PDB prefetch finished`, each with `elapsed_ms`. With a fully cached target only the rundown wait (about 1 to 2 s), reading each module's PE header and one file check per PDB remain.

   **Failure memory.** Failed PDB downloads are remembered across runs in `<symbol cache>/.missing/`, one small text file per PDB (`<pdb name>.<signature>`), so a new run does not ask again and spend the 60 s budget on answers that will not change. The startup prefetch and the background download of late-loaded modules both read and update these entries:

   | Failure | Remembered |
   |---|---|
   | HTTP 404 (not on the symbol server: third-party and virtualisation drivers) | 24 hours |
   | Refused: HTTP 401, 403 or 410 (for example `gpapi.pdb`) | 24 hours |
   | Temporary: timeout, connection error (`error sending request ...`), HTTP 5xx, 429 or 408, empty download, any other unclassified failure | Backoff: not requested for 5 minutes after the first failure, 30 minutes after the second consecutive one, 24 hours after the third and every later one |

   A successful download deletes the entry and resets the count; a PDB that is in the cache is never held back by an entry. Entries written by older versions (empty files, meaning HTTP 404) are still honoured for 24 hours from their modification time; an unreadable entry is ignored and overwritten by the next failure. At startup only failures that finish within the 60 s budget are recorded; PDBs still downloading when the budget ends are not. **To force a retry, delete `<symbol cache>/.missing/`** (or a single file in it).
8. Ctrl+C is honoured during this startup: the rundown wait, kernel module registration and PDB prefetch (steps 4 and 5) run on a worker thread, and a Ctrl+C abandons them immediately instead of waiting for the 60 s budget. The abandoned downloads are dropped when the process exits (PDBs already written stay in the cache), and `<session_name>-SymbolModules` is stopped with the other sessions. Without Ctrl+C the prefetch keeps its full 60 s budget and its messages.

Output format: `module!name+0xdisp`, for example `0x7FFD1234ABCD -> ntdll!NtOpenKeyEx+0x14`; the `+0xdisp` part is omitted when the displacement is 0. Addresses outside every registered module are written as plain hex.

Limitations:

- Only a single target process is supported (`symbol_resolve_pid` is one number; `symbol_resolve_process` is resolved to one PID). It applies to all events and traces with `resolve_symbols`. User-mode addresses from other processes are interpreted against the target's module list; kernel addresses work regardless.
- Late-loaded modules are identified from the file on disk, not process memory; a file replaced while mapped, or deleted before the Load event is processed, resolves wrongly or not at all. A module whose PDB cannot be downloaded stays unresolved for the run.
- Unload matches the exact image base; an Unload with an unknown base is ignored.
- Only user-mode modules of the target are tracked after startup; kernel drivers are enumerated once (`EnumDeviceDrivers`) and drivers loaded later are not registered.
- Remote mode needs `symbol-finder` (see [Build](#build)).

Examples:

```json
{
  "resolve_symbols": true,
  "symbol_resolve_fields": ["Address", "SourceProcessStartKey", "TargetProcessStartKey"]
}
```

Local DbgHelp: [`example_config_symbols.json`](example_config_symbols.json) resolves the start addresses of Kernel-Process thread start events (event 3). Remote PDB resolution by process name, with no PID to look up (`symbol_resolve_process: "lsass.exe"`) on a tapped Threat Intelligence session: [`advanced/example_config_lsass_symbols.json`](advanced/example_config_lsass_symbols.json).

```json
{
  "session_properties": {
    "symbol_resolve_pid": 820,
    "symbol_cache_dir": "cache"
  },
  "user_traces": [
    {
      "trace_name": "TI",
      "provider_name": "Microsoft-Windows-Threat-Intelligence",
      "tap_session": "ExampleTapSession",
      "resolve_symbols": true,
      "symbol_resolve_fields": ["BaseAddress", "Address"]
    }
  ]
}
```

By process name (`session_properties` fragment; replaces `symbol_resolve_pid`):

```json
{
  "session_properties": {
    "symbol_resolve_process": "lsass.exe",
    "symbol_cache_dir": "cache"
  }
}
```

### Symbol resolution notes

- **PDB prefetch budget (remote mode).** About 250 PDBs are needed for a typical target (its modules plus roughly 175 kernel drivers). Measured on a slow VM link (about 50 PDBs per minute) the 60 s budget ran out on almost every cold-cache run, and startup then takes about 63 s. Tracing is not blocked: PDBs that did not finish keep downloading in the background and are used as soon as they are cached, and a following run starts with a fuller cache. Point `symbol_cache_dir` at a persistent directory (or pre-seed it) to avoid repeating the downloads. When the network is blocked, downloads hang instead of failing fast, so the whole 60 s budget is spent before tracing continues with unresolved (hex) frames; the failures that complete are remembered with a growing backoff (see step 7), so the next runs skip them. Third-party and virtualisation drivers without a public PDB are reported as per-PDB failures (HTTP 404) and stay unresolved; they do not block the rest.
- **Warm-cache startup (remote mode).** A start with every PDB cached took 32 to 38 s on a test VM (about 8 s expected). The likely cause is the PDBs the symbol server does not have or refuses (HTTP 404 for about 19 drivers, HTTP 403 for `gpapi.pdb`) and PDBs whose download failed with a connection error: each attempt builds a new HTTPS client and connection and was repeated on every start. 404 answers were remembered first; refusals (24 hours) and temporary failures (backoff of 5 minutes, 30 minutes, then 24 hours) are remembered too now (see step 7 above), so only the first runs pay for them. This explanation comes from reading the code, not from a measurement; the `elapsed_ms` values of the startup log lines show where the time goes on your machine.
- **Local DbgHelp mode needs `symsrv.dll` to download.** `_NT_SYMBOL_PATH` entries of the form `SRV*<cache>*<server>` only download and cache PDBs if `symsrv.dll` sits next to the `dbghelp.dll` that gets loaded. It is absent from `System32` on Windows Server editions: DbgHelp then never creates the cache directory and kernel and user frames resolve to nearest-export names only (for example `EtwWrite+0x28`, `setjmpex+0x8BD5`). Either install Debugging Tools for Windows (or the Windows SDK) and run a copy of `sealighter.exe` from the directory that holds its `dbghelp.dll` and `symsrv.dll`, or use remote mode, which has its own downloader and needs no extra files. With `symsrv.dll` present and a cold cache, startup registers about 175 kernel drivers and downloads their PDBs synchronously with no progress output: more than 10 minutes were observed on a slow link. Ctrl+C interrupts the wait (sealighter exits with code 0 in well under a second; no session was started yet); the download itself is only dropped at process exit. A warm cache starts in about 35 s. Pre-seed the cache or prefer remote mode on a cold cache.
- **Windows Server editions and domain controllers.** The two points above (no `symsrv.dll` in `System32`, slow cold-cache driver PDB download in local mode) are the Server-specific caveats seen during testing on a Windows Server 2022 domain controller. A domain controller has no local accounts, so run from a domain account that is an administrator: kernel traces, kernel stacks and kernel driver symbols need an elevated token.
- **Busy targets with remote symbols.** Earlier versions symbolized every event before the filters ran, and every lookup reopened and scanned the whole PDB. With remote symbols on a high-rate provider (observed with `Microsoft-Windows-Kernel-File` and a `process_id_is` filter that passed nothing) one thread then used 100 % of a core for events that were dropped anyway, output timestamps stopped advancing, and Ctrl+C discarded the backlog. Symbols are now resolved only for events that are written, and each module's symbols are read from its PDB once. Lookups still run on the ETW callback thread: with `resolve_symbols` on a high-rate provider the cost grows with the number of events that pass the filters, so keep the filters narrow, use `resolve_symbols` only on the traces that need it, and warm the PDB cache before tracing. Each module's first lookup also pays one PDB read (typically well under a second).

## Kernel Traces

Kernel traces use the NT Kernel Logger / system logger (classic ETW). They are configured under `kernel_traces`. All entries share one session named `<session_name>-Kernel`.

The kernel logger emits rundown events (DCStart, opcode 3) for state that already exists when the session starts, for example `image_load` for images already mapped. There is no `capture_state` field for kernel traces and sealighter does not mark these events; tell them apart by `header.event_opcode`.

### Provider names

| Name | Alias | Description |
|---|---|---|
| `process` | | Process create/exit |
| `thread` | | Thread create/exit |
| `image_load` | | DLL/EXE load/unload (includes DCStart rundown of loaded images) |
| `process_counter` | | Process performance counters |
| `context_switch` | | Thread context switches |
| `dpc` | | Deferred procedure calls |
| `interrupt` | | Hardware interrupts |
| `system_call` | | System calls |
| `disk_io` | | Disk I/O |
| `disk_file_io` | | Disk file I/O |
| `disk_init_io` | `disk_io_init` | Disk I/O init |
| `thread_dispatch` | | Thread dispatcher |
| `memory_page_fault` | | Memory page faults |
| `memory_hard_fault` | | Hard page faults |
| `virtual_alloc` | | Virtual memory allocation |
| `network_tcpip` | | TCP/IP network events |
| `registry` | | Registry operations |
| `alpc` | | ALPC |
| `split_io` | | Split I/O |
| `driver` | | Driver events |
| `profile` | | CPU sampling profile |
| `file_io` | | File I/O completion |
| `file_init_io` | | File I/O init |
| `debug_print` | | DbgPrint / debug output |
| `vamap_provider` | `vamap` | Virtual address map |
| `object_manager` | | Object manager handle events (enabled via `PERF_OB_HANDLE`) |

### Classes that share an event group

Several classes enable events of the same kernel event group (GUID), so the session delivers them together. Sealighter routes each event only to the traces whose class enables that event type (`header.event_opcode`), so an event is written once per matching `trace_name`, not once per trace of the group. The classes of a group and their event types:

| Group | Class: opcodes |
|---|---|
| FileIo | `file_init_io`: 64-75, 77 (create, cleanup, close, read, write, set/query info, delete, rename, directory enumeration/notification, flush, FS control); `file_io`: 76 (operation end); `disk_file_io`: 0, 32, 35, 36 (file names); `vamap`: 37-40 (map/unmap file) |
| Process | `process`: 1-4, 39; `process_counter`: 32, 33 |
| Thread | `thread`: 1-4; `thread_dispatch`: 50; `context_switch`: 36 |
| DiskIo | `disk_io`: 10, 11, 14; `disk_init_io`: 12, 13, 15, 16; `driver`: 34, 35, 37, 52, 53 |
| PageFault | `memory_page_fault`: 10-15; `memory_hard_fault`: 32; `virtual_alloc`: 98, 99 |
| PerfInfo | `system_call`: 51, 52; `profile`: 46; `interrupt`: 67; `dpc`: 66, 68, 69 |

The sets are the event types documented for each `EnableFlags` value in the Windows SDK. An opcode that none of the configured classes of its group lists (undocumented event types, for example FileIo 79, 84 and 86 on Windows Server 2022) is written once, for the first configured trace of that group. Configuring the same class twice (two `file_io` entries with different filters) delivers each of its events to both. Other classes are alone on their group and receive all of its events (`network_tcpip` covers both TCP and UDP).

### Example

```json
{
  "session_properties": { "session_name": "Sealighter-Trace" },
  "kernel_traces": [
    {
      "trace_name": "ImageLoadRundown",
      "provider_name": "image_load"
    },
    {
      "trace_name": "ProcessRundownKernel",
      "provider_name": "process"
    }
  ]
}
```

Kernel sessions require Administrator.

### Kernel stack trace correlation

Kernel events carry no stack inline. With `report_stacktrace` and a non-empty `report_stacktrace_opcodes`, sealighter:

1. Starts the kernel session with `EVENT_TRACE_FLAG_STACK_TRACING`.
2. Enables `SeSystemProfilePrivilege` and registers each `(provider, opcode)` pair with `TraceSetInformation(TraceStackTracingInfo)`.
3. Registers an internal callback for the kernel `StackWalk` event.
4. Holds every event of that provider (after filtering and buffering) until a `StackWalk` record with the same QPC timestamp arrives, then adds `stack_trace` and writes the event.

Run as Administrator.

Timestamps: sealighter uses `PROCESS_TRACE_MODE_RAW_TIMESTAMP` (ferrisetw fork), so event timestamps and the `EventTimeStamp` in the StackWalk payload are both QPC ticks. Pending events are matched by exact QPC equality, preferring the StackWalk `(process, thread, processor)` identity when several events share a tick.

**Header ProcessId / ThreadId.** For events such as `system_call`, the header often holds `4294967295` (`0xFFFFFFFF`). The StackWalk payload carries the real process and thread IDs; when the header IDs are invalid, sealighter writes them to `header.correlation_process_id` and `header.correlation_thread_id`. Process-identity filters and enrichment then use the correlated PID.

**Opcodes not in the list.** Every event of the provider is held, including opcodes you did not register. Those never receive a StackWalk record. They are released only after 2 s, and only when another event of a stack-tracing kernel trace arrives or at shutdown, and are written without `stack_trace`. Add an `opcode_is` filter that matches the registered opcodes (as [`advanced/example_config_kernel_stacktrace.json`](advanced/example_config_kernel_stacktrace.json) does) to avoid this.

**Opcodes that deliver no stacks.** `TraceSetInformation` accepts any `(provider, opcode)` pair and reports success, but the kernel only emits `StackWalk` records for opcodes that support stack capture. On a Windows Server 2022 test host `image_load` opcode 10 (Load) was accepted and produced events but never a `StackWalk` record, so each such event is written without `stack_trace` after the 2 s timeout. The `Event flushed without stack trace` warning is logged once per trace and opcode; further events of that trace and opcode are logged at debug level. Stacks were delivered for `process` opcode 1, `registry` opcodes 10 and 11, and `file_init_io` opcode 64 (FileIo Create). The provider matters: `file_io` only emits completion events (for example opcode 76), so opcode 64 on `file_io` matches nothing; use `file_init_io` for opcode 64.

**`SysCallAddress`.** `properties.SysCallAddress` is the address ETW recorded for the syscall handler and `stack_trace` frames are resolved separately; they can symbolize to different names. Both outputs contain the raw address (`0x... -> name`), so compare the hex values.

**Troubleshooting**

| Symptom | Likely cause |
|---|---|
| Warning `Emitted N event(s) without stack trace at shutdown (no StackWalk arrived)` (one line per trace, at Ctrl+C) | N pending events never matched a StackWalk record and were written without `stack_trace`; check the log for privilege or `TraceSetInformation` errors. |
| Warning `Event flushed without stack trace (StackWalk event never arrived)` (logged once per trace and opcode, later ones at debug level) | Same, after the 2 s timeout, the event's opcode is not in `report_stacktrace_opcodes`, or the opcode never gets a StackWalk record (for example `image_load` opcode 10). |
| Warning `report_stacktrace is true but report_stacktrace_opcodes is empty` | `report_stacktrace_opcodes` is empty; no stacks are captured. |
| `stack_trace` absent on all events | Not elevated, `SeSystemProfilePrivilege` could not be enabled, or `TraceSetInformation` failed. |
| `header.process_id` is `4294967295` | Expected for these providers; see `header.correlation_process_id`. |
| Event with a process-name or command-line filter never appears (debug log `Dropping event without StackWalk`) | The filter was deferred until a StackWalk record and none arrived within 2 s; check the opcode registration and privileges. |
| Stacks contain sealighter's own frames | sealighter does not exclude its own PID, so tracing all system calls includes its calls. |

Stacks can also be requested for `system_call` events at `SysCallEnter` (opcode 51); see [`advanced/example_config_kernel_stacktrace.json`](advanced/example_config_kernel_stacktrace.json) for the kernel stack trace config shape.

## Provider State Rundown (`capture_state`)

Some user-mode providers emit events describing their current state when asked. `Microsoft-Windows-Kernel-Process`, for example, emits a `ProcessRundown` event (event ID 15) for each running process.

`capture_state: true` on a `user_traces` entry requests this on an **owned** session. After the session and its event-processing thread are running, and after `enable_ex2_keywords` calls, sealighter for each such provider:

1. Calls `EnableTraceEx2(ENABLE_PROVIDER)` again with the entry's `keywords_any` (`0` if unset), `keywords_all` (`0` if unset), `level` and the same `EnableProperty` as the initial enable (`trace_flags` plus the stack-trace flag when `report_stacktrace` is set). The `enable_ex2_keywords` masks are not part of this call.
2. Calls `EnableTraceEx2(CAPTURE_STATE)`.

Rundown events arrive through the normal callback and pass through the same parsing, filters, buffers and enrichment as live events. Failures of either call are logged as warnings and the session keeps running.

- Tapped sessions ignore `capture_state` (sealighter has no control handle for them).
- Kernel traces have no `capture_state` field; see [Kernel Traces](#kernel-traces).
- There is no rundown marker in the output. For Kernel-Process, tell rundown from live events by `header.event_id` (`15` `ProcessRundown` vs `1` `ProcessStart`); a filter such as `event_id_is: [1, 2]` removes the rundown events. For kernel `image_load`, rundown is `header.event_opcode == 3` (DCStart).
- `header.timestamp` is the time the event was delivered, not the time of the underlying state change.

### Example

```json
{
  "session_properties": {
    "session_name": "Sealighter-Trace",
    "output_format": "stdout"
  },
  "user_traces": [
    {
      "trace_name": "ProcessRundown",
      "provider_name": "Microsoft-Windows-Kernel-Process",
      "keywords_any": 16,
      "capture_state": true
    }
  ]
}
```

This emits a `ProcessRundown` event for each running process, then live process events until the session ends.

## Buffering

For the original's buffering behavior, see also the original's documentation: [BUFFERING.md](https://github.com/pathtofile/Sealighter/blob/master/docs/BUFFERING.md).

Buffering suppresses repetitive events and reports each group once per flush interval, with a count.

Configure it with `buffers` (array) on a `user_traces` or `kernel_traces` entry:

| Field | Type | Description |
|---|---|---|
| `event_id` | u32 | `header.event_id` this rule applies to. |
| `max_before_buffering` | u32 | Number of events with this ID written normally before buffering starts. `0` buffers every event. |
| `properties_to_match` | string[] | Property names that define a group. Events whose listed properties have equal values (compared as JSON text; a missing property counts as empty) fall into the same group. |
| `fields` | any | Accepted and ignored, with one startup warning per trace. The original's documentation shows this key in its example, but its code reads `properties_to_match`; use `properties_to_match`. |

Behaviour:

- The pass-through counter is per rule (per event ID), not per group: the first `max_before_buffering` events with that ID are written regardless of their property values.
- Later events with that ID are not written. Each is counted in its group; the first one in a group is kept as the group's representative.
- Groups are written by a background thread every `session_properties.buffering_timout_seconds` (default 30; the first flush is one interval after startup) and once more **at shutdown (Ctrl+C)**, after the sessions are stopped. Each group produces one event (the representative) with `header.buffered_count` set to the number of events suppressed into that group. The pass-through events are not included in the count. A flush also empties the groups and restarts the pass-through counters (as the original does), so a rule reads "at most `max_before_buffering` events per interval, the rest counted". An interval in which nothing was suppressed writes nothing. If sealighter is killed rather than stopped with Ctrl+C, the groups collected since the last flush are lost.
- Buffering runs before enrichment and stack correlation, so the written representative has no `enriched_*` fields or correlated `stack_trace`.
- Rules are keyed by `trace_name`; events whose ID matches no rule are never buffered.

Example from [`advanced/example_config_advanced.json`](advanced/example_config_advanced.json): write the first 5 Kernel-Process events with ID 1, then group the rest by `ImageName`:

```json
"buffers": [
  {
    "event_id": 1,
    "max_before_buffering": 5,
    "properties_to_match": ["ImageName"]
  }
]
```

## Logging

Sealighter uses the [`tracing`](https://docs.rs/tracing) crate for diagnostics. Verbosity is controlled by the `RUST_LOG` environment variable (default: `info`):

```powershell
$env:RUST_LOG = "debug"
cargo run -- .\example_config.json
```

Logs and the interactive prompts (`--new-config`, the process picker) use ASCII marks only. ANSI colours are on by default and switch off when the `NO_COLOR` environment variable is set to a non-empty value or when `--no-color` is passed (it works with every form of the command and sets `NO_COLOR=1` for the process). Use it for older terminals or when redirecting output to a file.

`--property-types` (also accepted anywhere, with every form of the command) makes sealighter write the `property_types` object in every event; by default the key is absent from stdout and file output. See [Output Shape](#output-shape).

Levels: `error`, `warn`, `info` (default), `debug`, `trace`.

## Discovering config fields

The binary documents its own config file, so you need no other docs to write one. The reference is generated from the config structs in `src/config.rs` (their doc comments, defaults, `deny_unknown_fields` and allowed values become a JSON Schema via [`schemars`](https://docs.rs/schemars); the help text is rendered from that schema), so it always matches what the parser accepts. These commands do not need Administrator and never start ETW.

```powershell
sealighter --help                                 # usage; mentions the options below (-h is the same)
sealighter --help config                          # every section and every field
sealighter --help config session_properties       # one section
sealighter --help config user_traces              # fields of one user_traces entry
sealighter --help config user_traces.filters      # nested sections: user_traces.filters, user_traces.buffers, ...
sealighter --help config user_traces.filters.any_of
sealighter --help config user_traces.level        # a single field, with its full description
sealighter --config-schema > sealighter.schema.json
```

For each field the help shows its name, type, `required` or `optional`, the default, the allowed values (a closed list) or examples (suggestions; other values are accepted), and a one-line description, followed by a pointer to its sub-fields when it has some. Required fields come first, then the rest alphabetically. `output_format` lists `stdout` and `file`; a kernel `provider_name` lists the kernel provider names; a user-mode `provider_name` lists the built-in names as examples (any registered provider name or a GUID is also accepted). An unknown section path prints the list of valid sections.

Example (`sealighter --help config session_properties`, wrapped at 78 columns):

```text
session_properties
------------------
Session name and output destination. Optional; every field has a default.
Unknown keys in this object are rejected.

  output_filename  (string, optional)
      Output file path. Required when `output_format` is `file`.
  output_format  (string, optional, default "stdout")
      Where JSON events are written: `stdout` (pretty-printed) or `file` (JSON
      Lines, appended).
      allowed: stdout, file
  session_name  (string, optional, default "Sealighter-Trace")
      Name of the owned user-mode ETW session.
  symbol_cache_dir  (string, optional)
      Directory for the PDB cache used by remote symbol resolution.
  symbol_resolve_pid  (integer (u32), optional)
      PID of a process whose modules and addresses drive symbol resolution
      (remote PDB mode); mutually exclusive with `symbol_resolve_process`.
  symbol_resolve_process  (string, optional)
      Image name of the process for remote symbol resolution, e.g.
      `lsass.exe`; mutually exclusive with `symbol_resolve_pid`.
```

`sealighter --help config` prints the same blocks for every top-level section, preceded by a list of the top-level keys.

A bad option, an unknown help topic or an unknown section prints `Error: ...` (plus the usage or the list of valid sections) on stderr and exits with code 1.

### Editor validation

`sealighter --config-schema` prints the config's JSON Schema (draft 2020-12; unknown keys are rejected, as in the parser). Save it next to your config and point the config at it. Editors that honour `$schema` (for example VS Code) then validate and complete the file:

```powershell
sealighter --config-schema > sealighter.schema.json
```

```json
{
  "$schema": "./sealighter.schema.json",
  "kernel_traces": [ { "trace_name": "Procs", "provider_name": "process" } ]
}
```

The top-level `"$schema"` key is the only key besides `session_properties`, `user_traces` and `kernel_traces`; sealighter ignores its value.

## Interactive config wizard

`--new-config` writes a valid config by asking questions. It needs a console on stdin and stderr (prompts are drawn on stderr); with piped or redirected input it exits with an error that points to `--help config` and `--config-schema`. It does not need Administrator.

```powershell
sealighter --new-config                  # asks for the file name at the end (default: sealighter_config.json)
sealighter --new-config my_config.json
```

Flow:

1. **Session**: session name, and where events go (`stdout` or `file`; for `file`, the path). Then the remaining `session_properties` fields (`symbol_cache_dir`) one by one, or skip them all. Remote symbol resolution is one either/or question: neither (local DbgHelp), a process image name (`symbol_resolve_process`) or a PID (`symbol_resolve_pid`), so the two mutually exclusive fields cannot both end up in the file.
2. **User-mode providers**: "How many user-mode providers?" For each one, pick a built-in name from the list or choose "Other" and type any registered provider name or a GUID (on Windows a typed name is checked against the registered providers and rejected with suggestions if it is not found), then a trace name (checked to be unique). Where the config has `tap_session`, the wizard asks whether to attach to an existing ETW session instead of creating one; if so, it skips the options that have no effect on a tapped session.
3. **Kernel providers**: "How many kernel providers?" For each one, pick a kernel provider name, then a trace name.
4. **Optional fields**: for every other field of an entry, the wizard prints the same block as `--help config` (type, default, allowed values, description) and offers *Skip* (leave it out of the file), *Set a value*, or *Skip all remaining optional fields*. Booleans, numbers (decimal or `0x` hex, range-checked against the field type), strings, lists (comma-separated) and lists of objects (such as `buffers`) are walked generically from the schema, so a field added to the config structs appears in the wizard automatically.
5. **Filters**: a guided builder for `filters`. Choose the `any_of` / `all_of` / `none_of` groups; for each, add predicates in a loop: event ids, opcodes, process and version ids, property predicates (`property_equals`, `property_icontains`, `property_is`, ... with property name and value), process name, command line, `any_field_contains`, activity id. Repeating a predicate turns it into an array, as the [Filters](#filters) section describes. Predicates the builder does not cover (`max_events_total`, `max_events_id`, the `*_pid_property` helpers) are listed with a pointer to `sealighter --help config user_traces.filters.any_of`; add them to the file by hand.
6. **Finish**: the wizard prints the JSON, validates it by deserializing it into the real config type (on an error it shows the message and offers to start over), asks before overwriting an existing file (and offers another name), writes the file, and prints the command that runs it.

## Examples

Every example is parsed and validated by the repository test, so they stay in sync with the config schema. Examples that tap an existing ETW session need that session to exist; see the SecurityTrace Bypass section above for the Threat Intelligence ones.

#### Main examples (repo root)

| File | Demonstrates |
|---|---|
| `example_config.json` | Minimal stdout session: user-mode Kernel-Process, `event_id_is: [1]` (process creation), `enrich_process_command_line_fields: ["ProcessID"]` for the new process's command line. That event has no `CommandLine`; the identity cache gets it from the internal kernel `process` session (`<session_name>-ProcessCacheKernel`, needs a free kernel logger slot, else a live lookup that misses already-exited processes). |
| `example_config_enrich_process.json` | Same event, with `enrich_process_name` and `enrich_process_command_line` for the header PID (the creator) and the `ProcessID` and `ParentProcessID` fields. |
| `example_config_file.json` | `output_format: file` + `output_filename`. |
| `example_config_kernel_trace.json` | `image_load` kernel trace; `opcode_is: 3` (DCStart) filter; file output. |
| `example_config_symbols.json` | Local DbgHelp symbols: `resolve_symbols` with `symbol_resolve_fields` (`StartAddr`, `Win32StartAddr`) on Kernel-Process thread start (event 3, keyword 32). |
| `example_config_tap_session.json` | Plain `tap_session` of the existing `EventLog-Security` session with the Microsoft-Windows-Security-Auditing provider. |
| `example_config_ti.json` | Tapped Threat Intelligence AutoLogger session `0MyThreatIntelTrace` with `security_trace_bypass`; see [SecurityTrace Bypass](#securitytrace-bypass-threat-intelligence-provider). |

#### Advanced examples (`advanced/`)

| File | Demonstrates |
|---|---|
| [`advanced/example_config_advanced.json`](advanced/example_config_advanced.json) | `enable_ex2_keywords` (one combined mask `112`, which replaces the initial enable), `buffers`, `any_of` + `none_of` filters with `process_name_*` (DOS-path `process_name_is`); second trace on DNS-Client. It does not set `report_stacktrace` because the `enable_ex2_keywords` call would drop it. |
| [`advanced/example_config_capture_state.json`](advanced/example_config_capture_state.json) | `capture_state`: asks the provider to emit its current state; for Kernel-Process that is a ProcessRundown (event 15) per running process, delivered only because keyword 16 (process) is enabled. |
| [`advanced/example_config_command_line_filter.json`](advanced/example_config_command_line_filter.json) | `command_line_contains`, `process_command_line_pid_property`, `enrich_process_command_line`. |
| [`advanced/example_config_dump_raw.json`](advanced/example_config_dump_raw.json) | `dump_raw_event: true` on the kernel `process` provider: raw `UserData` hex instead of parsed properties. |
| [`advanced/example_config_filters_advanced.json`](advanced/example_config_filters_advanced.json) | Predicate syntax: `property_icontains`, `property_is`, `max_events_total`, `max_events_id`, `any_field_contains`, `version_is`, `process_id_is`, `process_name_contains` in `none_of`. The DNS-Client trace uses `keywords_any: 9223372036854775808` (`0x8000000000000000`, the keyword of events 3006 and 3020); a 32-bit mask would match nothing (see [Keyword masks](#user_traces-entry)). |
| [`advanced/example_config_kernel_process.json`](advanced/example_config_kernel_process.json) | Kernel `process` class (`provider_name: "process"`, `opcode_is: [1]` = creation): `CommandLine` is a property of the event itself, reliable even for short-lived processes. PID properties are `ProcessId` and `ParentId`; needs a free kernel logger slot. |
| [`advanced/example_config_kernel_stacktrace.json`](advanced/example_config_kernel_stacktrace.json) | `virtual_alloc` kernel trace with `report_stacktrace`, `report_stacktrace_opcodes: [98]`, `resolve_symbols`, `enrich_process_name`. |
| [`advanced/example_config_lsass_symbols.json`](advanced/example_config_lsass_symbols.json) | Remote PDB symbol resolution by process name (`symbol_resolve_process: "lsass.exe"`, `symbol_cache_dir`) on a tapped Threat Intelligence session (`tap_session`, `security_trace_bypass`) with `enrich_process_name`, `process_name_pid_property` and `event_id_is` 13. |
| [`advanced/example_config_process_name_pid_property.json`](advanced/example_config_process_name_pid_property.json) | `process_name_contains`, `process_name_is`, `process_name_pid_property` on a tapped session. |
| [`advanced/example_config_token_groups.json`](advanced/example_config_token_groups.json) | `decode_token_groups: true` on Threat Intelligence event 36, read from the tapped AutoLogger session (`tap_session` plus `security_trace_bypass`, like `example_config_ti.json`), with `enrich_process_name`. |

## Differences from the original Sealighter

The original ([pathtofile/Sealighter](https://github.com/pathtofile/Sealighter)) is a C++ tool built on Krabs ETW. This list compares the code in this repository with the original's README and `BUFFERING.md`; it is not a full comparison.

Not implemented here:

- Windows Event Log output. `output_format` accepts only `stdout` and `file`; any other value exits with an error.
- WPP providers. The source has no WPP code path; providers are ETW (manifest, TraceLogging, classic) and the NT Kernel Logger classes listed under [Provider names](#provider-names).

Config compatibility (checked against the original's two sample configs, its documentation and source; see the notes below).

Configs written for the original work unchanged when they use `session_name`, `output_format` `stdout` or `file` with `output_filename`, `user_traces` with a GUID or the name of any registered provider, `keywords_any` / `keywords_all`, `level`, `trace_flags`, `report_stacktrace`, `dump_raw_event`, `kernel_traces`, the `any_of` / `all_of` / `none_of` filters (`event_id_is`, `opcode_is`, `process_id_is`, `version_is`, `activity_id_is`, `process_name_contains`, the `property_*` filters, `any_field_contains`, `max_events_total`, `max_events_id`) the session keys `buffer_size`, `minimum_buffers`, `maximum_buffers`, `flush_timer` and `buffering_timout_seconds`, and `buffers` with `properties_to_match` (a `fields` key there is ignored with a startup warning, as the original ignores it). They do **not** run unchanged when they use:

- `output_format: "event_log"` (rejected);
- any other key sealighter-rs does not know (unknown keys are errors here; the original ignores them).

Behaviour that differs for the same config: an array of property filters inside `all_of` is ANDed here (every listed filter must match; the original treats it as "any item matches"; use `any_of` for OR), an empty filter group such as `"any_of": {}` lets every event through here with a startup warning naming the trace and group (the original matches nothing), and `process_name_contains` is case-insensitive here because Windows paths are. A property filter missing `name`, `value` or `type` is a config error at startup here, as in the original.

Output differences for the same config: the event JSON has the same sections (`header`, `properties`, `property_types`, `stack_trace`, `raw`; `properties` is always present; `property_types` is written only with `--property-types`, the original always writes it), but `header.timestamp` is ISO 8601 with 100 ns resolution (`2026-11-30T06:07:52.5174166Z`; the original prints `YYYY-MM-DD HH:MM:SSZ`), `header` has an extra `provider_guid` (and `classic` for classic providers), `property_types` (with `--property-types`) uses different labels (see [Output Shape](#output-shape): `STRING`, `UINT64`, `INT64`, `POINTER`, ... instead of `STRINGA`, `STRINGW`, `UINT32`, ...), so a `type` copied from the original's output must be adjusted, and value formats differ: pointers and hex-formatted integers (such as `ProcessId` on some events) are `"0x..."` strings labelled `POINTER`, FILETIME properties are formatted differently, SIDs are SID strings, binary data is a JSON number array or hex string, and the `raw` hex of `dump_raw_event` is lowercase.

Implemented differently:

- ETW access goes through [ferrisetw](https://github.com/n4r1b/ferrisetw) (a fork, see [Credits](#credits)) instead of Krabs ETW.
- File output is one compact JSON object per line (JSON Lines, append mode); stdout output is pretty-printed.
- Config parsing is strict: unknown keys at any level fail with a spelling suggestion when a supported key is close.

Added here (not described in the original's README or buffering docs):

- Tapped sessions (`tap_session`): attach to an existing session instead of creating one.
- Provider state rundown (`capture_state`) and extra `EnableTraceEx2` keyword masks (`enable_ex2_keywords`). A comment in `src/etw_control.rs` marks `EnableTraceEx2` as not present in the original.
- Symbol resolution for stack frames and pointer fields: local DbgHelp, or PDB-based resolution for a remote process selected by PID (`symbol_resolve_pid`) or image name (`symbol_resolve_process`).
- Kernel stack tracing with StackWalk correlation, including `correlation_process_id` / `correlation_thread_id` for events whose header IDs are invalid.
- Process identity: PID to image path / command line cache, `process_name_*` and `command_line_*` filters, and `enrich_*` output fields.
- Token group decoding (`decode_token_groups`).
- `header.timestamp` converted from raw QPC ticks to RFC 3339.

## Credits

- [pathtofile/Sealighter](https://github.com/pathtofile/Sealighter) (C++): the original tool. sealighter-rs is an independent attempt to clone it in Rust, extended with the features listed under "Differences from the original Sealighter". It follows the original's idea, JSON config schema, filter groups and buffering model, with the config differences listed under "Differences from the original Sealighter"; no source code was copied from it (it is a C++ project and this is a separate implementation).
- [n4r1b/ferrisetw](https://github.com/n4r1b/ferrisetw): Rust ETW bindings that this project is built on.
- [ofir286/ferrisetw](https://github.com/ofir286/ferrisetw), branch `sealighter-rs`: the fork that `Cargo.toml` pins. Capabilities `src/` uses that come from this branch (per its commit history; the list was not diffed against the latest upstream release, so some items may also exist upstream):
  - `TraceBuilder::open_existing()`: open an existing session by name (`tap_session`).
  - `control_handle_value()` on `UserTrace` / `KernelTrace`: the `CONTROLTRACE_HANDLE` needed for `EnableTraceEx2` and `TraceSetInformation`.
  - `TraceBuilder<KernelTrace>::extra_enable_flags()`: sets `EVENT_TRACE_FLAG_STACK_TRACING` on the kernel session.
  - Raw timestamps (`PROCESS_TRACE_MODE_RAW_TIMESTAMP`, `EventRecord::raw_timestamp()`), `EventRecord::processor_index()`, `user_buffer()` and `pointer_size()`: used for StackWalk correlation and raw payload output.
  - Classic EventLog event decoding and the `include_classic_event_data` serializer option (used here set to `true`, to fill `header.classic`).
  - Kernel trace provider support, including the `object_manager` provider.
- [ofir286/symbol_finder](https://github.com/ofir286/symbol_finder): everything PDB and PE related: PDB download from the symbol server, PE/CodeView parsing (`pdb_identity_from_pe`), the PE `SizeOfImage` reader (`pe_size_of_image`) and the per-module symbol table with RVA lookup (`SymbolTable`). sealighter-rs has no PDB or PE parsing of its own and does not depend on the `pdb` crate directly.

## Using with an AI coding agent

The repository ships an agent skill at [`skills/sealighter-rs/SKILL.md`](skills/sealighter-rs/SKILL.md). Copy the `skills/sealighter-rs/` folder into your agent's skills directory (for example `.claude/skills/`), then ask it something like: "Set up sealighter-rs and write a config that logs process creation events to a JSONL file." The skill tells the agent to write the config JSON directly from `sealighter --help config` and `sealighter --config-schema` (the interactive wizard needs a console) and to ask before running anything elevated.

## License

MIT. See LICENSE.


