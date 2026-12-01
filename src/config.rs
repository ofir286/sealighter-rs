use schemars::{JsonSchema, Schema};
use serde::Deserialize;
use serde_json::Value;

use crate::provider_names;

// The doc comments on the structs and fields below are the single source of the
// field descriptions shown by `sealighter --help config`, written to the JSON
// Schema by `sealighter --config-schema`, and shown by `sealighter --new-config`
// (see `cli_help.rs` and `wizard.rs`). Every field needs a one-line summary as
// the first paragraph; the `every_config_field_has_a_description` test enforces it.

/// Values accepted for `session_properties.output_format`.
pub const OUTPUT_FORMATS: &[&str] = &["stdout", "file"];

/// Top-level config file: one JSON object with the sections below. Unknown JSON keys fail
/// parsing, so a misspelled field is never silently dropped.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SealighterConfig {
    /// Optional JSON Schema reference for editors (see `sealighter --config-schema`). Ignored by sealighter.
    #[serde(rename = "$schema", default)]
    #[allow(dead_code)]
    pub schema: Option<String>,

    /// Session name and output destination. Optional; every field has a default.
    #[serde(default)]
    pub session_properties: SessionProperties,

    /// User-mode ETW providers to enable or tap, one entry per provider.
    ///
    /// At least one entry in `user_traces` or `kernel_traces` is required.
    #[serde(default)]
    pub user_traces: Vec<UserTraceConfig>,

    /// NT Kernel Logger provider classes to enable, one entry per class. Requires Administrator.
    #[serde(default)]
    pub kernel_traces: Vec<KernelTraceConfig>,
}

/// Session name and output destination.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SessionProperties {
    /// Name of the owned user-mode ETW session.
    ///
    /// Derived sessions: `<name>-Kernel` for kernel traces, and `<name>-ProcessCache`,
    /// `<name>-ProcessCacheKernel` (a kernel logger slot) and `<name>-SymbolModules` for
    /// internal use.
    #[serde(default = "default_session_name")]
    pub session_name: String,

    /// Where JSON events are written: `stdout` (pretty-printed) or `file` (JSON Lines, appended).
    #[serde(default = "default_output_format")]
    #[schemars(transform = schema_output_format)]
    pub output_format: String,

    /// Output file path. Required when `output_format` is `file`.
    #[serde(default)]
    pub output_filename: Option<String>,

    /// PID of a process whose modules and addresses drive symbol resolution (remote PDB mode); mutually exclusive with `symbol_resolve_process`.
    ///
    /// When set, sealighter starts an internal kernel `image_load` trace to collect
    /// module bases, registers kernel drivers via `EnumDeviceDrivers`, prefetches
    /// matching PDBs through the `symbol_finder` library, and resolves addresses
    /// with reverse PDB lookup (no DbgHelp and no `OpenProcess`).
    ///
    /// Setting both this and `symbol_resolve_process` is a config error.
    #[serde(default)]
    pub symbol_resolve_pid: Option<u32>,

    /// Image name of the process for remote symbol resolution, e.g. `lsass.exe`; mutually exclusive with `symbol_resolve_pid`.
    ///
    /// Resolved to a PID at startup, before any ETW session starts, by matching the
    /// executable file name of the running processes case-insensitively (the `.exe`
    /// suffix is optional; no substring matching). No match aborts startup. One match
    /// is used as if its PID were set in `symbol_resolve_pid`. Several matches show an
    /// interactive list (PID, image path, parent PID, start time) to pick from; without
    /// a terminal on stdin and stderr startup aborts and lists the PIDs, so set
    /// `symbol_resolve_pid` instead. Setting both fields is a config error.
    #[serde(default)]
    pub symbol_resolve_process: Option<String>,

    /// Directory for the PDB cache used by remote symbol resolution.
    ///
    /// When unset, the `SYMBOL_FINDER_CACHE` environment variable is used, else `./cache`.
    #[serde(default)]
    pub symbol_cache_dir: Option<String>,

    /// ETW buffer size, in KB (1 to 1024), of each session sealighter owns.
    ///
    /// Applies to the owned user session and the `<session_name>-Kernel` session. Ignored for
    /// `-ProcessCache`, `-ProcessCacheKernel` and `-SymbolModules` sessions. When unset the
    /// session uses 32 KB (the original Sealighter uses 256). Larger buffers lose fewer events
    /// on busy providers.
    #[serde(default)]
    pub buffer_size: Option<u32>,

    /// Minimum number of ETW buffers (at least 1) allocated for each session sealighter owns.
    ///
    /// Same scope as `buffer_size`. When unset, ETW picks its default. When only one of
    /// `minimum_buffers` and `maximum_buffers` is set, the other defaults to 12 (minimum) or
    /// 48 (maximum), raised or lowered so that the minimum never exceeds the maximum.
    #[serde(default)]
    pub minimum_buffers: Option<u32>,

    /// Maximum number of ETW buffers (at least 1) in the buffer pool of each session sealighter owns.
    ///
    /// Same scope as `buffer_size`; must not be below `minimum_buffers`. When unset, ETW
    /// picks its default. See `minimum_buffers` for how an unset counterpart is filled in.
    #[serde(default)]
    pub maximum_buffers: Option<u32>,

    /// ETW buffer flush interval in seconds for each session sealighter owns.
    ///
    /// Same scope as `buffer_size`. Controls how long ETW holds a partly filled buffer before
    /// delivering it, so it bounds the delay between an event and its output. `0` is treated
    /// as 1 second (the real-time minimum). When unset the interval is 1 second.
    #[serde(default)]
    pub flush_timer: Option<u32>,

    /// Seconds between flushes of the `buffers` groups (1 or more; default 30 when any trace has `buffers`).
    ///
    /// Every interval, each suppressed-event group is written once with `header.buffered_count`
    /// and the groups are emptied; the per-rule pass-through counters (`max_before_buffering`)
    /// restart too, so a rule means "at most N events per interval, the rest counted". Nothing
    /// is written for an interval in which nothing was suppressed. A final flush still runs at
    /// shutdown. Has no effect without `buffers`. The key is spelled as in the original Sealighter.
    #[serde(default)]
    pub buffering_timout_seconds: Option<u32>,
}

impl Default for SessionProperties {
    fn default() -> Self {
        Self {
            session_name: default_session_name(),
            output_format: default_output_format(),
            output_filename: None,
            symbol_resolve_pid: None,
            symbol_resolve_process: None,
            symbol_cache_dir: None,
            buffer_size: None,
            minimum_buffers: None,
            maximum_buffers: None,
            flush_timer: None,
            buffering_timout_seconds: None,
        }
    }
}

impl SessionProperties {
    /// Cross-field checks that the JSON structure cannot express.
    pub fn validate(&self) -> Result<(), String> {
        if self.symbol_resolve_pid.is_some() && self.symbol_resolve_process.is_some() {
            return Err(
                "symbol_resolve_pid and symbol_resolve_process are mutually exclusive; set only one of them"
                    .to_string(),
            );
        }
        if let Some(name) = &self.symbol_resolve_process {
            if name.trim().is_empty() {
                return Err("symbol_resolve_process must not be empty".to_string());
            }
        }
        if let Some(kb) = self.buffer_size {
            if kb == 0 || kb > MAX_BUFFER_SIZE_KB {
                return Err(format!(
                    "buffer_size must be between 1 and {MAX_BUFFER_SIZE_KB} (KB), got {kb}"
                ));
            }
        }
        for (key, value) in [
            ("minimum_buffers", self.minimum_buffers),
            ("maximum_buffers", self.maximum_buffers),
        ] {
            if value == Some(0) {
                return Err(format!(
                    "{key} must be at least 1; omit it to use the default"
                ));
            }
        }
        if let (Some(min), Some(max)) = (self.minimum_buffers, self.maximum_buffers) {
            if min > max {
                return Err(format!(
                    "minimum_buffers ({min}) must not exceed maximum_buffers ({max})"
                ));
            }
        }
        if self.buffering_timout_seconds == Some(0) {
            return Err(
                "buffering_timout_seconds must be at least 1; omit it to use the default"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// The ETW session tuning requested by `buffer_size`, `minimum_buffers`,
    /// `maximum_buffers` and `flush_timer`; unset parts stay `None` (library defaults).
    pub fn session_tuning(&self) -> SessionTuning {
        let (minimum_buffers, maximum_buffers) =
            resolve_buffer_counts(self.minimum_buffers, self.maximum_buffers);
        SessionTuning {
            buffer_size_kb: self.buffer_size,
            minimum_buffers,
            maximum_buffers,
            flush_timer_secs: self.flush_timer,
        }
    }

    /// Interval between timed flushes of the `buffers` groups.
    pub fn buffering_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(
            self.buffering_timout_seconds
                .unwrap_or(DEFAULT_BUFFERING_TIMEOUT_SECONDS),
        ))
    }
}

/// ETW session tuning for the sessions sealighter owns; `None` keeps the library default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionTuning {
    pub buffer_size_kb: Option<u32>,
    pub minimum_buffers: Option<u32>,
    pub maximum_buffers: Option<u32>,
    pub flush_timer_secs: Option<u32>,
}

impl SessionTuning {
    /// `true` when any of the four tuning keys is set.
    pub fn is_set(&self) -> bool {
        self.buffer_size_kb.is_some()
            || self.minimum_buffers.is_some()
            || self.maximum_buffers.is_some()
            || self.flush_timer_secs.is_some()
    }
}

/// Fill in the unset side of the minimum/maximum buffer pair: nothing set keeps both unset;
/// otherwise the missing one defaults to 12 / 48 and is adjusted so that minimum <= maximum.
fn resolve_buffer_counts(min: Option<u32>, max: Option<u32>) -> (Option<u32>, Option<u32>) {
    match (min, max) {
        (None, None) => (None, None),
        (Some(min), Some(max)) => (Some(min), Some(max)),
        (Some(min), None) => (Some(min), Some(DEFAULT_MAXIMUM_BUFFERS.max(min))),
        (None, Some(max)) => (Some(DEFAULT_MINIMUM_BUFFERS.min(max)), Some(max)),
    }
}

/// Largest ETW buffer size in KB.
const MAX_BUFFER_SIZE_KB: u32 = 1024;
/// Original Sealighter default for `minimum_buffers`, used to fill in an unset counterpart.
const DEFAULT_MINIMUM_BUFFERS: u32 = 12;
/// Original Sealighter default for `maximum_buffers`, used to fill in an unset counterpart.
const DEFAULT_MAXIMUM_BUFFERS: u32 = 48;
/// Default `buffering_timout_seconds` (the original's documented default).
const DEFAULT_BUFFERING_TIMEOUT_SECONDS: u32 = 30;

fn default_session_name() -> String {
    "Sealighter-Trace".to_string()
}
fn default_output_format() -> String {
    "stdout".to_string()
}

/// Restrict `output_format` to the values the controller accepts.
fn schema_output_format(schema: &mut Schema) {
    schema.insert("enum".to_owned(), serde_json::json!(OUTPUT_FORMATS));
}

/// Offer the built-in provider names as examples; any registered provider name or a GUID is also accepted.
fn schema_user_provider_name(schema: &mut Schema) {
    schema.insert(
        "examples".to_owned(),
        serde_json::json!(provider_names::friendly_user_provider_names()),
    );
}

/// Restrict kernel `provider_name` to the names the controller resolves.
fn schema_kernel_provider_name(schema: &mut Schema) {
    schema.insert(
        "enum".to_owned(),
        serde_json::json!(provider_names::KERNEL_PROVIDER_NAMES),
    );
}

/// One user-mode ETW provider to enable (or tap) and how its events are processed.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UserTraceConfig {
    /// Name for this entry; written to `header.trace_name` and used as the key for `buffers`.
    pub trace_name: String,

    /// Provider to enable: the name of any provider registered on this machine (case-insensitive, e.g. `Microsoft-Windows-WMI-Activity`), or a GUID such as `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`.
    ///
    /// The examples list the built-in names, which resolve without querying the machine; any other name is looked up among the registered providers (`logman query providers`) and is an error if it is not found.
    #[schemars(transform = schema_user_provider_name)]
    pub provider_name: String,

    /// ETW `MatchAnyKeyword` bitmask used when enabling the provider (no effect with `tap_session`).
    #[serde(default)]
    pub keywords_any: Option<u64>,

    /// ETW `MatchAllKeyword` bitmask used when enabling the provider (no effect with `tap_session`).
    #[serde(default)]
    pub keywords_all: Option<u64>,

    /// ETW level used when enabling the provider; truncated to 8 bits (no effect with `tap_session`).
    #[serde(default = "default_level")]
    pub level: u64,

    /// Extra `EnableParameters.EnableProperty` bits set when enabling the provider (no effect with `tap_session`).
    #[serde(default)]
    pub trace_flags: Option<u64>,

    /// Request stack traces from the provider; addresses are written to `stack_trace`.
    ///
    /// Sets `EVENT_ENABLE_PROPERTY_STACK_TRACE` when sealighter enables the provider on the
    /// owned session. On tapped sessions sealighter does not enable the provider, but stacks captured by the session
    /// owner are parsed and written to `stack_trace` only when this is `true`.
    #[serde(default)]
    pub report_stacktrace: bool,

    /// Symbolize `stack_trace` frames and pointer-typed properties.
    ///
    /// Symbols are resolved last, only for events that are written: filters and buffers see
    /// these addresses as plain hex, not as `0x... -> symbol`.
    #[serde(default)]
    pub resolve_symbols: bool,

    /// Property names to symbolize in addition to pointer-typed ones (used when `resolve_symbols` is true).
    ///
    /// Useful for numeric or pointer-like fields in provider-specific schemas.
    #[serde(default)]
    pub symbol_resolve_fields: Vec<String>,

    /// Skip property parsing and write the raw `UserData` as lowercase hex under `raw`.
    #[serde(default)]
    pub dump_raw_event: bool,

    /// Name of an existing ETW session to attach to instead of using the owned session.
    ///
    /// Sealighter only consumes from the session and does not enable the provider, so
    /// `keywords_any`, `keywords_all`, `level`, `trace_flags`, `report_stacktrace`,
    /// `enable_ex2_keywords` and `capture_state` have no effect. Entries with the same
    /// `tap_session` share one connection.
    #[serde(default)]
    pub tap_session: Option<String>,

    /// Advanced option for `tap_session`; requires Administrator. See the README section on the SecurityTrace provider.
    ///
    /// Only meaningful together with `tap_session`.
    #[serde(default)]
    pub security_trace_bypass: bool,

    /// Extra EnableTraceEx2 calls issued after the session starts (owned sessions only).
    ///
    /// One call per non-zero mask, each with `keywords_any` set to the mask, `keywords_all` 0,
    /// this entry's `level` and `EnableProperty` 0. ETW REPLACES the provider's enabled settings
    /// on every call (masks are not OR-ed): the last mask wins and `report_stacktrace` /
    /// `trace_flags` from the initial enable are dropped. Use a single combined mask to widen the
    /// keywords, and do not combine this option with `report_stacktrace`.
    #[serde(default)]
    pub enable_ex2_keywords: Vec<u64>,

    /// Request a provider state rundown (`CAPTURE_STATE`) after enabling it (owned sessions only).
    ///
    /// The provider is re-enabled with `keywords_any`, `keywords_all` and `level` immediately
    /// before the `CAPTURE_STATE` call to guarantee ordering. Rundown events pass through the
    /// normal parsing, filters, buffers and enrichment.
    #[serde(default)]
    pub capture_state: bool,

    /// Post-parse event filters made of `any_of`, `all_of` and `none_of` groups.
    #[serde(default)]
    pub filters: Option<FilterConfig>,

    /// Event buffering rules: suppress repeated events and report each group once, with a count, every `buffering_timout_seconds` and at shutdown.
    #[serde(default)]
    pub buffers: Vec<BufferConfig>,

    /// Write the process image path for the effective header PID to `header.enriched_process_name`.
    #[serde(default)]
    pub enrich_process_name: bool,

    /// Property names whose values are PIDs; each resolved name is written to `properties.enriched_process_name_<field>`.
    #[serde(default)]
    pub enrich_process_name_fields: Vec<String>,

    /// Write the command line for the effective header PID to `header.enriched_process_command_line`.
    #[serde(default)]
    pub enrich_process_command_line: bool,

    /// Property names whose values are PIDs; each resolved command line is written to `properties.enriched_process_command_line_<field>`.
    #[serde(default)]
    pub enrich_process_command_line_fields: Vec<String>,

    /// Decode token group struct fields from raw hex into structured JSON arrays of SIDs and attribute flags.
    #[serde(default)]
    pub decode_token_groups: bool,
}

fn default_level() -> u64 {
    0xff
}

/// One NT Kernel Logger provider class to enable on the shared kernel session `<session_name>-Kernel`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KernelTraceConfig {
    /// Name for this entry; written to `header.trace_name` and used as the key for `buffers`.
    pub trace_name: String,

    /// Kernel provider class to enable; `disk_io_init` and `vamap` are aliases of `disk_init_io` and `vamap_provider`.
    #[schemars(transform = schema_kernel_provider_name)]
    pub provider_name: String,

    /// Skip property parsing and write the raw `UserData` as lowercase hex under `raw`.
    #[serde(default)]
    pub dump_raw_event: bool,

    /// Request kernel stack traces for the opcodes in `report_stacktrace_opcodes`.
    ///
    /// Only takes effect together with a non-empty `report_stacktrace_opcodes`. Uses
    /// `TraceSetInformation` with `TraceStackTracingInfo`, which is a different mechanism than
    /// user-mode `EVENT_ENABLE_PROPERTY_STACK_TRACE`. For providers like `system_call`, header
    /// ProcessId/ThreadId may be `0xFFFFFFFF`; sealighter uses per-CPU StackWalk correlation
    /// and writes `correlation_process_id` / `correlation_thread_id` when stacks arrive.
    #[serde(default)]
    pub report_stacktrace: bool,

    /// Event opcodes of this provider to capture stack traces for, e.g. `[34]` for DuplicateHandle events.
    ///
    /// Must be non-empty for `report_stacktrace` to capture anything.
    #[serde(default)]
    pub report_stacktrace_opcodes: Vec<u8>,

    /// Symbolize `stack_trace` frames and pointer-typed properties.
    ///
    /// Symbols are resolved last, only for events that are written: filters and buffers see
    /// these addresses as plain hex, not as `0x... -> symbol`.
    #[serde(default)]
    pub resolve_symbols: bool,

    /// Property names to symbolize in addition to pointer-typed ones (used when `resolve_symbols` is true).
    #[serde(default)]
    pub symbol_resolve_fields: Vec<String>,

    /// Post-parse event filters made of `any_of`, `all_of` and `none_of` groups.
    #[serde(default)]
    pub filters: Option<FilterConfig>,

    /// Event buffering rules: suppress repeated events and report each group once, with a count, every `buffering_timout_seconds` and at shutdown.
    #[serde(default)]
    pub buffers: Vec<BufferConfig>,

    /// Write the process image path for the effective header PID to `header.enriched_process_name`.
    #[serde(default)]
    pub enrich_process_name: bool,

    /// Property names whose values are PIDs; each resolved name is written to `properties.enriched_process_name_<field>`.
    #[serde(default)]
    pub enrich_process_name_fields: Vec<String>,

    /// Write the command line for the effective header PID to `header.enriched_process_command_line`.
    #[serde(default)]
    pub enrich_process_command_line: bool,

    /// Property names whose values are PIDs; each resolved command line is written to `properties.enriched_process_command_line_<field>`.
    #[serde(default)]
    pub enrich_process_command_line_fields: Vec<String>,

    /// Decode token group struct fields from raw hex into structured JSON arrays of SIDs and attribute flags.
    #[serde(default)]
    pub decode_token_groups: bool,
}

/// Event filters: `any_of`, `all_of` and `none_of` groups, each holding filter predicates.
///
/// The non-empty groups are AND-ed. A group with no predicates is ignored: every event passes it
/// and sealighter logs a startup warning naming the trace and group (the original Sealighter matches nothing there).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FilterConfig {
    /// Passes if at least one predicate in the group matches.
    #[serde(default)]
    pub any_of: Option<FilterPredicates>,

    /// Passes only if every predicate in the group matches.
    #[serde(default)]
    pub all_of: Option<FilterPredicates>,

    /// Passes only if no predicate in the group matches.
    #[serde(default)]
    pub none_of: Option<FilterPredicates>,
}

/// Filter predicates of one group; predicates that are not set do not count.
///
/// Header predicates take a single value or an array (any value matches). Property predicates
/// take an object `{ "name": ..., "value": ..., "type": ... }` or an array of such objects; all
/// three keys are required (a missing key or an unknown `type` is a config error at startup) and
/// `type` is otherwise unused. Every entry of an array is its own predicate: in `all_of` all of
/// them must match, in `any_of` one is enough.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FilterPredicates {
    /// Match `header.event_id`: a number or an array of numbers (any match passes).
    #[serde(default)]
    pub event_id_is: Option<Value>,

    /// Match `header.event_opcode`: a number or an array of numbers.
    #[serde(default)]
    pub opcode_is: Option<Value>,

    /// Match `header.process_id`: a number or an array of numbers.
    #[serde(default)]
    pub process_id_is: Option<Value>,

    /// Match `header.event_version`: a number or an array of numbers.
    #[serde(default)]
    pub version_is: Option<Value>,

    /// Property predicate: equality of the JSON value; numbers are compared as floating point.
    #[serde(default)]
    pub property_is: Option<Value>,

    /// Property predicate: case-sensitive string equality.
    #[serde(default)]
    pub property_equals: Option<Value>,

    /// Property predicate: case-insensitive string equality.
    #[serde(default)]
    pub property_iequals: Option<Value>,

    /// Property predicate: case-sensitive substring match.
    #[serde(default)]
    pub property_contains: Option<Value>,

    /// Property predicate: case-insensitive substring match.
    #[serde(default)]
    pub property_icontains: Option<Value>,

    /// Property predicate: case-sensitive prefix match.
    #[serde(default)]
    pub property_starts_with: Option<Value>,

    /// Property predicate: case-insensitive prefix match.
    #[serde(default)]
    pub property_istarts_with: Option<Value>,

    /// Property predicate: case-sensitive suffix match.
    #[serde(default)]
    pub property_ends_with: Option<Value>,

    /// Property predicate: case-insensitive suffix match.
    #[serde(default)]
    pub property_iends_with: Option<Value>,

    /// Pass only the first N events evaluated by this predicate.
    #[serde(default)]
    pub max_events_total: Option<u64>,

    /// Pass only the first N events per event ID: `{ "id_is": <event_id>, "max_events": <N> }` or an array of them.
    ///
    /// Events with any other ID fail this predicate, so use it in `any_of` or alone.
    #[serde(default)]
    pub max_events_id: Option<Value>,

    /// Case-insensitive substring search over property names and string property values (not the header).
    ///
    /// A string or an array of strings; each string is its own predicate.
    #[serde(default)]
    pub any_field_contains: Option<Value>,

    /// The resolved process image path contains the string (case-insensitive): a string or an array (any match passes).
    #[serde(default)]
    pub process_name_contains: Option<Value>,

    /// The resolved process image path equals the string (case-insensitive): a string or an array (any match passes).
    #[serde(default)]
    pub process_name_is: Option<Value>,

    /// Property to read the PID from instead of the header PID when evaluating `process_name_*` predicates.
    ///
    /// Not a predicate itself. Defaults to `header.process_id`.
    #[serde(default)]
    pub process_name_pid_property: Option<String>,

    /// The resolved command line contains the string (case-insensitive): a string or an array (any match passes).
    #[serde(default)]
    pub command_line_contains: Option<Value>,

    /// The resolved command line equals the string (case-insensitive): a string or an array (any match passes).
    #[serde(default)]
    pub command_line_is: Option<Value>,

    /// Property to read the PID from when evaluating `command_line_*` predicates.
    ///
    /// Not a predicate itself. Falls back to `process_name_pid_property`.
    #[serde(default)]
    pub process_command_line_pid_property: Option<String>,

    /// Match `header.activity_id` (case-insensitive GUID string): a string or an array of strings.
    #[serde(default)]
    pub activity_id_is: Option<Value>,
}

/// One event buffering rule: after `max_before_buffering` events with `event_id` pass through, later ones are grouped and counted.
///
/// The key `fields` (shown in the original Sealighter's documentation, ignored by its code) is
/// accepted and ignored with a startup warning; `properties_to_match` is the real key.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BufferConfig {
    /// `header.event_id` this rule applies to.
    pub event_id: u32,

    /// Number of events with this ID written normally before buffering starts; `0` buffers every event.
    pub max_before_buffering: u32,

    /// Property names that define a group; events whose listed properties are equal fall into the same group.
    #[serde(default)]
    pub properties_to_match: Vec<String>,

    /// Accepted for configs copied from the original's documentation; ignored (use `properties_to_match`).
    #[serde(default)]
    #[schemars(skip)]
    pub fields: Option<Value>,
}

impl BufferConfig {
    /// `true` when any rule in `buffers` carries the ignored `fields` key.
    pub fn any_ignored_fields(buffers: &[BufferConfig]) -> bool {
        buffers.iter().any(|b| b.fields.is_some())
    }
}

/// Format a config parse error, appending a Git-style suggestion when the
/// failure is an unknown field and a supported field is a close spelling match.
pub(crate) fn format_config_parse_error(err: &serde_json::Error) -> String {
    let message = err.to_string();
    match suggest_unknown_field(&message) {
        Some(suggestion) => format!("{message}\n{suggestion}"),
        None => message,
    }
}

/// Git's `help_unknown_cmd` cutoff: weighted distance below this is "similar enough".
const SIMILARITY_FLOOR: usize = 7;

fn suggest_unknown_field(message: &str) -> Option<String> {
    let body = strip_location_suffix(message);
    let rest = body.strip_prefix("unknown field `")?;
    let (unknown, rest) = rest.split_once('`')?;
    let expected = rest.trim_start_matches(", expected ");
    let candidates = backticked_names(expected);
    let similar = closest_fields(unknown, &candidates);
    if similar.is_empty() {
        return None;
    }
    Some(format_similar_fields(&similar))
}

fn strip_location_suffix(message: &str) -> &str {
    let Some(start) = message.rfind(" at line ") else {
        return message;
    };
    let after_line = &message[start + " at line ".len()..];
    let Some((line, after_line_number)) = split_leading_digits(after_line) else {
        return message;
    };
    if line.is_empty() {
        return message;
    }
    let Some(after_column_label) = after_line_number.strip_prefix(" column ") else {
        return message;
    };
    let Some((column, trailing)) = split_leading_digits(after_column_label) else {
        return message;
    };
    if column.is_empty() || !trailing.is_empty() {
        return message;
    }
    &message[..start]
}

fn split_leading_digits(text: &str) -> Option<(&str, &str)> {
    let end = text
        .char_indices()
        .find(|(_, ch)| !ch.is_ascii_digit())
        .map(|(index, _)| index)
        .unwrap_or(text.len());
    Some(text.split_at(end))
}

fn backticked_names(text: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('`') else {
            break;
        };
        names.push(&rest[..end]);
        rest = &rest[end + 1..];
    }
    names
}

fn closest_fields<'a>(unknown: &str, candidates: &[&'a str]) -> Vec<&'a str> {
    let mut best_distance = usize::MAX;
    let mut best: Vec<&str> = Vec::new();
    for candidate in candidates {
        if *candidate == unknown {
            continue;
        }
        let distance = git_levenshtein(unknown, candidate);
        if distance >= SIMILARITY_FLOOR {
            continue;
        }
        if distance < best_distance {
            best_distance = distance;
            best.clear();
            best.push(*candidate);
        } else if distance == best_distance {
            best.push(*candidate);
        }
    }
    best.sort_unstable();
    best
}

fn format_similar_fields(names: &[&str]) -> String {
    let listed = names
        .iter()
        .map(|name| format!("\t{name}"))
        .collect::<Vec<_>>()
        .join("\n");
    if names.len() == 1 {
        format!("The most similar field is\n{listed}")
    } else {
        format!("The most similar fields are\n{listed}")
    }
}

/// Weighted Damerau-Levenshtein used by Git's unknown-command suggestions.
///
/// Costs match `git help`: transposition 0, substitution 2, insertion 1, deletion 3.
fn git_levenshtein(left: &str, right: &str) -> usize {
    const SWAP: usize = 0;
    const SUBSTITUTE: usize = 2;
    const INSERT: usize = 1;
    const DELETE: usize = 3;

    let left: Vec<char> = left.chars().collect();
    let right: Vec<char> = right.chars().collect();
    let mut row0 = vec![0usize; right.len() + 1];
    let mut row1 = vec![0usize; right.len() + 1];
    let mut row2 = vec![0usize; right.len() + 1];

    for (index, cell) in row1.iter_mut().enumerate() {
        *cell = index * INSERT;
    }

    for (i, left_char) in left.iter().enumerate() {
        row2[0] = (i + 1) * DELETE;
        for (j, right_char) in right.iter().enumerate() {
            let substitute = if left_char == right_char {
                0
            } else {
                SUBSTITUTE
            };
            let mut cost = row1[j] + substitute;
            if i > 0 && j > 0 && left[i - 1] == *right_char && *left_char == right[j - 1] {
                cost = cost.min(row0[j - 1] + SWAP);
            }
            cost = cost.min(row1[j + 1] + DELETE);
            cost = cost.min(row2[j] + INSERT);
            row2[j + 1] = cost;
        }
        std::mem::swap(&mut row0, &mut row1);
        std::mem::swap(&mut row1, &mut row2);
    }

    row1[right.len()]
}

#[cfg(test)]
mod tests {
    use super::{format_config_parse_error, git_levenshtein, SealighterConfig};

    #[test]
    fn rejects_unknown_config_key() {
        let raw = r#"{
            "user_traces": [{
                "trace_name": "ThreatIntelTrace",
                "provider_name": "Microsoft-Windows-Threat-Intelligence",
                "filter": {
                    "all_of": {
                        "process_name_contains": "SimpleShellcodeInjectionX86.exe"
                    }
                }
            }]
        }"#;

        let err = serde_json::from_str::<SealighterConfig>(raw).unwrap_err();
        let message = format_config_parse_error(&err);
        assert!(
            message.contains("unknown field `filter`"),
            "expected unknown-field error, got: {message}"
        );
        assert!(
            message.contains("The most similar field is\n\tfilters"),
            "expected a filters suggestion, got: {message}"
        );
    }

    #[test]
    fn omits_suggestion_when_no_field_is_close() {
        let raw = r#"{ "not_a_real_key": true }"#;
        let err = serde_json::from_str::<SealighterConfig>(raw).unwrap_err();
        let message = format_config_parse_error(&err);
        assert!(
            message.contains("unknown field `not_a_real_key`"),
            "expected unknown-field error, got: {message}"
        );
        assert!(
            !message.contains("similar field"),
            "unrelated key should not be paired with a guess, got: {message}"
        );
    }

    #[test]
    fn git_levenshtein_matches_command_suggestion_costs() {
        assert_eq!(git_levenshtein("stats", "status"), 1);
        assert_eq!(git_levenshtein("filter", "filters"), 1);
        assert_eq!(git_levenshtein("fliter", "filter"), 0);
    }

    #[test]
    fn accepts_documented_config_keys() {
        let raw = r#"{
            "session_properties": {
                "session_name": "Sealighter-Trace",
                "output_format": "stdout"
            },
            "user_traces": [{
                "trace_name": "ThreatIntelTrace",
                "provider_name": "Microsoft-Windows-Threat-Intelligence",
                "filters": {
                    "all_of": {
                        "process_name_contains": "SimpleShellcodeInjectionX86.exe"
                    }
                }
            }]
        }"#;

        serde_json::from_str::<SealighterConfig>(raw).expect("documented keys should parse");
    }

    fn session(json: &str) -> super::SessionProperties {
        serde_json::from_str(json).expect("session_properties parses")
    }

    #[test]
    fn symbol_resolve_pid_and_process_are_mutually_exclusive() {
        let err =
            session(r#"{ "symbol_resolve_pid": 820, "symbol_resolve_process": "lsass.exe" }"#)
                .validate()
                .unwrap_err();
        assert!(err.contains("symbol_resolve_pid"), "{err}");
        assert!(err.contains("symbol_resolve_process"), "{err}");
    }

    #[test]
    fn symbol_resolve_pid_or_process_alone_is_valid() {
        assert!(session("{}").validate().is_ok());
        assert!(session(r#"{ "symbol_resolve_pid": 820 }"#)
            .validate()
            .is_ok());
        let props = session(r#"{ "symbol_resolve_process": "lsass.exe" }"#);
        assert_eq!(props.symbol_resolve_process.as_deref(), Some("lsass.exe"));
        assert!(props.validate().is_ok());
    }

    #[test]
    fn empty_symbol_resolve_process_is_rejected() {
        let err = session(r#"{ "symbol_resolve_process": "  " }"#)
            .validate()
            .unwrap_err();
        assert!(err.contains("symbol_resolve_process"), "{err}");
    }

    #[test]
    fn original_session_keys_are_accepted() {
        let props = session(
            r#"{ "buffer_size": 256, "minimum_buffers": 12, "maximum_buffers": 48,
                 "flush_timer": 1, "buffering_timout_seconds": 10 }"#,
        );
        assert!(props.validate().is_ok());
        assert_eq!(
            props.session_tuning(),
            super::SessionTuning {
                buffer_size_kb: Some(256),
                minimum_buffers: Some(12),
                maximum_buffers: Some(48),
                flush_timer_secs: Some(1),
            }
        );
        assert_eq!(
            props.buffering_timeout(),
            std::time::Duration::from_secs(10)
        );
    }

    #[test]
    fn unset_session_keys_keep_library_defaults() {
        let props = session("{}");
        assert_eq!(props.session_tuning(), super::SessionTuning::default());
        assert!(!props.session_tuning().is_set());
        assert_eq!(
            props.buffering_timeout(),
            std::time::Duration::from_secs(30)
        );
    }

    #[test]
    fn session_key_ranges_are_validated() {
        for (json, key) in [
            (r#"{ "buffer_size": 0 }"#, "buffer_size"),
            (r#"{ "buffer_size": 1025 }"#, "buffer_size"),
            (r#"{ "minimum_buffers": 0 }"#, "minimum_buffers"),
            (r#"{ "maximum_buffers": 0 }"#, "maximum_buffers"),
            (
                r#"{ "minimum_buffers": 20, "maximum_buffers": 10 }"#,
                "must not exceed",
            ),
            (
                r#"{ "buffering_timout_seconds": 0 }"#,
                "buffering_timout_seconds",
            ),
        ] {
            let err = session(json).validate().unwrap_err();
            assert!(err.contains(key), "{json}: {err}");
        }
        assert!(session(r#"{ "buffer_size": 1024, "flush_timer": 0 }"#)
            .validate()
            .is_ok());
    }

    #[test]
    fn lone_buffer_count_gets_a_consistent_counterpart() {
        let only_min = session(r#"{ "minimum_buffers": 100 }"#).session_tuning();
        assert_eq!(only_min.minimum_buffers, Some(100));
        assert_eq!(only_min.maximum_buffers, Some(100));
        let only_max = session(r#"{ "maximum_buffers": 8 }"#).session_tuning();
        assert_eq!(only_max.minimum_buffers, Some(8));
        assert_eq!(only_max.maximum_buffers, Some(8));
        let small_min = session(r#"{ "minimum_buffers": 4 }"#).session_tuning();
        assert_eq!(small_min.minimum_buffers, Some(4));
        assert_eq!(small_min.maximum_buffers, Some(48));
        let big_max = session(r#"{ "maximum_buffers": 64 }"#).session_tuning();
        assert_eq!(big_max.minimum_buffers, Some(12));
        assert_eq!(big_max.maximum_buffers, Some(64));
    }

    #[test]
    fn buffers_fields_key_is_accepted_and_flagged() {
        let raw = r#"{
            "user_traces": [{
                "trace_name": "ProcTrace01",
                "provider_name": "Microsoft-Windows-Kernel-Process",
                "buffers": [
                    { "event_id": 1, "max_before_buffering": 1, "fields": ["ImageName"] },
                    { "event_id": 2, "max_before_buffering": 0, "properties_to_match": ["ImageName"] }
                ]
            }]
        }"#;
        let config: SealighterConfig = serde_json::from_str(raw).expect("fields is accepted");
        let buffers = &config.user_traces[0].buffers;
        assert!(super::BufferConfig::any_ignored_fields(buffers));
        assert!(buffers[0].properties_to_match.is_empty());
        assert!(!super::BufferConfig::any_ignored_fields(&buffers[1..]));
    }

    #[test]
    fn example_configs_have_only_supported_keys() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut found = 0;
        // Main examples sit in the crate root, advanced ones in `advanced/`.
        let entries = [dir.to_path_buf(), dir.join("advanced")]
            .into_iter()
            .flat_map(|d| std::fs::read_dir(d).expect("read example dir"));
        for entry in entries {
            let path = entry.expect("dir entry").path();
            let is_example = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("example_config") && n.ends_with(".json"));
            if !is_example {
                continue;
            }
            found += 1;
            let text = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                panic!("read {}: {e}", path.display());
            });
            let config = serde_json::from_str::<SealighterConfig>(&text).unwrap_or_else(|e| {
                panic!("{}: {e}", path.display());
            });
            if let Err(e) = config.session_properties.validate() {
                panic!("{}: {e}", path.display());
            }
            for (name, filters) in config
                .user_traces
                .iter()
                .map(|t| (&t.trace_name, &t.filters))
                .chain(
                    config
                        .kernel_traces
                        .iter()
                        .map(|t| (&t.trace_name, &t.filters)),
                )
            {
                if let Some(filters) = filters {
                    if let Err(e) = crate::filters::validate_property_filters(name, filters) {
                        panic!("{}: {e}", path.display());
                    }
                }
            }
        }
        assert!(found > 0, "expected example_config*.json files");
    }
}
