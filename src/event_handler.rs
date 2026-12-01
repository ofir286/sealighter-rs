#[cfg(windows)]
use ferrisetw::native::ExtendedDataItem;
#[cfg(windows)]
use ferrisetw::parser::Parser;
#[cfg(windows)]
use ferrisetw::schema::Schema;
#[cfg(windows)]
use ferrisetw::schema_locator::SchemaLocator;
/// Event handler: converts ferrisetw events to JSON, applies filters, buffers, and outputs.
///
/// This is the Rust equivalent of sealighter_handler.cpp.
#[cfg(windows)]
use ferrisetw::EventRecord;

use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

use crate::buffering::BufferManager;
use crate::filters::PredicateBox;
use crate::output::OutputManager;
use crate::qpc_clock::QpcClock;
use crate::stack_correlator::{
    header_ids_valid, needs_deferred_process_identity, PostCorrelationWork, StackCorrelationBuffer,
};
use crate::symbols::AddressResolver;
use crate::util;

/// Context attached to each provider, carrying trace-specific settings.
#[derive(Clone)]
pub struct SealighterContext {
    pub trace_name: String,
    pub dump_raw_event: bool,
    /// Provider name as configured (kernel class name or user provider name or GUID text);
    /// `header.provider_name` of `dump_raw_event` events, which skip the schema lookup.
    pub provider_name: String,
    /// Symbolization settings of every trace with `resolve_symbols`, applied right before an
    /// event is emitted (never before filtering or buffering).
    #[cfg(windows)]
    pub symbol_plans: Arc<SymbolPlans>,
    /// Non process-name filter predicates (event_id, property, etc.).
    pub early_filter: Option<Arc<PredicateBox>>,
    /// Process-name filter predicates, optionally deferred until StackWalk correlation.
    pub deferred_process_name_filter: Option<Arc<PredicateBox>>,
    /// Command-line filter predicates, optionally deferred until StackWalk correlation.
    pub deferred_command_line_filter: Option<Arc<PredicateBox>>,
    /// PID property configured for process_name_* filters, if any.
    pub process_name_pid_property: Option<String>,
    /// PID property configured for command_line_* filters, if any.
    pub process_command_line_pid_property: Option<String>,
    /// Enrich `header.process_id` → `header.enriched_process_name`.
    pub enrich_process_name: bool,
    /// Property fields to treat as PIDs and enrich as
    /// `properties.enriched_process_name_<field>`.
    pub enrich_process_name_fields: Vec<String>,
    /// Enrich effective header PID → `header.enriched_process_command_line`.
    pub enrich_process_command_line: bool,
    /// Property fields enriched as `properties.enriched_process_command_line_<field>`.
    pub enrich_process_command_line_fields: Vec<String>,
    /// Decode Threat Intelligence token group struct fields from raw hex.
    pub decode_token_groups: bool,
    /// Parse and emit `stack_trace` from the event's own stack extended data. Off when the
    /// config does not set `report_stacktrace`, even if a tapped session captures stacks.
    pub parse_event_stack: bool,
    /// When set, events that pass the filter are held in this buffer waiting for
    /// their corresponding kernel StackWalk event to arrive, at which point the
    /// stack is attached and the enriched event is emitted.
    pub stack_correlator: Option<Arc<StackCorrelationBuffer>>,
    /// Converts raw ETW header timestamps (QPC under RAW_TIMESTAMP) to RFC3339.
    #[cfg(windows)]
    pub qpc_clock: Arc<QpcClock>,
}

/// Symbolization settings of one trace.
#[cfg(windows)]
struct TraceSymbols {
    resolver: Arc<dyn AddressResolver>,
    /// `symbol_resolve_fields`: extra properties holding addresses to symbolize.
    fields: Vec<String>,
}

/// Symbolization settings by trace name.
///
/// Parsing leaves every address as hex text: `stack_trace` frames, properties typed `POINTER`
/// and the `symbol_resolve_fields`. Resolving them is by far the most expensive step of the
/// pipeline, so it runs here, on events that are about to be written, and nowhere else: events
/// rejected by a filter, suppressed by buffering, or without a matching StackWalk
/// never reach a resolver. The trace is read from `header.trace_name`, which lets events leave
/// through a path other than their own callback (StackWalk correlation, shutdown flush).
#[cfg(windows)]
#[derive(Default)]
pub struct SymbolPlans {
    by_trace: HashMap<String, TraceSymbols>,
}

#[cfg(windows)]
impl SymbolPlans {
    /// Symbolize events of `trace_name` with `resolver`.
    pub fn add(
        &mut self,
        trace_name: &str,
        resolver: Arc<dyn AddressResolver>,
        symbol_resolve_fields: Vec<String>,
    ) {
        self.by_trace.insert(
            trace_name.to_string(),
            TraceSymbols {
                resolver,
                fields: symbol_resolve_fields,
            },
        );
    }

    /// Symbolize the `stack_trace` frames and the address properties of an event about to be
    /// emitted. Events of traces without `resolve_symbols` are left as parsed.
    pub fn symbolize(&self, event: &mut Value) {
        if let Some(plan) = self.plan_for(event) {
            symbolize_stack(event, plan.resolver.as_ref());
            symbolize_properties(event, plan.resolver.as_ref(), &plan.fields);
        }
    }

    /// Like [`Self::symbolize`] for the address properties only.
    pub fn symbolize_properties(&self, event: &mut Value) {
        if let Some(plan) = self.plan_for(event) {
            symbolize_properties(event, plan.resolver.as_ref(), &plan.fields);
        }
    }

    fn plan_for(&self, event: &Value) -> Option<&TraceSymbols> {
        let trace_name = event.get("header")?.get("trace_name")?.as_str()?;
        self.by_trace.get(trace_name)
    }
}

/// Replace each hex frame of `stack_trace` with `0x... -> symbol`.
#[cfg(windows)]
fn symbolize_stack(event: &mut Value, resolver: &dyn AddressResolver) {
    let Some(Value::Array(frames)) = event.get_mut("stack_trace") else {
        return;
    };
    for frame in frames {
        if let Value::String(text) = frame {
            if let Some(address) = parse_symbol_address_string(text) {
                *text = resolver.resolve(address);
            }
        }
    }
}

/// Resolve properties typed `POINTER`, then the configured `symbol_resolve_fields` (which are
/// retyped `POINTER_SYMBOL`).
#[cfg(windows)]
fn symbolize_properties(event: &mut Value, resolver: &dyn AddressResolver, fields: &[String]) {
    // `properties` and `property_types` are both mutated: detach them for the duration.
    let mut properties = event.get_mut("properties").map(Value::take);
    let mut types = event.get_mut("property_types").map(Value::take);

    if let (Some(Value::Object(properties)), Some(Value::Object(types))) =
        (&mut properties, &mut types)
    {
        for (name, value) in properties.iter_mut() {
            if types.get(name).and_then(Value::as_str) != Some("POINTER") {
                continue;
            }
            if let Value::String(text) = value {
                if let Some(address) = parse_symbol_address_string(text) {
                    *text = resolver.resolve(address);
                }
            }
        }

        for field in fields {
            let Some(address) = properties.get(field).and_then(try_extract_symbol_address) else {
                continue;
            };
            properties.insert(field.clone(), Value::String(resolver.resolve(address)));
            types.insert(field.clone(), Value::String("POINTER_SYMBOL".to_string()));
        }
    }

    if let Some(value) = properties {
        event["properties"] = value;
    }
    if let Some(value) = types {
        event["property_types"] = value;
    }
}

/// Handle an incoming ETW event: parse to JSON, apply filters, buffer, output.
#[cfg(windows)]
pub fn handle_event(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    context: &SealighterContext,
    output: &Arc<OutputManager>,
    buffer_manager: &Arc<BufferManager>,
) {
    // Build the JSON event (no Schema needed for most header info, but needed for parser)
    let mut json_event = build_json_event(record, context);

    // Parse properties via Schema + Parser
    if !context.dump_raw_event {
        match schema_locator.event_schema(record) {
            Ok(schema) => {
                let parser = Parser::create(record, &schema);
                parse_all_properties(record, &parser, &schema, &mut json_event, context);
            }
            Err(e) => {
                tracing::trace!("Failed to resolve schema for event: {:?}", e);
                // Fallback: manually parse known events whose schema lookup fails
                try_parse_known_schemaless_event(record, &mut json_event);
            }
        }
    } else {
        let buf = record.user_buffer();
        let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
        json_event["raw"] = Value::String(hex);
        fill_raw_provider_name(&mut json_event, &context.provider_name);
    }
    ensure_property_objects(&mut json_event);

    // Parse extended data
    parse_extended_data(record, &mut json_event, context.parse_event_stack);

    let ids = RecordIds {
        process_id: record.process_id(),
        thread_id: record.thread_id(),
        processor: record.processor_index(),
        raw_timestamp: record.raw_timestamp(),
    };
    process_event(json_event, ids, context, output, buffer_manager);
}

/// `dump_raw_event` events skip the schema lookup, so `header.provider_name` is the provider as
/// configured (kernel class name or user provider name); a GUID given in the config is left empty.
#[cfg(windows)]
fn fill_raw_provider_name(json_event: &mut Value, configured: &str) {
    if configured.is_empty() || configured.starts_with('{') {
        return;
    }
    if let Some(header) = json_event.get_mut("header") {
        header["provider_name"] = Value::String(configured.to_string());
    }
}

/// Every event carries `properties` and `property_types` objects, empty when nothing was parsed
/// (`dump_raw_event`, events whose schema cannot be resolved).
#[cfg(windows)]
fn ensure_property_objects(json_event: &mut Value) {
    for key in ["properties", "property_types"] {
        if !json_event.get(key).is_some_and(Value::is_object) {
            json_event[key] = Value::Object(serde_json::Map::new());
        }
    }
}

/// The `EventRecord` header fields the pipeline needs after parsing.
#[cfg(windows)]
#[derive(Clone, Copy)]
struct RecordIds {
    process_id: u32,
    thread_id: u32,
    processor: u16,
    raw_timestamp: i64,
}

/// Provider GUID of Microsoft-Windows-Kernel-Process.
#[cfg(windows)]
const KERNEL_PROCESS_PROVIDER_GUID: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";

/// `(ProcessID, ImageName)` of a Microsoft-Windows-Kernel-Process ProcessStart event (event
/// id 1); `None` for every other event or when `ProcessID` was not parsed.
#[cfg(windows)]
fn kernel_process_start(json_event: &Value) -> Option<(u64, Option<&str>)> {
    let header = json_event.get("header")?;
    if header.get("event_id").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let guid = header.get("provider_guid").and_then(Value::as_str)?;
    if !guid
        .trim_matches(|c| c == '{' || c == '}')
        .eq_ignore_ascii_case(KERNEL_PROCESS_PROVIDER_GUID)
    {
        return None;
    }
    let properties = json_event.get("properties")?;
    let pid = properties
        .get("ProcessID")
        .and_then(crate::filters::value_to_u64)?;
    let image = properties.get("ImageName").and_then(Value::as_str);
    Some((pid, image))
}

/// A handled Kernel-Process start event is itself the proof that a new process generation
/// owns its PID: open that generation in the identity cache (stamped with the event's own
/// timestamp, so a feeder that delivered it first is merged with and a newer owner already
/// delivered is left alone) before any filter or enrichment of this event reads it.
#[cfg(windows)]
fn note_process_generation_start(json_event: &Value, stamp: Option<i64>) {
    if let Some((pid, image)) = kernel_process_start(json_event) {
        crate::filters::note_process_start(pid, image, stamp);
    }
}

/// Everything after parsing, in order: early filter, deferred filters, buffering, enrichment,
/// then emit. Symbols are resolved last, only for an event that is emitted here (for an event
/// held for a StackWalk record, when the correlator emits it).
#[cfg(windows)]
fn process_event(
    mut json_event: Value,
    ids: RecordIds,
    context: &SealighterContext,
    output: &Arc<OutputManager>,
    buffer_manager: &Arc<BufferManager>,
) {
    // Identity lookups for this event resolve the process that owned the PID when the event
    // was logged, not the newest owner (this handler may lag behind the feeder sessions).
    let stamp = crate::qpc_clock::event_stamp(ids.raw_timestamp);
    let _stamp_scope = crate::filters::EventStampScope::enter(stamp);
    note_process_generation_start(&json_event, stamp);

    // Apply early (non process-name) filters
    if let Some(filter) = &context.early_filter {
        if !filter(&json_event) {
            return;
        }
    }

    let identity_property_pid = crate::filters::identity_property_pid_from_event(
        &json_event,
        context.process_command_line_pid_property.as_deref(),
        context.process_name_pid_property.as_deref(),
    );
    let defer_process_identity = needs_deferred_process_identity(
        ids.process_id,
        ids.thread_id,
        identity_property_pid,
        context.stack_correlator.is_some(),
    );

    let defer_filter_name =
        defer_process_identity && context.deferred_process_name_filter.is_some();
    let defer_filter_cmdline =
        defer_process_identity && context.deferred_command_line_filter.is_some();
    let defer_enrich_name = defer_process_identity && context.enrich_process_name;
    let defer_enrich_cmdline = defer_process_identity && context.enrich_process_command_line;

    if !defer_filter_name {
        if let Some(filter) = &context.deferred_process_name_filter {
            if !filter(&json_event) {
                return;
            }
        }
    }

    if !defer_filter_cmdline {
        if let Some(filter) = &context.deferred_command_line_filter {
            if !filter(&json_event) {
                return;
            }
        }
    }

    // Try buffering
    if buffer_manager.try_buffer(&context.trace_name, &json_event) {
        return; // Buffered, suppress immediate output
    }

    let post_correlation =
        if defer_filter_name || defer_filter_cmdline || defer_enrich_name || defer_enrich_cmdline {
            enrich_process_name_fields(&mut json_event, context);
            enrich_process_command_line_fields(&mut json_event, context);
            build_post_correlation_work(
                context,
                defer_filter_name,
                defer_filter_cmdline,
                defer_enrich_name,
                defer_enrich_cmdline,
            )
        } else {
            enrich_event(&mut json_event, context);
            None
        };

    // Output: if stack correlation is active, hold the event until its StackWalk arrives.
    // StackWalk events always arrive in the same ETW buffer immediately after the original,
    // so the correlator will emit the enriched event on the very next StackWalk callback.
    if let Some(correlator) = &context.stack_correlator {
        correlator.store(
            ids.process_id,
            ids.thread_id,
            ids.processor,
            ids.raw_timestamp,
            json_event,
            post_correlation,
        );
        // Flush any events that waited too long without a matching StackWalk
        for mut stale in correlator.flush_stale() {
            warn_stale_event_once(&stale);
            context.symbol_plans.symbolize(&mut stale);
            output.output_event(&stale);
        }
    } else {
        context.symbol_plans.symbolize(&mut json_event);
        output.output_event(&json_event);
    }
}

/// Log "no StackWalk arrived" once per (trace_name, opcode); repeats go to debug level.
///
/// Some opcodes never get a StackWalk record even though `TraceSetInformation` succeeds
/// (observed for `image_load` opcode 10), which would otherwise warn once per event.
#[cfg(windows)]
fn warn_stale_event_once(event: &Value) {
    use std::collections::HashSet;
    use std::sync::{LazyLock, Mutex};

    static SEEN: LazyLock<Mutex<HashSet<(String, u64)>>> = LazyLock::new(Default::default);

    let header = &event["header"];
    let trace_name = header["trace_name"].as_str().unwrap_or_default();
    let opcode = header["event_opcode"].as_u64().unwrap_or_default();
    let first = SEEN
        .lock()
        .map(|mut seen| seen.insert((trace_name.to_string(), opcode)))
        .unwrap_or(false);
    if first {
        tracing::warn!(
            trace_name,
            opcode,
            "Event flushed without stack trace (StackWalk event never arrived); \
             check TraceSetInformation configuration and that this opcode is in \
             report_stacktrace_opcodes. Further events of this trace and opcode are logged at \
             debug level"
        );
    } else {
        tracing::debug!(
            trace_name,
            opcode,
            "Event flushed without stack trace (StackWalk event never arrived)"
        );
    }
}

#[cfg(windows)]
fn build_post_correlation_work(
    context: &SealighterContext,
    defer_filter_name: bool,
    defer_filter_cmdline: bool,
    defer_enrich_name: bool,
    defer_enrich_cmdline: bool,
) -> Option<PostCorrelationWork> {
    if !defer_filter_name && !defer_filter_cmdline && !defer_enrich_name && !defer_enrich_cmdline {
        return None;
    }
    Some(PostCorrelationWork {
        process_name_filter: if defer_filter_name {
            context.deferred_process_name_filter.clone()
        } else {
            None
        },
        command_line_filter: if defer_filter_cmdline {
            context.deferred_command_line_filter.clone()
        } else {
            None
        },
        enrich_header_process_name: defer_enrich_name,
        enrich_header_process_command_line: defer_enrich_cmdline,
    })
}

/// Enrich the event with resolved process names from the PID cache.
///
/// - If `context.enrich_process_name` is set, resolves the effective header PID
///   (`header.process_id` when valid, else `correlation_process_id`) and writes
///   the result to `header.enriched_process_name`.
/// - For each field in `context.enrich_process_name_fields`, reads the
///   property value as a PID and writes the resolved name to
///   `properties.enriched_process_name_<field>`.
#[cfg(windows)]
fn enrich_event(json_event: &mut Value, context: &SealighterContext) {
    if context.enrich_process_name || context.enrich_process_command_line {
        if let Some(pid) = effective_header_pid(json_event) {
            if context.enrich_process_name {
                enrich_header_process_name(json_event, pid);
            }
            if context.enrich_process_command_line {
                enrich_header_process_command_line(json_event, pid);
            }
        }
    }

    enrich_process_name_fields(json_event, context);
    enrich_process_command_line_fields(json_event, context);
}

#[cfg(windows)]
fn enrich_process_name_fields(json_event: &mut Value, context: &SealighterContext) {
    use crate::filters::{lookup_process_name, value_to_u64};

    if context.enrich_process_name_fields.is_empty() {
        return;
    }

    let enrichments: Vec<(String, String)> = context
        .enrich_process_name_fields
        .iter()
        .filter_map(|field| {
            let pid = json_event
                .get("properties")
                .and_then(|p| p.get(field))
                .and_then(value_to_u64)?;
            let name = lookup_process_name(pid)?;
            Some((format!("enriched_process_name_{}", field), name))
        })
        .collect();

    if let Some(props) = json_event.get_mut("properties") {
        for (key, name) in enrichments {
            props[key] = Value::String(name);
        }
    }
}

#[cfg(windows)]
fn enrich_process_command_line_fields(json_event: &mut Value, context: &SealighterContext) {
    use crate::filters::{lookup_process_command_line, value_to_u64};

    if context.enrich_process_command_line_fields.is_empty() {
        return;
    }

    let enrichments: Vec<(String, String)> = context
        .enrich_process_command_line_fields
        .iter()
        .filter_map(|field| {
            let pid = json_event
                .get("properties")
                .and_then(|p| p.get(field))
                .and_then(value_to_u64)?;
            let command_line = lookup_process_command_line(pid)?;
            Some((
                format!("enriched_process_command_line_{field}"),
                command_line,
            ))
        })
        .collect();

    if let Some(props) = json_event.get_mut("properties") {
        for (key, command_line) in enrichments {
            props[key] = Value::String(command_line);
        }
    }
}

#[cfg(windows)]
fn effective_header_pid(json_event: &Value) -> Option<u64> {
    use crate::filters::{header_pid_valid_in_event, value_to_u64};

    let header = json_event.get("header")?;
    if header_pid_valid_in_event(json_event) {
        return header.get("process_id").and_then(value_to_u64);
    }
    header.get("correlation_process_id").and_then(value_to_u64)
}

#[cfg(windows)]
fn enrich_header_process_name(json_event: &mut Value, pid: u64) {
    use crate::filters::lookup_process_name;

    if let Some(name) = lookup_process_name(pid) {
        if let Some(header) = json_event.get_mut("header") {
            header["enriched_process_name"] = Value::String(name);
        }
    }
}

#[cfg(windows)]
fn enrich_header_process_command_line(json_event: &mut Value, pid: u64) {
    use crate::filters::lookup_process_command_line;

    if let Some(command_line) = lookup_process_command_line(pid) {
        if let Some(header) = json_event.get_mut("header") {
            header["enriched_process_command_line"] = Value::String(command_line);
        }
    }
}

#[cfg(windows)]
fn apply_correlation_fields(event: &mut Value, stack_pid: u32, stack_tid: u32) {
    let header_pid = event
        .get("header")
        .and_then(|h| h.get("process_id"))
        .and_then(|v| v.as_u64())
        .map(|v| v as u32);
    let header_tid = event
        .get("header")
        .and_then(|h| h.get("thread_id"))
        .and_then(|v| v.as_u64())
        .map(|v| v as u32);
    if matches!((header_pid, header_tid), (Some(pid), Some(tid)) if !header_ids_valid(pid, tid)) {
        if let Some(header) = event.get_mut("header") {
            header["correlation_process_id"] = json!(stack_pid);
            header["correlation_thread_id"] = json!(stack_tid);
        }
    }
}

#[cfg(windows)]
fn finalize_correlated_event(
    event: &mut Value,
    stack_pid: u32,
    stack_tid: u32,
    post_correlation: Option<PostCorrelationWork>,
) -> bool {
    apply_correlation_fields(event, stack_pid, stack_tid);

    let Some(work) = post_correlation else {
        return true;
    };

    crate::filters::warm_process_identity_cache(stack_pid as u64);

    if let Some(filter) = &work.process_name_filter {
        if !filter(event) {
            tracing::trace!(
                stack_pid,
                stack_tid,
                "Deferred process-name filter rejected correlated event"
            );
            return false;
        }
    }

    if let Some(filter) = &work.command_line_filter {
        if !filter(event) {
            tracing::trace!(
                stack_pid,
                stack_tid,
                "Deferred command-line filter rejected correlated event"
            );
            return false;
        }
    }

    if work.enrich_header_process_name {
        enrich_header_process_name(event, stack_pid as u64);
    }

    if work.enrich_header_process_command_line {
        enrich_header_process_command_line(event, stack_pid as u64);
    }

    true
}

#[cfg(not(windows))]
fn enrich_event(_json_event: &mut Value, _context: &SealighterContext) {}

/// Build the JSON event header from EventRecord fields.
/// Schema-independent - uses only EventRecord public API.
#[cfg(windows)]
fn build_json_event(record: &EventRecord, context: &SealighterContext) -> Value {
    let event_id = record.event_id();
    let process_id = record.process_id();
    let thread_id = record.thread_id();
    let event_opcode = record.opcode();
    let event_version = record.version();
    let event_flags = record.event_flags();
    let provider_guid = record.provider_id();

    // Format timestamp: RAW_TIMESTAMP delivers QPC ticks; convert via session anchor.
    let timestamp = context.qpc_clock.format_timestamp(record.raw_timestamp());

    // Format provider GUID
    let provider_guid_str = format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        provider_guid.data1,
        provider_guid.data2,
        provider_guid.data3,
        provider_guid.data4[0],
        provider_guid.data4[1],
        provider_guid.data4[2],
        provider_guid.data4[3],
        provider_guid.data4[4],
        provider_guid.data4[5],
        provider_guid.data4[6],
        provider_guid.data4[7],
    );

    let event_name = record.event_name();

    // Activity ID
    let activity_id = {
        let aid = record.activity_id();
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            aid.data1,
            aid.data2,
            aid.data3,
            aid.data4[0],
            aid.data4[1],
            aid.data4[2],
            aid.data4[3],
            aid.data4[4],
            aid.data4[5],
            aid.data4[6],
            aid.data4[7],
        )
    };

    let header = json!({
        "event_id": event_id,
        "event_name": event_name,
        "task_name": "",  // Filled by schema if available
        "thread_id": thread_id,
        "timestamp": timestamp,
        "event_flags": event_flags,
        "event_opcode": event_opcode,
        "event_version": event_version,
        "process_id": process_id,
        "provider_name": "",  // Filled by schema if available
        "provider_guid": provider_guid_str,
        "activity_id": activity_id,
        "trace_name": context.trace_name,
    });

    json!({ "header": header })
}

/// Parse all event properties using the public Schema and Parser APIs.
/// Since ferrisetw does not expose property metadata (names/types) publicly,
/// we use the Schema for provider/task info and try common property names.
#[cfg(windows)]
fn parse_all_properties(
    record: &EventRecord,
    parser: &Parser,
    schema: &Schema,
    json_event: &mut Value,
    context: &SealighterContext,
) {
    // Fill in provider_name and task_name from Schema
    if let Some(header) = json_event.get_mut("header") {
        header["provider_name"] = Value::String(schema.provider_name());
        header["task_name"] = Value::String(schema.task_name());
    }

    let mut properties = serde_json::Map::new();
    let mut property_types = serde_json::Map::new();

    // First pass: common ETW property names with custom parsing. Pointer-like values stay
    // hex; they are symbolized at emit time.
    for name in COMMON_PROPERTY_NAMES {
        if let Some((value, type_name)) = try_parse_property(parser, name) {
            properties.insert((*name).to_string(), value);
            property_types.insert((*name).to_string(), Value::String(type_name));
        }
    }

    // Second pass: schema-wide parsing (best effort). This fills provider-specific
    // fields and skips problematic ones when serializer fails.
    let mut classic_metadata = None;
    match parse_properties_via_serializer(record, schema) {
        Some((serializer_props, classic)) => {
            classic_metadata = classic;
            for (name, value) in serializer_props {
                if !properties.contains_key(&name) {
                    property_types
                        .insert(name.clone(), Value::String(infer_json_type_name(&value)));
                    properties.insert(name, value);
                }
            }
        }
        None if schema.classic_metadata().is_some() => {
            // The serializer rejects the whole event when one TDH template property cannot be
            // read from ferrisetw's synthetic classic buffer (e.g. the trailing `Binary` of
            // Service Control Manager 7036 / 7000, which is not part of the replacement
            // strings). Decode the replacement strings from the raw UserData instead.
            if let Some(strings) = classic_user_data_strings(record.user_buffer()) {
                for (index, text) in strings.into_iter().enumerate() {
                    let name = format!("param{}", index + 1);
                    if !properties.contains_key(&name) {
                        property_types.insert(name.clone(), Value::String("STRING".to_string()));
                        properties.insert(name, Value::String(text));
                    }
                }
            }
        }
        None => {}
    }

    // Classic events carry event_id 0 in the ETW header; the real id lives in the payload.
    // `header.classic` comes from the schema directly when the serializer produced nothing.
    if let Some(meta) = schema.classic_metadata() {
        let classic_metadata = classic_metadata.or_else(|| serde_json::to_value(meta).ok());
        apply_classic_header(json_event, schema.event_id(), classic_metadata);
    }

    // Third pass: decode Threat Intelligence token group struct fields.
    if context.decode_token_groups {
        decode_token_group_fields(&mut properties, &mut property_types);
    }

    json_event["properties"] = Value::Object(properties);
    json_event["property_types"] = Value::Object(property_types);
}

/// Decode the replacement strings from a classic (EventlogClassic) event's raw `UserData`.
///
/// Layout (little endian): FILETIME(8), real event id(2), qualifier(2), source name length in
/// WCHARs incl. NUL (2) + source name, SID length in bytes (2) + SID, string count (2), then
/// that many NUL-terminated UTF-16 strings. Anything after the strings (the event's binary
/// data) is ignored. Returns `None` when the payload is truncated or malformed.
#[cfg(windows)]
fn classic_user_data_strings(data: &[u8]) -> Option<Vec<String>> {
    fn read_u16(data: &[u8], offset: &mut usize) -> Option<usize> {
        let bytes = data.get(*offset..*offset + 2)?;
        *offset += 2;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]) as usize)
    }

    let mut offset = 12; // FILETIME + event id + qualifier
    let source_wchars = read_u16(data, &mut offset)?;
    offset = offset.checked_add(source_wchars.checked_mul(2)?)?;
    let sid_len = read_u16(data, &mut offset)?;
    offset = offset.checked_add(sid_len)?;
    let count = read_u16(data, &mut offset)?;

    let mut strings = Vec::with_capacity(count);
    for _ in 0..count {
        let mut wide = Vec::new();
        loop {
            let bytes = data.get(offset..offset + 2)?;
            offset += 2;
            let unit = u16::from_le_bytes([bytes[0], bytes[1]]);
            if unit == 0 {
                break;
            }
            wide.push(unit);
        }
        strings.push(String::from_utf16_lossy(&wide));
    }
    Some(strings)
}

/// Set the real event id for a classic (EventlogClassic) event and attach its
/// metadata as `header.classic` (source_name, sid_string, channel, ...).
/// Every id-keyed predicate and buffer reads `header.event_id`, so they see the real id.
#[cfg(windows)]
fn apply_classic_header(json_event: &mut Value, real_event_id: u16, metadata: Option<Value>) {
    if let Some(header) = json_event.get_mut("header") {
        header["event_id"] = json!(real_event_id);
        if let Some(meta) = metadata {
            header["classic"] = meta;
        }
    }
}

const TOKEN_GROUP_FIELDS: &[(&str, &str)] = &[
    ("PreviousTokenGroups", "PreviousTokenGroupsCount"),
    ("CurrentTokenGroups", "CurrentTokenGroupsCount"),
];

const TOKEN_TRUST_LEVEL_FIELDS: &[(&str, &str)] = &[
    ("PreviousTokenTrustLevel", "PreviousTokenTrustLevelCount"),
    ("CurrentTokenTrustLevel", "CurrentTokenTrustLevelCount"),
];

#[cfg(windows)]
fn decode_token_group_fields(
    properties: &mut serde_json::Map<String, Value>,
    property_types: &mut serde_json::Map<String, Value>,
) {
    for (field, count_field) in TOKEN_GROUP_FIELDS {
        let hex_str = match properties.get(*field) {
            Some(Value::String(s)) => s.clone(),
            _ => continue,
        };
        if !hex_str.starts_with("0x") {
            continue;
        }

        let count = properties
            .get(*count_field)
            .and_then(|v| v.as_u64())
            .unwrap_or(u64::MAX) as usize;

        if let Some(decoded) = crate::token_decode::decode_sid_and_attributes(&hex_str, count) {
            properties.insert(field.to_string(), Value::Array(decoded));
            property_types.insert(field.to_string(), Value::String("TOKEN_GROUPS".to_string()));
        }
    }

    for (field, count_field) in TOKEN_TRUST_LEVEL_FIELDS {
        let hex_str = match properties.get(*field) {
            Some(Value::String(s)) => s.clone(),
            _ => continue,
        };
        if !hex_str.starts_with("0x") {
            continue;
        }

        let count = properties
            .get(*count_field)
            .and_then(|v| v.as_u64())
            .unwrap_or(u64::MAX) as usize;

        if let Some(decoded) = crate::token_decode::decode_sid_array(&hex_str, count) {
            properties.insert(field.to_string(), Value::Array(decoded));
            property_types.insert(
                field.to_string(),
                Value::String("TOKEN_TRUST_LEVEL".to_string()),
            );
        }
    }
}

#[cfg(windows)]
fn try_extract_symbol_address(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().and_then(|v| u64::try_from(v).ok())),
        Value::String(s) => parse_symbol_address_string(s),
        _ => None,
    }
}

#[cfg(windows)]
fn parse_symbol_address_string(input: &str) -> Option<u64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    // If value is already in the "0x... -> symbol" format, reuse the address prefix.
    let token = trimmed.split("->").next().unwrap_or(trimmed).trim();
    if let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).ok();
    }

    token.parse::<u64>().ok()
}

/// Try to parse a property using multiple type strategies.
/// Returns Some((value, type_name)) if the property exists, None otherwise.
#[cfg(windows)]
fn try_parse_property(parser: &Parser, name: &str) -> Option<(Value, String)> {
    // Try as String first (handles UnicodeString, AnsiString, SID, CountedAnsiString)
    if let Ok(val) = parser.try_parse::<String>(name) {
        return Some((Value::String(val), "STRING".to_string()));
    }

    // Try as GUID
    if let Ok(val) = parser.try_parse::<ferrisetw::GUID>(name) {
        let guid_str = format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            val.data1,
            val.data2,
            val.data3,
            val.data4[0],
            val.data4[1],
            val.data4[2],
            val.data4[3],
            val.data4[4],
            val.data4[5],
            val.data4[6],
            val.data4[7],
        );
        return Some((Value::String(guid_str), "GUID".to_string()));
    }

    // Try as Pointer. Kept as hex: pointer properties are symbolized only if the event is
    // emitted (see `SymbolPlans`).
    if let Ok(val) = parser.try_parse::<ferrisetw::parser::Pointer>(name) {
        let address = *val as u64;
        return Some((
            Value::String(util::u64_to_hex(address)),
            "POINTER".to_string(),
        ));
    }

    // NOTE: FileTime/SystemTime parsing is intentionally disabled in this pass.
    // We still parse these via schema serializer fallback below.

    // Try as boolean
    if let Ok(val) = parser.try_parse::<bool>(name) {
        return Some((json!(val), "BOOLEAN".to_string()));
    }

    // Try as various integer types (from largest to smallest to avoid truncation)
    if let Ok(val) = parser.try_parse::<u64>(name) {
        return Some((json!(val), "UINT64".to_string()));
    }
    if let Ok(val) = parser.try_parse::<i64>(name) {
        return Some((json!(val), "INT64".to_string()));
    }
    if let Ok(val) = parser.try_parse::<u32>(name) {
        return Some((json!(val), "UINT32".to_string()));
    }
    if let Ok(val) = parser.try_parse::<i32>(name) {
        return Some((json!(val), "INT32".to_string()));
    }
    if let Ok(val) = parser.try_parse::<u16>(name) {
        return Some((json!(val), "UINT16".to_string()));
    }
    if let Ok(val) = parser.try_parse::<i16>(name) {
        return Some((json!(val), "INT16".to_string()));
    }
    if let Ok(val) = parser.try_parse::<u8>(name) {
        return Some((json!(val), "UINT8".to_string()));
    }
    if let Ok(val) = parser.try_parse::<i8>(name) {
        return Some((json!(val), "INT8".to_string()));
    }

    // Try as float
    if let Ok(val) = parser.try_parse::<f64>(name) {
        return Some((json!(val), "DOUBLE".to_string()));
    }
    if let Ok(val) = parser.try_parse::<f32>(name) {
        return Some((json!(val), "FLOAT".to_string()));
    }

    // Try as binary (last resort)
    if let Ok(val) = parser.try_parse::<Vec<u8>>(name) {
        return Some((
            Value::String(util::bytes_to_hex(&val)),
            "BINARY".to_string(),
        ));
    }

    None
}

#[cfg(windows)]
fn parse_properties_via_serializer(
    record: &EventRecord,
    schema: &Schema,
) -> Option<(serde_json::Map<String, Value>, Option<Value>)> {
    let options = ferrisetw::EventSerializerOptions {
        include_schema: false,
        include_header: false,
        include_extended_data: false,
        fail_unimplemented: false,
        include_classic_event_data: true,
    };

    // Best-effort parsing: skip all schema fields if serializer fails/panics.
    let serialized = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        serde_json::to_value(ferrisetw::EventSerializer::new(record, schema, options))
    })) {
        Ok(Ok(v)) => v,
        _ => return None,
    };

    let event = serialized.get("Event")?.as_object().cloned()?;
    // Present only for classic (EventlogClassic) events.
    let classic = serialized
        .get("ClassicEventData")
        .filter(|v| v.is_object())
        .cloned();
    Some((event, classic))
}

#[cfg(windows)]
fn infer_json_type_name(value: &Value) -> String {
    match value {
        Value::Null => "NULL".to_string(),
        Value::Bool(_) => "BOOLEAN".to_string(),
        Value::Number(n) => {
            if n.is_u64() {
                "UINT64".to_string()
            } else if n.is_i64() {
                "INT64".to_string()
            } else {
                "DOUBLE".to_string()
            }
        }
        Value::String(_) => "STRING".to_string(),
        Value::Array(_) => "ARRAY".to_string(),
        Value::Object(_) => "OBJECT".to_string(),
    }
}

/// Parse extended data items from the event record.
#[cfg(windows)]
fn parse_extended_data(record: &EventRecord, json_event: &mut Value, parse_stack: bool) {
    for ext_item in record.extended_data() {
        match ext_item.to_extended_data_item() {
            ExtendedDataItem::StackTrace64(_) if !parse_stack => {}
            ExtendedDataItem::StackTrace64(stack) => {
                let addrs = stack.addresses();
                // Frames stay hex here; they are symbolized only if the event is emitted.
                let stack_json: Vec<Value> = addrs
                    .iter()
                    .map(|addr| Value::String(util::u64_to_hex(*addr)))
                    .collect();
                json_event["stack_trace"] = Value::Array(stack_json);
            }
            ExtendedDataItem::RelatedActivityId(guid) => {
                let guid_str =
                    format!(
                    "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
                    guid.data1, guid.data2, guid.data3,
                    guid.data4[0], guid.data4[1], guid.data4[2],
                    guid.data4[3], guid.data4[4], guid.data4[5],
                    guid.data4[6], guid.data4[7],
                );
                if let Some(props) = json_event.get_mut("properties") {
                    props["RelatedActivityId"] = Value::String(guid_str);
                }
                if let Some(types) = json_event.get_mut("property_types") {
                    types["RelatedActivityId"] = Value::String("GUID".to_string());
                }
            }
            _ => {
                // Other extended data types not yet supported
            }
        }
    }
}

/// Object Manager kernel provider GUID (`{89497F50-EFFE-4440-8CF2-CE6B1CDCACA7}`).
///
/// On older Windows versions the MOF schema for opcode 34 (DuplicateHandle) is
/// missing or version-mismatched, causing `event_schema()` to fail. We fall back
/// to manual byte parsing for this specific event.
const OB_PROVIDER_GUID: &str = "{89497F50-EFFE-4440-8CF2-CE6B1CDCACA7}";
const OB_DUPLICATE_HANDLE_OPCODE: u8 = 34;

/// Dispatcher called when `event_schema()` fails.
///
/// Checks whether the event matches a known provider+opcode pair for which we
/// have a hard-coded binary layout, and if so parses it directly from the raw
/// `UserData` bytes.
#[cfg(windows)]
fn try_parse_known_schemaless_event(record: &EventRecord, json_event: &mut Value) {
    let provider_guid = record.provider_id();
    let provider_guid_str = format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        provider_guid.data1,
        provider_guid.data2,
        provider_guid.data3,
        provider_guid.data4[0],
        provider_guid.data4[1],
        provider_guid.data4[2],
        provider_guid.data4[3],
        provider_guid.data4[4],
        provider_guid.data4[5],
        provider_guid.data4[6],
        provider_guid.data4[7],
    );

    if let (OB_PROVIDER_GUID, OB_DUPLICATE_HANDLE_OPCODE) =
        (provider_guid_str.as_str(), record.opcode())
    {
        parse_ob_duplicate_handle(record, json_event);
    }
}

/// Manually parse an Object Manager `DuplicateHandle` event (opcode 34, version 3).
///
/// On older Windows versions the TDH schema for this event is version-mismatched,
/// so `event_schema()` fails. The v3 wire layout (packed, no alignment padding) is:
///
/// | Field           | Type    | Size (64-bit / 32-bit) |
/// |-----------------|---------|------------------------|
/// | Object          | POINTER | 8 / 4 bytes            |
/// | SourceHandle    | uint32  | 4 bytes                |
/// | TargetHandle    | uint32  | 4 bytes                |
/// | TargetProcessId | uint32  | 4 bytes                |
/// | ObjectType      | uint16  | 2 bytes                |
///
/// The field order differs from the MOF v1 definition (where `ObjectType` is second);
/// in v3 it moves to the end. `Object` remains pointer-sized (the C++ examples
/// hardcode `uint64_t` only because they target x64 exclusively).
///
/// The raw hex payload is logged at `debug` level so any layout discrepancy can be
/// spotted if Microsoft changes the wire format again.
#[cfg(windows)]
fn parse_ob_duplicate_handle(record: &EventRecord, json_event: &mut Value) {
    let buf = record.user_buffer();
    let ptr_sz = record.pointer_size();
    let min_size = ptr_sz + 4 + 4 + 4 + 2; // 22 (64-bit) or 18 (32-bit)

    tracing::debug!(
        raw_hex = %util::bytes_to_hex(buf),
        buf_len = buf.len(),
        ptr_sz,
        "OB DuplicateHandle fallback parser"
    );

    if buf.len() < min_size {
        tracing::warn!(
            buf_len = buf.len(),
            expected = min_size,
            "OB DuplicateHandle event buffer too short for fallback parsing"
        );
        return;
    }

    let mut off = 0usize;
    let object = ob_read_pointer(buf, &mut off, ptr_sz);
    let source_handle = ob_read_u32(buf, &mut off);
    let target_handle = ob_read_u32(buf, &mut off);
    let target_process_id = ob_read_u32(buf, &mut off);
    let object_type = ob_read_u16(buf, &mut off);

    let mut properties = serde_json::Map::new();
    let mut property_types = serde_json::Map::new();

    properties.insert("Object".to_string(), json!(object));
    property_types.insert("Object".to_string(), Value::String("UINT64".to_string()));

    properties.insert(
        "SourceHandle".to_string(),
        json!(util::u64_to_hex(source_handle as u64)),
    );
    property_types.insert(
        "SourceHandle".to_string(),
        Value::String("UINT32".to_string()),
    );

    properties.insert(
        "TargetHandle".to_string(),
        json!(util::u64_to_hex(target_handle as u64)),
    );
    property_types.insert(
        "TargetHandle".to_string(),
        Value::String("UINT32".to_string()),
    );

    properties.insert("TargetProcessId".to_string(), json!(target_process_id));
    property_types.insert(
        "TargetProcessId".to_string(),
        Value::String("UINT32".to_string()),
    );

    properties.insert("ObjectType".to_string(), json!(object_type));
    property_types.insert(
        "ObjectType".to_string(),
        Value::String("UINT16".to_string()),
    );

    json_event["properties"] = Value::Object(properties);
    json_event["property_types"] = Value::Object(property_types);

    if let Some(header) = json_event.get_mut("header") {
        header["provider_name"] = Value::String("MSNT_SystemTrace".to_string());
        header["task_name"] = Value::String("ObHandleDuplicateEvent".to_string());
    }
}

/// Read a pointer-sized little-endian integer from `buf` at `*off`, advancing `*off`.
///
/// `ptr_sz` must be `4` (32-bit source process) or `8` (64-bit), as reported by
/// `EventRecord::pointer_size()`.
#[cfg(windows)]
fn ob_read_pointer(buf: &[u8], off: &mut usize, ptr_sz: usize) -> u64 {
    if ptr_sz == 4 {
        let v = u32::from_le_bytes(buf[*off..*off + 4].try_into().unwrap_or([0; 4]));
        *off += 4;
        v as u64
    } else {
        let v = u64::from_le_bytes(buf[*off..*off + 8].try_into().unwrap_or([0; 8]));
        *off += 8;
        v
    }
}

/// Read a `u16` little-endian integer from `buf` at `*off`, advancing `*off`.
#[cfg(windows)]
fn ob_read_u16(buf: &[u8], off: &mut usize) -> u16 {
    let v = u16::from_le_bytes(buf[*off..*off + 2].try_into().unwrap_or([0; 2]));
    *off += 2;
    v
}

/// Read a `u32` little-endian integer from `buf` at `*off`, advancing `*off`.
#[cfg(windows)]
fn ob_read_u32(buf: &[u8], off: &mut usize) -> u32 {
    let v = u32::from_le_bytes(buf[*off..*off + 4].try_into().unwrap_or([0; 4]));
    *off += 4;
    v
}

/// Process an incoming StackWalk event emitted by the kernel ETW logger.
///
/// When `TraceSetInformation(TraceStackTracingInfo)` is configured, the kernel emits
/// a StackWalk event (GUID `{DEF2FE46-7BD6-4B80-BD94-F57FE20D0CE3}`) immediately after
/// each matching original event in the same ETW buffer. This function parses the binary
/// payload, finds the pending original with the same QPC timestamp, attaches stack
/// frames, and emits the enriched event.
///
/// Requires `PROCESS_TRACE_MODE_RAW_TIMESTAMP` so header timestamps and payload
/// `EventTimeStamp` are both QPC ticks and can be matched exactly.
///
/// Binary layout (64-bit, version 2):
/// ```text
/// Offset  Size  Field
///      0     8  EventTimeStamp  – QPC tick of the original event (correlation key)
///      8     4  StackProcess    – PID of the original event
///     12     4  StackThread     – TID of the original event
///     16    8N  Stack frames    – return addresses (ULONGLONG each for 64-bit)
/// ```
#[cfg(windows)]
pub fn handle_stackwalk_event(
    record: &EventRecord,
    correlator: &StackCorrelationBuffer,
    symbol_resolver: Option<&dyn AddressResolver>,
    symbol_plans: &SymbolPlans,
    output: &Arc<OutputManager>,
) {
    let buf = record.user_buffer();
    // Minimum: EventTimeStamp(8) + StackProcess(4) + StackThread(4)
    if buf.len() < 16 {
        return;
    }

    // EventTimeStamp at bytes 0-7 is raw QPC — parse but use only for logging.
    let event_ts_qpc = u64::from_le_bytes(buf[0..8].try_into().unwrap_or([0; 8]));
    let stack_pid = u32::from_le_bytes(buf[8..12].try_into().unwrap_or([0; 4]));
    let stack_tid = u32::from_le_bytes(buf[12..16].try_into().unwrap_or([0; 4]));

    // Determine pointer size from event flags; StackWalk events always reflect the
    // bitness of the traced process.
    let ptr_sz = record.pointer_size();
    let frame_size = ptr_sz;
    let frames = if buf.len() > 16 {
        (buf.len() - 16) / frame_size
    } else {
        0
    };

    let raw_addresses: Vec<u64> = (0..frames)
        .map(|i| {
            let off = 16 + i * frame_size;
            if frame_size == 4 {
                let bytes: [u8; 4] = buf[off..off + 4].try_into().unwrap_or([0; 4]);
                u32::from_le_bytes(bytes) as u64
            } else {
                let bytes: [u8; 8] = buf[off..off + 8].try_into().unwrap_or([0; 8]);
                u64::from_le_bytes(bytes)
            }
        })
        .collect();

    tracing::debug!(
        event_ts_qpc,
        stack_pid,
        stack_tid,
        processor = record.processor_index(),
        frames = raw_addresses.len(),
        "StackWalk event received"
    );

    process_stackwalk(
        correlator,
        &StackWalk {
            stack_pid,
            stack_tid,
            processor: record.processor_index(),
            event_ts_qpc,
            header_timestamp: record.raw_timestamp(),
            frames: raw_addresses,
        },
        symbol_resolver,
        symbol_plans,
        output,
    );
}

/// A parsed StackWalk record.
#[cfg(windows)]
struct StackWalk {
    stack_pid: u32,
    stack_tid: u32,
    processor: u16,
    /// QPC tick of the original event (the correlation key).
    event_ts_qpc: u64,
    header_timestamp: i64,
    frames: Vec<u64>,
}

/// Attach a StackWalk record to its pending event and emit it. The stack is symbolized only
/// here, after the correlator matched an event and its deferred filters accepted it: most
/// StackWalk records belong to events a filter already dropped and must stay cheap.
/// `symbol_resolver` serves the stack frames; address properties follow the trace's own plan.
#[cfg(windows)]
fn process_stackwalk(
    correlator: &StackCorrelationBuffer,
    stackwalk: &StackWalk,
    symbol_resolver: Option<&dyn AddressResolver>,
    symbol_plans: &SymbolPlans,
    output: &Arc<OutputManager>,
) {
    let StackWalk {
        stack_pid,
        stack_tid,
        processor,
        event_ts_qpc,
        header_timestamp,
        frames,
    } = stackwalk;
    let (stack_pid, stack_tid, processor) = (*stack_pid, *stack_tid, *processor);

    let Some((mut event, post_correlation)) = correlator.consume(
        stack_pid,
        stack_tid,
        processor,
        *event_ts_qpc,
        *header_timestamp,
    ) else {
        // No match means the original event was filtered out — silently discard.
        tracing::debug!(
            stack_pid,
            stack_tid,
            processor,
            "StackWalk event has no matching pending event (original was filtered out)"
        );
        return;
    };

    event["stack_trace"] = Value::Array(
        frames
            .iter()
            .map(|&address| Value::String(util::u64_to_hex(address)))
            .collect(),
    );

    let _stamp_scope = crate::filters::EventStampScope::enter(crate::qpc_clock::event_stamp(
        i64::try_from(*event_ts_qpc).unwrap_or(0),
    ));
    if !finalize_correlated_event(&mut event, stack_pid, stack_tid, post_correlation) {
        tracing::debug!(
            stack_pid,
            stack_tid,
            processor,
            "StackWalk event dropped by deferred process-name filter"
        );
        return;
    }

    if let Some(resolver) = symbol_resolver {
        symbolize_stack(&mut event, resolver);
    }
    symbol_plans.symbolize_properties(&mut event);
    output.output_event(&event);
}

/// Common ETW property names to try when parsing events.
/// This is a superset of property names found across common ETW providers.
const COMMON_PROPERTY_NAMES: &[&str] = &[
    // Process/Thread
    "ProcessId",
    "ProcessID",
    "ThreadId",
    "ThreadID",
    "ImageName",
    "ImageFileName",
    "CommandLine",
    "ParentProcessId",
    "ParentProcessID",
    "SessionId",
    "SessionID",
    "ExitStatus",
    // File/IO
    "FileName",
    "FileKey",
    "FileObject",
    "Offset",
    "Length",
    "Priority",
    "Irp",
    "IrpPtr",
    // Network
    "daddr",
    "saddr",
    "dport",
    "sport",
    "DestinationAddress",
    "SourceAddress",
    "DestinationPort",
    "SourcePort",
    "Protocol",
    // Registry
    "KeyName",
    "KeyHandle",
    "Status",
    "DesiredAccess",
    "Disposition",
    // Generic
    "EventName",
    "TaskName",
    "OpcodeName",
    "ActivityId",
    "RelatedActivityId",
    "UserData",
    "ReturnCode",
    "Reason",
    // DotNet
    "MethodID",
    "MethodName",
    "ModuleID",
    "ModuleName",
    "ClrInstanceID",
    // Threat Intelligence
    "TraceTag",
    "CommandName",
    "ScriptBlockText",
    "ScriptBlockId",
    // Sysmon
    "RuleName",
    "UtcTime",
    "User",
    "SourceProcessGuid",
    "TargetProcessGuid",
    "SourceImage",
    "TargetImage",
];

#[cfg(test)]
#[cfg(windows)]
mod tests {
    use super::*;
    use crate::filters::{cache_process_command_line, cache_process_name, PredicateBox};
    use crate::stack_correlator::PostCorrelationWork;
    use serde_json::json;
    use std::sync::Arc;

    #[test]
    fn apply_classic_header_sets_real_id_and_metadata() {
        let mut event =
            json!({ "header": { "event_id": 0, "provider_name": "Service Control Manager" } });
        let meta = json!({
            "real_event_id": 7045,
            "source_name": "Service Control Manager",
            "sid_string": "S-1-5-18",
            "channel": "System",
        });
        apply_classic_header(&mut event, 7045, Some(meta));
        assert_eq!(event["header"]["event_id"], json!(7045));
        assert_eq!(
            event["header"]["classic"]["source_name"],
            json!("Service Control Manager")
        );
        assert_eq!(event["header"]["classic"]["sid_string"], json!("S-1-5-18"));

        let mut no_meta = json!({ "header": { "event_id": 0 } });
        apply_classic_header(&mut no_meta, 7036, None);
        assert_eq!(no_meta["header"]["event_id"], json!(7036));
        assert!(no_meta["header"].get("classic").is_none());
    }

    fn classic_payload(source: &str, sid: &[u8], strings: &[&str], trailing: &[u8]) -> Vec<u8> {
        fn wide(text: &str) -> Vec<u8> {
            text.encode_utf16()
                .chain([0u16])
                .flat_map(|unit| unit.to_le_bytes())
                .collect()
        }
        let source_bytes = wide(source);
        let mut data = Vec::new();
        data.extend_from_slice(&133_000_000_000_000_000_i64.to_le_bytes());
        data.extend_from_slice(&7036_u16.to_le_bytes());
        data.extend_from_slice(&0x4000_u16.to_le_bytes());
        data.extend_from_slice(&((source_bytes.len() / 2) as u16).to_le_bytes());
        data.extend_from_slice(&source_bytes);
        data.extend_from_slice(&(sid.len() as u16).to_le_bytes());
        data.extend_from_slice(sid);
        data.extend_from_slice(&(strings.len() as u16).to_le_bytes());
        for text in strings {
            data.extend_from_slice(&wide(text));
        }
        data.extend_from_slice(trailing);
        data
    }

    #[test]
    fn classic_user_data_strings_decodes_strings_and_ignores_binary_tail() {
        let data = classic_payload(
            "Service Control Manager",
            &[1, 1, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0],
            &["Background Intelligent Transfer Service", "running"],
            &[b'B', 0, b'I', 0, b'T', 0, b'S', 0, b'/', 0, b'4', 0, 0, 0],
        );
        assert_eq!(
            classic_user_data_strings(&data),
            Some(vec![
                "Background Intelligent Transfer Service".to_string(),
                "running".to_string()
            ])
        );
    }

    #[test]
    fn classic_user_data_strings_handles_empty_sid_and_no_strings() {
        let data = classic_payload("Src", &[], &[], &[]);
        assert_eq!(classic_user_data_strings(&data), Some(Vec::new()));
    }

    #[test]
    fn classic_user_data_strings_rejects_truncated_payloads() {
        let data = classic_payload("Src", &[], &["one", "two"], &[]);
        assert_eq!(classic_user_data_strings(&data[..data.len() - 2]), None);
        assert_eq!(classic_user_data_strings(&data[..10]), None);
        assert_eq!(classic_user_data_strings(&[]), None);
    }

    #[test]
    fn finalize_correlated_event_applies_deferred_enrichment() {
        cache_process_name(4242, r"C:\Windows\System32\notepad.exe");
        let mut event = json!({
            "header": { "process_id": 4294967295_u64, "thread_id": 4294967295_u64 },
        });
        let work = PostCorrelationWork {
            process_name_filter: None,
            command_line_filter: None,
            enrich_header_process_name: true,
            enrich_header_process_command_line: false,
        };
        assert!(finalize_correlated_event(&mut event, 4242, 1, Some(work)));
        assert_eq!(event["header"]["correlation_process_id"], 4242);
        assert!(event["header"]["enriched_process_name"]
            .as_str()
            .unwrap()
            .contains("notepad.exe"));
    }

    #[test]
    fn finalize_correlated_event_drops_on_deferred_filter_failure() {
        let filter: Arc<PredicateBox> = Arc::new(Box::new(|event: &Value| -> bool {
            event
                .get("header")
                .and_then(|h| h.get("correlation_process_id"))
                .and_then(|v| v.as_u64())
                == Some(9999)
        }));
        let mut event = json!({
            "header": { "process_id": 4294967295_u64, "thread_id": 4294967295_u64 },
        });
        let work = PostCorrelationWork {
            process_name_filter: Some(filter),
            command_line_filter: None,
            enrich_header_process_name: false,
            enrich_header_process_command_line: false,
        };
        assert!(!finalize_correlated_event(&mut event, 4242, 1, Some(work)));
    }

    #[test]
    fn finalize_correlated_event_applies_deferred_command_line_enrichment() {
        cache_process_command_line(4242, r#"C:\Tools\Direct_Syscalls.exe -v"#);
        let mut event = json!({
            "header": { "process_id": 4294967295_u64, "thread_id": 4294967295_u64 },
        });
        let work = PostCorrelationWork {
            process_name_filter: None,
            command_line_filter: None,
            enrich_header_process_name: false,
            enrich_header_process_command_line: true,
        };
        assert!(finalize_correlated_event(&mut event, 4242, 1, Some(work)));
        assert!(event["header"]["enriched_process_command_line"]
            .as_str()
            .unwrap()
            .contains("Direct_Syscalls"));
    }

    // ---- Symbol resolution happens only for events that are emitted ----

    use crate::buffering::EventBufferConfig;
    use crate::qpc_clock::QpcClock;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Resolver that counts its calls and tags every address with `test!sym`.
    #[derive(Default)]
    struct CountingResolver {
        calls: AtomicUsize,
    }

    impl CountingResolver {
        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl AddressResolver for CountingResolver {
        fn resolve(&self, address: u64) -> String {
            self.calls.fetch_add(1, Ordering::SeqCst);
            format!("{} -> test!sym", util::u64_to_hex(address))
        }
    }

    /// Resolved text of one frame/pointer of `parsed_event`: 2 stack frames, the pointer
    /// property `FileObject` and the configured field `Addr` make 4 resolver calls.
    const RESOLVES_PER_EVENT: usize = 4;

    fn test_context(
        resolver: &Arc<CountingResolver>,
        configure: impl FnOnce(&mut SealighterContext),
    ) -> SealighterContext {
        let mut plans = SymbolPlans::default();
        plans.add(
            "t",
            Arc::clone(resolver) as Arc<dyn AddressResolver>,
            vec!["Addr".to_string()],
        );
        let mut context = SealighterContext {
            trace_name: "t".to_string(),
            dump_raw_event: false,
            provider_name: String::new(),
            symbol_plans: Arc::new(plans),
            early_filter: None,
            deferred_process_name_filter: None,
            deferred_command_line_filter: None,
            process_name_pid_property: None,
            process_command_line_pid_property: None,
            enrich_process_name: false,
            enrich_process_name_fields: Vec::new(),
            enrich_process_command_line: false,
            enrich_process_command_line_fields: Vec::new(),
            decode_token_groups: false,
            parse_event_stack: true,
            stack_correlator: None,
            qpc_clock: Arc::new(QpcClock::new().expect("qpc clock")),
        };
        configure(&mut context);
        context
    }

    /// An event as `handle_event` leaves it after parsing: addresses are still hex.
    fn parsed_event() -> Value {
        json!({
            "header": { "trace_name": "t", "event_id": 1, "process_id": 100, "thread_id": 200 },
            "properties": { "FileObject": "0xFFFF800000000010", "Addr": 4096, "Name": "x" },
            "property_types": { "FileObject": "POINTER", "Addr": "UINT64", "Name": "STRING" },
            "stack_trace": ["0x7FF800001000", "0x7FF800002000"],
        })
    }

    const IDS: RecordIds = RecordIds {
        process_id: 100,
        thread_id: 200,
        processor: 0,
        raw_timestamp: 42,
    };

    /// Output manager writing to a scratch file, plus a way to read what was emitted.
    struct CapturedOutput {
        path: std::path::PathBuf,
        output: Arc<OutputManager>,
    }

    impl CapturedOutput {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "sealighter_handler_{tag}_{}.jsonl",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&path);
            // These tests assert on `property_types`, which is off by default; nothing in the
            // test binary turns it off again.
            crate::output::set_write_property_types(true);
            let output = Arc::new(OutputManager::new_file(path.to_str().unwrap()).unwrap());
            Self { path, output }
        }

        fn events(&self) -> Vec<Value> {
            std::fs::read_to_string(&self.path)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    impl Drop for CapturedOutput {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn assert_fully_symbolized(event: &Value) {
        assert_eq!(event["stack_trace"][0], "0x7FF800001000 -> test!sym");
        assert_eq!(event["stack_trace"][1], "0x7FF800002000 -> test!sym");
        assert_eq!(
            event["properties"]["FileObject"],
            "0xFFFF800000000010 -> test!sym"
        );
        assert_eq!(event["property_types"]["FileObject"], "POINTER");
        assert_eq!(event["properties"]["Addr"], "0x1000 -> test!sym");
        assert_eq!(event["property_types"]["Addr"], "POINTER_SYMBOL");
        assert_eq!(event["properties"]["Name"], "x");
    }

    #[test]
    fn emitted_event_is_symbolized_once_at_output() {
        let resolver = Arc::new(CountingResolver::default());
        let context = test_context(&resolver, |_| {});
        let out = CapturedOutput::new("emit");
        let buffers = Arc::new(BufferManager::new());

        process_event(parsed_event(), IDS, &context, &out.output, &buffers);

        let events = out.events();
        assert_eq!(events.len(), 1);
        assert_fully_symbolized(&events[0]);
        assert_eq!(resolver.calls(), RESOLVES_PER_EVENT);
    }

    #[test]
    fn event_dropped_by_early_filter_is_never_symbolized() {
        let resolver = Arc::new(CountingResolver::default());
        let reject: Arc<PredicateBox> = Arc::new(Box::new(|_: &Value| false));
        let context = test_context(&resolver, |c| c.early_filter = Some(reject));
        let out = CapturedOutput::new("early");
        let buffers = Arc::new(BufferManager::new());

        for _ in 0..50 {
            process_event(parsed_event(), IDS, &context, &out.output, &buffers);
        }

        assert!(out.events().is_empty());
        assert_eq!(resolver.calls(), 0);
    }

    #[test]
    fn event_dropped_by_process_identity_filter_is_never_symbolized() {
        let resolver = Arc::new(CountingResolver::default());
        let reject: Arc<PredicateBox> = Arc::new(Box::new(|_: &Value| false));
        let context = test_context(&resolver, |c| c.deferred_process_name_filter = Some(reject));
        let out = CapturedOutput::new("identity");
        let buffers = Arc::new(BufferManager::new());

        process_event(parsed_event(), IDS, &context, &out.output, &buffers);

        assert!(out.events().is_empty());
        assert_eq!(resolver.calls(), 0);
    }

    #[test]
    fn buffered_events_are_symbolized_only_when_the_group_is_flushed() {
        let resolver = Arc::new(CountingResolver::default());
        let context = test_context(&resolver, |_| {});
        let out = CapturedOutput::new("buffered");
        let buffers = Arc::new(BufferManager::new());
        buffers.add_buffer_configs(
            "t",
            vec![EventBufferConfig {
                event_id: 1,
                max_before_buffering: 0,
                properties_to_compare: Vec::new(),
            }],
        );

        for _ in 0..25 {
            process_event(parsed_event(), IDS, &context, &out.output, &buffers);
        }
        assert!(out.events().is_empty());
        assert_eq!(
            resolver.calls(),
            0,
            "suppressed events must not be resolved"
        );

        let mut flushed = buffers.flush_all();
        assert_eq!(flushed.len(), 1);
        assert_eq!(flushed[0]["header"]["buffered_count"], 25);
        context.symbol_plans.symbolize(&mut flushed[0]);
        assert_fully_symbolized(&flushed[0]);
        assert_eq!(resolver.calls(), RESOLVES_PER_EVENT);
    }

    #[test]
    fn correlated_event_is_symbolized_only_when_its_stackwalk_arrives() {
        let resolver = Arc::new(CountingResolver::default());
        let correlator = Arc::new(StackCorrelationBuffer::new());
        let context = test_context(&resolver, |c| c.stack_correlator = Some(correlator.clone()));
        let out = CapturedOutput::new("correlated");
        let buffers = Arc::new(BufferManager::new());

        let mut event = parsed_event();
        event.as_object_mut().unwrap().remove("stack_trace");
        process_event(event, IDS, &context, &out.output, &buffers);
        assert!(out.events().is_empty(), "held for its StackWalk");
        assert_eq!(resolver.calls(), 0, "storing must not resolve anything");

        let stackwalk = StackWalk {
            stack_pid: 100,
            stack_tid: 200,
            processor: 0,
            event_ts_qpc: 42,
            header_timestamp: 0,
            frames: vec![0x7FF8_0000_1000, 0x7FF8_0000_2000],
        };
        process_stackwalk(
            &correlator,
            &stackwalk,
            Some(&*resolver),
            &context.symbol_plans,
            &out.output,
        );

        let events = out.events();
        assert_eq!(events.len(), 1);
        assert_fully_symbolized(&events[0]);
        assert_eq!(resolver.calls(), RESOLVES_PER_EVENT);
    }

    #[test]
    fn stackwalk_without_a_pending_event_is_not_symbolized() {
        let resolver = Arc::new(CountingResolver::default());
        let correlator = StackCorrelationBuffer::new();
        let context = test_context(&resolver, |_| {});
        let out = CapturedOutput::new("unmatched");

        let stackwalk = StackWalk {
            stack_pid: 1,
            stack_tid: 2,
            processor: 0,
            event_ts_qpc: 7,
            header_timestamp: 0,
            frames: (0..32).map(|i| 0x7FF8_0000_0000 + i * 0x10).collect(),
        };
        process_stackwalk(
            &correlator,
            &stackwalk,
            Some(&*resolver),
            &context.symbol_plans,
            &out.output,
        );

        assert!(out.events().is_empty());
        assert_eq!(resolver.calls(), 0);
    }

    #[test]
    fn correlated_event_rejected_by_a_deferred_filter_is_not_symbolized() {
        let resolver = Arc::new(CountingResolver::default());
        let correlator = Arc::new(StackCorrelationBuffer::new());
        let reject: Arc<PredicateBox> = Arc::new(Box::new(|_: &Value| false));
        let context = test_context(&resolver, |c| {
            c.stack_correlator = Some(correlator.clone());
            c.deferred_process_name_filter = Some(reject);
        });
        let out = CapturedOutput::new("deferred");
        let buffers = Arc::new(BufferManager::new());

        // Orphan header (as for system calls): identity filter waits for the StackWalk.
        let ids = RecordIds {
            process_id: u32::MAX,
            thread_id: u32::MAX,
            processor: 0,
            raw_timestamp: 42,
        };
        let mut event = parsed_event();
        event["header"]["process_id"] = json!(u32::MAX);
        event["header"]["thread_id"] = json!(u32::MAX);
        process_event(event, ids, &context, &out.output, &buffers);

        let stackwalk = StackWalk {
            stack_pid: 100,
            stack_tid: 200,
            processor: 0,
            event_ts_qpc: 42,
            header_timestamp: 0,
            frames: vec![0x7FF8_0000_1000],
        };
        process_stackwalk(
            &correlator,
            &stackwalk,
            Some(&*resolver),
            &context.symbol_plans,
            &out.output,
        );

        assert!(out.events().is_empty());
        assert_eq!(resolver.calls(), 0);
    }

    #[test]
    fn traces_without_a_plan_keep_their_addresses_as_parsed() {
        let resolver = Arc::new(CountingResolver::default());
        let context = test_context(&resolver, |_| {});
        let mut event = parsed_event();
        event["header"]["trace_name"] = json!("other");
        let before = event.clone();

        context.symbol_plans.symbolize(&mut event);

        assert_eq!(event, before);
        assert_eq!(resolver.calls(), 0);
    }

    fn kernel_process_event(event_id: u64, guid: &str, pid: Value, image: &str) -> Value {
        json!({
            "header": {
                "trace_name": "t",
                "event_id": event_id,
                "provider_guid": guid,
                "process_id": 4,
                "thread_id": 8,
            },
            "properties": { "ProcessID": pid, "ImageName": image },
            "property_types": {},
        })
    }

    const KERNEL_PROCESS_GUID: &str = "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}";

    #[test]
    fn kernel_process_start_is_recognized_only_for_event_one_of_the_provider() {
        let start = kernel_process_event(1, KERNEL_PROCESS_GUID, json!(4321), r"\Device\X\a.exe");
        assert_eq!(
            kernel_process_start(&start),
            Some((4321, Some(r"\Device\X\a.exe")))
        );

        let hex_pid = kernel_process_event(1, KERNEL_PROCESS_GUID, json!("0x10E1"), "");
        assert_eq!(kernel_process_start(&hex_pid), Some((4321, Some(""))));

        let stop = kernel_process_event(2, KERNEL_PROCESS_GUID, json!(4321), "a.exe");
        assert_eq!(kernel_process_start(&stop), None);

        let other_provider = kernel_process_event(
            1,
            "{11111111-2222-3333-4444-555555555555}",
            json!(4321),
            "a.exe",
        );
        assert_eq!(kernel_process_start(&other_provider), None);

        let mut no_pid = kernel_process_event(1, KERNEL_PROCESS_GUID, json!(4321), "a.exe");
        no_pid["properties"] = json!({});
        assert_eq!(kernel_process_start(&no_pid), None);
    }

    #[test]
    fn handled_process_start_invalidates_the_cached_identity_of_a_reused_pid() {
        let pid = 0x7FFE_1001u64;
        let resolver = Arc::new(CountingResolver::default());
        let context = test_context(&resolver, |_| {});
        let out = CapturedOutput::new("pid_reuse");
        let buffers = Arc::new(BufferManager::new());

        cache_process_name(pid, r"C:\old\a.exe");
        cache_process_command_line(pid, "a.exe --old");

        // An unrelated Kernel-Process event (id 2) leaves the cache alone.
        let stop = kernel_process_event(2, KERNEL_PROCESS_GUID, json!(pid), "");
        process_event(stop, IDS, &context, &out.output, &buffers);
        assert_eq!(
            crate::filters::lookup_process_command_line(pid).as_deref(),
            Some("a.exe --old")
        );

        // The start event handled by the trace itself replaces the old owner's entry.
        let start = kernel_process_event(1, KERNEL_PROCESS_GUID, json!(pid), r"\??\C:\new\b.exe");
        process_event(start, IDS, &context, &out.output, &buffers);
        assert_eq!(
            crate::filters::lookup_process_name(pid).as_deref(),
            Some(r"C:\new\b.exe")
        );
        assert_eq!(crate::filters::lookup_process_command_line(pid), None);
        assert_eq!(out.events().len(), 2);
    }

    #[test]
    fn missing_property_objects_are_added_empty() {
        let mut event = json!({ "header": { "event_id": 1 }, "raw": "00" });
        ensure_property_objects(&mut event);
        assert_eq!(event["properties"], json!({}));
        assert_eq!(event["property_types"], json!({}));

        let mut parsed = parsed_event();
        let before = parsed.clone();
        ensure_property_objects(&mut parsed);
        assert_eq!(parsed, before, "existing objects are kept");
    }

    #[test]
    fn raw_event_header_gets_the_configured_provider_name() {
        let mut event = json!({ "header": { "provider_name": "" } });
        fill_raw_provider_name(&mut event, "process");
        assert_eq!(event["header"]["provider_name"], "process");

        for unusable in ["", "{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"] {
            let mut event = json!({ "header": { "provider_name": "" } });
            fill_raw_provider_name(&mut event, unusable);
            assert_eq!(event["header"]["provider_name"], "");
        }
    }
}
