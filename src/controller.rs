/// Controller: parses config, sets up ETW sessions, manages lifecycle.
/// This is the Rust equivalent of sealighter_controller.cpp.
use std::sync::Arc;

use tracing::{error, info, warn};

use crate::buffering::{BufferManager, EventBufferConfig};
#[cfg(windows)]
use crate::cancellable_wait::{run_cancellable, WaitOutcome, CANCEL_POLL_INTERVAL};
use crate::config::{
    format_config_parse_error, FilterPredicates, KernelTraceConfig, SealighterConfig,
    UserTraceConfig,
};
use crate::errors;
use crate::event_handler::SealighterContext;
#[cfg(windows)]
use crate::event_handler::SymbolPlans;
use crate::filters;
use crate::output::OutputManager;
use crate::qpc_clock::QpcClock;
use crate::stack_correlator::StackCorrelationBuffer;
#[cfg(windows)]
use crate::symbols::AddressResolver;
use crate::symbols::SymbolResolver;

#[cfg(windows)]
use crate::etw_control;
#[cfg(windows)]
use ferrisetw::trace::TraceTrait;

/// Main entry point. Parses config, sets up traces, runs until stopped.
/// Returns an exit code (0 for success).
pub fn run_sealighter(config_string: &str) -> i32 {
    // Parse config
    let config: SealighterConfig = match serde_json::from_str(config_string) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to parse config: {}", format_config_parse_error(&e));
            return errors::SEALIGHTER_ERROR_PARSE_CONFIG_PROPS;
        }
    };

    // Validate we have at least one provider
    if config.user_traces.is_empty() && config.kernel_traces.is_empty() {
        error!("No user or kernel providers in config file");
        return errors::SEALIGHTER_ERROR_PARSE_NO_PROVIDERS;
    }
    if let Err(message) = config.session_properties.validate() {
        error!("Invalid session_properties: {}", message);
        return errors::SEALIGHTER_ERROR_PARSE_CONFIG_PROPS;
    }
    for ut in &config.user_traces {
        if let Err(message) = filters::check_trace_filters(&ut.trace_name, ut.filters.as_ref()) {
            error!("Invalid filters: {}", message);
            return errors::SEALIGHTER_ERROR_PARSE_CONFIG_PROPS;
        }
    }
    for kt in &config.kernel_traces {
        if let Err(message) = filters::check_trace_filters(&kt.trace_name, kt.filters.as_ref()) {
            error!("Invalid filters: {}", message);
            return errors::SEALIGHTER_ERROR_PARSE_CONFIG_PROPS;
        }
    }

    // Set up output
    let output: Arc<OutputManager> = match config.session_properties.output_format.as_str() {
        "stdout" => Arc::new(OutputManager::new_stdout()),
        "file" => {
            let filename = match &config.session_properties.output_filename {
                Some(f) => f.clone(),
                None => {
                    error!("When output_format == 'file', also set 'output_filename'");
                    return errors::SEALIGHTER_ERROR_OUTPUT_FILE;
                }
            };
            match OutputManager::new_file(&filename) {
                Ok(o) => Arc::new(o),
                Err(e) => {
                    error!("Failed to open output file '{}': {}", filename, e);
                    return errors::SEALIGHTER_ERROR_OUTPUT_FILE;
                }
            }
        }
        other => {
            error!("Invalid output_format: '{}'", other);
            return errors::SEALIGHTER_ERROR_OUTPUT_FORMAT;
        }
    };

    info!(
        session_name = %config.session_properties.session_name,
        output_format = %config.session_properties.output_format,
        "Starting Sealighter"
    );

    // Set up buffering
    let buffer_manager = Arc::new(BufferManager::new());

    // Register buffer configs from all providers
    for ut in &config.user_traces {
        if !ut.buffers.is_empty() {
            let configs: Vec<EventBufferConfig> = ut
                .buffers
                .iter()
                .map(|b| EventBufferConfig {
                    event_id: b.event_id,
                    max_before_buffering: b.max_before_buffering,
                    properties_to_compare: b.properties_to_match.clone(),
                })
                .collect();
            buffer_manager.add_buffer_configs(&ut.trace_name, configs);
            warn_ignored_buffer_fields(&ut.trace_name, &ut.buffers);
        }
    }
    for kt in &config.kernel_traces {
        if !kt.buffers.is_empty() {
            let configs: Vec<EventBufferConfig> = kt
                .buffers
                .iter()
                .map(|b| EventBufferConfig {
                    event_id: b.event_id,
                    max_before_buffering: b.max_before_buffering,
                    properties_to_compare: b.properties_to_match.clone(),
                })
                .collect();
            buffer_manager.add_buffer_configs(&kt.trace_name, configs);
            warn_ignored_buffer_fields(&kt.trace_name, &kt.buffers);
        }
    }
    if config.session_properties.buffering_timout_seconds.is_some() && !buffer_manager.has_buffers()
    {
        warn!("buffering_timout_seconds has no effect: no trace defines `buffers`");
    }

    // Start the ETW sessions (Windows-only)
    #[cfg(windows)]
    {
        run_etw_sessions(&config, output, buffer_manager)
    }

    #[cfg(not(windows))]
    {
        error!("ETW is only available on Windows.");
        errors::SEALIGHTER_ERROR_NO_SESSION_CREATED
    }
}

/// The PID that drives remote symbol resolution: `symbol_resolve_pid` as is, or the PID
/// that `symbol_resolve_process` resolves to among the running processes (asking on the
/// console when several match). `None` when neither is set (local DbgHelp mode).
#[cfg(windows)]
fn resolve_symbol_resolve_pid(
    properties: &crate::config::SessionProperties,
) -> Result<Option<u32>, String> {
    if let Some(pid) = properties.symbol_resolve_pid {
        return Ok(Some(pid));
    }
    let Some(name) = properties.symbol_resolve_process.as_deref() else {
        return Ok(None);
    };
    if !cfg!(feature = "symbol-finder") {
        return Err(
            "symbol_resolve_process requires sealighter to be built with the symbol-finder feature"
                .to_string(),
        );
    }
    let name = name.trim();
    let pid = crate::process_select::resolve_pid_by_name(name).map_err(|e| e.to_string())?;
    info!(process = %name, pid, "Resolved symbol_resolve_process to a PID");
    Ok(Some(pid))
}

/// Startup warning for `buffers[].fields`: the original Sealighter accepts and ignores that
/// key (its documentation shows it, its code reads `properties_to_match`), and so does this one.
fn warn_ignored_buffer_fields(trace_name: &str, buffers: &[crate::config::BufferConfig]) {
    if crate::config::BufferConfig::any_ignored_fields(buffers) {
        warn!(
            trace_name = %trace_name,
            "`buffers[].fields` is ignored; use `properties_to_match` to name the properties that define a group"
        );
    }
}

/// ETW session properties for a session sealighter owns: the ferrisetw defaults with the
/// `buffer_size`, `minimum_buffers`, `maximum_buffers` and `flush_timer` overrides applied.
#[cfg(windows)]
fn owned_trace_properties(
    session: &str,
    tuning: &crate::config::SessionTuning,
) -> ferrisetw::trace::TraceProperties {
    let mut props = ferrisetw::trace::TraceProperties::default();
    if let Some(kb) = tuning.buffer_size_kb {
        props.buffer_size = kb;
    }
    if let Some(count) = tuning.minimum_buffers {
        props.min_buffer = count;
    }
    if let Some(count) = tuning.maximum_buffers {
        props.max_buffer = count;
    }
    if let Some(seconds) = tuning.flush_timer_secs {
        props.flush_timer = std::time::Duration::from_secs(u64::from(seconds));
    }
    if tuning.is_set() {
        info!(
            session = %session,
            buffer_size_kb = props.buffer_size,
            minimum_buffers = props.min_buffer,
            maximum_buffers = props.max_buffer,
            flush_timer_secs = props.flush_timer.as_secs().max(1),
            "Applying ETW session tuning from session_properties"
        );
    }
    props
}

/// Windows implementation: create and run ETW sessions.
#[cfg(windows)]
fn run_etw_sessions(
    config: &SealighterConfig,
    output: Arc<OutputManager>,
    buffer_manager: Arc<BufferManager>,
) -> i32 {
    use ferrisetw::{KernelTrace, UserTrace};
    use std::sync::atomic::{AtomicBool, Ordering};

    let session_name = &config.session_properties.session_name;

    // Initialize symbol resolver if any provider requests it
    let needs_symbols = config.user_traces.iter().any(|ut| ut.resolve_symbols)
        || config.kernel_traces.iter().any(|kt| kt.resolve_symbols);

    let symbol_cache_dir = config
        .session_properties
        .symbol_cache_dir
        .as_deref()
        .map(std::path::Path::new);

    // Resolve `symbol_resolve_process` (if used) to a PID now, before any ETW session
    // starts; from here on it takes the same path as `symbol_resolve_pid`.
    let symbol_resolve_pid: Option<u32> = if needs_symbols {
        match resolve_symbol_resolve_pid(&config.session_properties) {
            Ok(pid) => pid,
            Err(message) => {
                error!("{}", message);
                return errors::SEALIGHTER_ERROR_PARSE_CONFIG_PROPS;
            }
        }
    } else {
        None
    };

    // Ctrl+C / Ctrl+Break handler. Installed before any slow startup step (symbol resolver,
    // module rundown, PDB prefetch, session creation) so an early stop request is not lost:
    // every startup phase polls `running` and skips straight to the normal shutdown path.
    // A second press stops the sessions started so far by name and exits immediately.
    let running = Arc::new(AtomicBool::new(true));
    let forced_stop_sessions: Arc<parking_lot::Mutex<Vec<String>>> =
        Arc::new(parking_lot::Mutex::new(Vec::new()));
    {
        let running_ctrlc = running.clone();
        let forced_stop = forced_stop_sessions.clone();
        if let Err(e) = ctrlc::set_handler(move || {
            if running_ctrlc.swap(false, Ordering::SeqCst) {
                info!("Ctrl+C received, shutting down...");
                return;
            }
            warn!("Second Ctrl+C received; stopping ETW sessions and exiting immediately");
            for name in forced_stop.lock().iter() {
                stop_session_by_name(name);
            }
            std::process::exit(0);
        }) {
            error!("Failed to set Ctrl+C handler: {}", e);
            return errors::SEALIGHTER_ERROR_CTRL_C_REGISTER;
        }
    }

    // Construction can block (local mode registers the kernel drivers and may download their
    // PDBs), so it runs on a worker thread and a stop request abandons the wait.
    let symbol_resolver: Option<Arc<SymbolResolver>> = if needs_symbols {
        let pid = symbol_resolve_pid;
        let cache_dir = symbol_cache_dir.map(std::path::PathBuf::from);
        let constructed = run_cancellable(
            "symbol-resolver-init",
            move || SymbolResolver::new(pid, cache_dir.as_deref()),
            || !running.load(Ordering::Relaxed),
            CANCEL_POLL_INTERVAL,
        );
        match constructed {
            Ok(WaitOutcome::Done(Ok(resolver))) => {
                if let Some(p) = pid {
                    info!(pid = p, "Symbol resolution enabled for target process");
                } else {
                    info!("Symbol resolution enabled");
                }
                Some(Arc::new(resolver))
            }
            Ok(WaitOutcome::Done(Err(e))) => {
                error!(error = %e, "Failed to initialize symbol resolver");
                return errors::SEALIGHTER_ERROR_PARSE_CONFIG_PROPS;
            }
            Ok(WaitOutcome::Cancelled) => {
                warn!("Stop requested while the symbol resolver was initializing; exiting");
                return 0;
            }
            Ok(WaitOutcome::WorkerLost) => {
                error!("Symbol resolver initialization thread terminated unexpectedly");
                return errors::SEALIGHTER_ERROR_PARSE_CONFIG_PROPS;
            }
            Err(e) => {
                error!(error = %e, "Failed to start the symbol resolver initialization thread");
                return errors::SEALIGHTER_ERROR_PARSE_CONFIG_PROPS;
            }
        }
    } else {
        None
    };

    // Ctrl+C during the resolver construction: nothing was started yet.
    if !running.load(Ordering::Relaxed) {
        info!("Stop requested during startup; exiting");
        return 0;
    }

    // Which traces symbolize their events, and how. Symbols are resolved only when an event is
    // emitted (see `SymbolPlans`), never before the filters have run.
    let mut symbol_plans = SymbolPlans::default();
    if let Some(resolver) = &symbol_resolver {
        let resolver: Arc<dyn AddressResolver> = resolver.clone();
        for ut in config.user_traces.iter().filter(|ut| ut.resolve_symbols) {
            symbol_plans.add(
                &ut.trace_name,
                resolver.clone(),
                ut.symbol_resolve_fields.clone(),
            );
        }
        for kt in config.kernel_traces.iter().filter(|kt| kt.resolve_symbols) {
            symbol_plans.add(
                &kt.trace_name,
                resolver.clone(),
                kt.symbol_resolve_fields.clone(),
            );
        }
    }
    let symbol_plans = Arc::new(symbol_plans);

    // Separate providers into owned sessions and tapped sessions
    let mut owned_providers: Vec<&UserTraceConfig> = Vec::new();
    let mut tapped_sessions: std::collections::HashMap<String, Vec<&UserTraceConfig>> =
        std::collections::HashMap::new();

    for ut in &config.user_traces {
        if let Some(tap_session) = &ut.tap_session {
            tapped_sessions
                .entry(tap_session.clone())
                .or_default()
                .push(ut);
        } else {
            owned_providers.push(ut);
        }
    }

    // Fail fast when a tapped session does not exist: open_existing() succeeds for any
    // name and the failure only shows up later on the processing thread.
    for tap_session_name in tapped_sessions.keys() {
        if !tapped_session_exists(tap_session_name) {
            error!(
                session = %tap_session_name,
                "Cannot tap ETW session '{}': no such session is running. \
                 List running sessions with `logman query -ets`.",
                tap_session_name
            );
            return errors::SEALIGHTER_ERROR_NO_SESSION_CREATED;
        }
    }

    // Track traces for cleanup
    enum TraceHolder {
        User(UserTrace),
        Kernel(KernelTrace),
    }

    impl TraceHolder {
        fn stop(self) -> Result<(), ferrisetw::trace::TraceError> {
            match self {
                TraceHolder::User(t) => t.stop(),
                TraceHolder::Kernel(t) => t.stop(),
            }
        }
    }

    struct SessionHandle {
        trace: TraceHolder,
        is_tapped: bool,
        is_internal: bool,
        /// Feeds the process identity cache (`-ProcessCache`, `-ProcessCacheKernel`).
        identity_feeder: bool,
        session_name: String,
        /// The thread running `ProcessTrace` for this session (owned sessions only).
        processor: Option<std::thread::JoinHandle<()>>,
    }

    /// Stop `sessions` and deliver what ETW had already buffered for them.
    ///
    /// `ferrisetw`'s own `stop()` closes the trace first, which invalidates the callbacks
    /// while the events ETW buffered are still being delivered: they were discarded (the last
    /// events before Ctrl+C never reached the output). The sessions are stopped through ETW
    /// by name instead, the processing threads then hand the buffered events to the still
    /// valid callbacks and return; they are waited for (bounded by `SHUTDOWN_DRAIN_BUDGET`)
    /// before the trace objects are closed. Tapped sessions are only disconnected.
    fn stop_and_drain(sessions: Vec<SessionHandle>) {
        let mut draining = Vec::new();
        let mut closing = Vec::new();
        for session in sessions {
            if session.is_tapped {
                closing.push(session.trace);
            } else if stop_session_by_name(&session.session_name) {
                if let Some(processor) = session.processor {
                    draining.push((session.session_name, processor));
                }
                closing.push(session.trace);
            } else if let Err(e) = session.trace.stop() {
                error!(
                    session = %session.session_name,
                    error = ?e,
                    "Failed to stop trace"
                );
            }
        }
        for name in join_within(draining, SHUTDOWN_DRAIN_BUDGET) {
            warn!(
                session = %name,
                "Events of the session were still being delivered after {} s; continuing shutdown, the remaining ones are dropped",
                SHUTDOWN_DRAIN_BUDGET.as_secs()
            );
        }
        drop(closing);
    }

    let mut sessions: Vec<SessionHandle> = Vec::new();
    // Correlators that need to be drained at shutdown (pending events never matched a StackWalk)
    let mut pending_correlator_flush: Vec<(Arc<StackCorrelationBuffer>, Arc<OutputManager>)> =
        Vec::new();
    // SecurityTrace bypass hook must stay active for the entire tapped-session lifetime —
    // ProcessTrace also calls ControlTraceW(QUERY), not just OpenTraceW.
    let mut security_trace_bypass_active = false;
    // Set by the processing thread of a tapped session that ended with an error; the main loop
    // turns it into the exit code.
    let tap_failure: TapFailureSlot = Arc::new(parking_lot::Mutex::new(None));

    let qpc_clock = match QpcClock::new() {
        Ok(clock) => Arc::new(clock),
        Err(e) => {
            error!(error = %e, "Failed to initialize QPC clock for timestamp conversion");
            return errors::SEALIGHTER_ERROR_NO_SESSION_CREATED;
        }
    };

    // Internal kernel image_load session for remote-process symbol resolution.
    if needs_symbols {
        if let (Some(resolver), Some(target_pid)) = (symbol_resolver.as_ref(), symbol_resolve_pid) {
            if resolver.is_remote_mode() {
                let symbol_modules_session = format!("{}-SymbolModules", session_name);
                info!(
                    session = %symbol_modules_session,
                    pid = target_pid,
                    "Starting internal image_load trace for remote symbol module registration"
                );
                match start_symbol_module_session(
                    &symbol_modules_session,
                    target_pid,
                    resolver.clone(),
                ) {
                    Ok((trace, handle)) => {
                        let processor =
                            spawn_trace_processor(handle, &symbol_modules_session, None);
                        sessions.push(SessionHandle {
                            trace: TraceHolder::Kernel(trace),
                            is_tapped: false,
                            is_internal: true,
                            identity_feeder: false,
                            session_name: symbol_modules_session.clone(),
                            processor: Some(processor),
                        });
                        forced_stop_sessions
                            .lock()
                            .push(symbol_modules_session.clone());

                        // The rundown wait, kernel module registration and the PDB prefetch
                        // (60 s budget) block, so they run on a worker thread and the wait
                        // is abandoned as soon as Ctrl+C arrives. The abandoned thread does
                        // not delay process exit.
                        let startup_resolver = resolver.clone();
                        match run_cancellable(
                            "symbol-startup",
                            move || remote_symbol_startup(&startup_resolver, target_pid),
                            || !running.load(Ordering::Relaxed),
                            CANCEL_POLL_INTERVAL,
                        ) {
                            Ok(WaitOutcome::Done(())) => {}
                            Ok(WaitOutcome::Cancelled) => warn!(
                                pid = target_pid,
                                "Stop requested during remote symbol startup; abandoning the PDB prefetch and shutting down"
                            ),
                            Ok(WaitOutcome::WorkerLost) => error!(
                                pid = target_pid,
                                "Remote symbol startup thread terminated unexpectedly; continuing"
                            ),
                            Err(e) => {
                                error!(error = %e, "Failed to start the remote symbol startup thread");
                                return errors::SEALIGHTER_ERROR_NO_SESSION_CREATED;
                            }
                        }
                    }
                    Err(e) => {
                        error!(
                            session = %symbol_modules_session,
                            pid = target_pid,
                            error = ?e,
                            "Failed to start internal symbol module trace"
                        );
                        return errors::SEALIGHTER_ERROR_NO_SESSION_CREATED;
                    }
                }
            }
        }
    }

    // Dedicated process cache sessions:
    // started whenever process identity filters or enrichment are configured; they capture
    // process creation events and feed the PID/name/command-line cache. A user-mode
    // Kernel-Process session supplies the full image path; an additional kernel `process`
    // class session (one scarce kernel-logger slot) supplies the command line, even for
    // processes that exit immediately.
    if config_needs_process_cache(config) && running.load(Ordering::Relaxed) {
        let cache_session_name = format!("{}-ProcessCache", session_name);
        info!(
            session = %cache_session_name,
            "Process identity filters detected, starting dedicated process cache trace"
        );
        match start_process_cache_session(&cache_session_name) {
            Ok((trace, handle)) => {
                let control_handle = trace.control_handle_value();
                let processor = spawn_trace_processor(handle, &cache_session_name, None);
                apply_process_cache_capture_state(control_handle, &cache_session_name);
                crate::identity_wait::set_user_feeder_active();
                forced_stop_sessions.lock().push(cache_session_name.clone());
                sessions.push(SessionHandle {
                    trace: TraceHolder::User(trace),
                    is_tapped: false,
                    is_internal: true,
                    identity_feeder: true,
                    session_name: cache_session_name,
                    processor: Some(processor),
                });
            }
            Err(e) => {
                warn!(
                    error = ?e,
                    "Failed to start dedicated process cache trace; process identity filters will fall back to live process lookups"
                );
            }
        }
    }

    // ---- Create owned user trace session ----
    if !owned_providers.is_empty() && running.load(Ordering::Relaxed) {
        info!(
            session = %session_name,
            providers = owned_providers.len(),
            "Creating owned ETW session"
        );

        let mut trace_builder = UserTrace::new()
            .named(session_name.to_string())
            .set_trace_properties(owned_trace_properties(
                session_name,
                &config.session_properties.session_tuning(),
            ));

        for ut in &owned_providers {
            match build_provider(ut, &output, &buffer_manager, &symbol_plans, &qpc_clock) {
                Ok(provider) => {
                    trace_builder = trace_builder.enable(provider);
                }
                Err(code) => return code,
            }
        }

        match start_owned_session(trace_builder, session_name) {
            Ok((trace, _handle)) => {
                // Use the CONTROLTRACE_HANDLE (from StartTrace) for EnableTraceEx2 calls.
                // The returned TraceHandle is a PROCESSTRACE_HANDLE (from OpenTrace) and
                // cannot be used with EnableTraceEx2 — it would return ERROR_INVALID_PARAMETER.
                let session_handle_raw = trace.control_handle_value();
                // Apply EnableTraceEx2 for additional keywords
                apply_enable_ex2(&owned_providers, session_handle_raw);
                let processor = spawn_trace_processor(_handle, session_name, None);
                // Request rundown after the processor is running so events are received.
                apply_capture_state(&owned_providers, session_handle_raw);
                forced_stop_sessions.lock().push(session_name.to_string());
                sessions.push(SessionHandle {
                    trace: TraceHolder::User(trace),
                    is_tapped: false,
                    is_internal: false,
                    identity_feeder: false,
                    session_name: session_name.to_string(),
                    processor: Some(processor),
                });
            }
            Err(e) => {
                log_session_start_failure(
                    "owned",
                    session_name,
                    &e,
                    includes_threat_intel_provider(&owned_providers),
                );
                return errors::SEALIGHTER_ERROR_NO_SESSION_CREATED;
            }
        }
    }

    // ---- Create kernel trace session ----
    if !config.kernel_traces.is_empty() && running.load(Ordering::Relaxed) {
        let kernel_session_name = format!("{}-Kernel", session_name);
        info!(
            session = %kernel_session_name,
            providers = config.kernel_traces.len(),
            "Creating kernel ETW session"
        );

        let mut trace_builder = KernelTrace::new()
            .named(kernel_session_name.clone())
            .set_trace_properties(owned_trace_properties(
                &kernel_session_name,
                &config.session_properties.session_tuning(),
            ));

        // EVENT_TRACE_FLAG_STACK_TRACING (0x20000000) must be in EnableFlags for the kernel
        // stack-walk engine to emit StackWalk events.
        let needs_stacks = config
            .kernel_traces
            .iter()
            .any(|kt| kt.report_stacktrace && !kt.report_stacktrace_opcodes.is_empty());
        if needs_stacks {
            trace_builder = trace_builder.extra_enable_flags(0x20000000);
            info!("Kernel stack-walk engine enabled (EVENT_TRACE_FLAG_STACK_TRACING)");
        }

        // Create a shared StackCorrelationBuffer for the whole session when any provider
        // requests stack tracing. StackWalk events are emitted by the kernel into the same
        // session; we register an internal StackWalk provider to receive and correlate them.
        let stack_correlator: Option<Arc<StackCorrelationBuffer>> = if needs_stacks {
            Some(Arc::new(StackCorrelationBuffer::new()))
        } else {
            None
        };

        // Classes of one GUID (file_io, file_init_io, vamap, disk_file_io, ...) all get every
        // event of that GUID from ferrisetw; each trace keeps only the opcodes of its class.
        let opcode_filters = crate::kernel_classes::plan_opcode_filters(
            config
                .kernel_traces
                .iter()
                .map(|kt| kt.provider_name.as_str()),
        );
        for (kt, opcode_filter) in config.kernel_traces.iter().zip(opcode_filters) {
            match build_kernel_provider(
                kt,
                opcode_filter,
                &output,
                &buffer_manager,
                &symbol_plans,
                &stack_correlator,
                &qpc_clock,
            ) {
                Ok(provider) => {
                    trace_builder = trace_builder.enable(provider);
                }
                Err(code) => return code,
            }
        }

        // Register the internal StackWalk provider so ferrisetw routes StackWalk events
        // to our callback (otherwise they are silently dropped by GUID mismatch).
        if let Some(ref correlator_arc) = stack_correlator {
            let correlator_clone = correlator_arc.clone();
            let output_clone = output.clone();
            let resolver_for_stacks: Option<Arc<dyn AddressResolver>> = symbol_resolver
                .clone()
                .map(|resolver| resolver as Arc<dyn AddressResolver>);
            let plans_for_stacks = symbol_plans.clone();
            let stackwalk_provider = {
                use ferrisetw::provider::Provider;
                Provider::kernel(&STACK_WALK_KERNEL_PROVIDER)
                    .add_callback(
                        move |record: &ferrisetw::EventRecord,
                              _schema_locator: &ferrisetw::SchemaLocator| {
                            tracing::debug!(
                                opcode = record.opcode(),
                                version = record.version(),
                                buf_len = record.user_buffer().len(),
                                ptr_sz = record.pointer_size(),
                                pid = record.process_id(),
                                tid = record.thread_id(),
                                "StackWalk callback fired"
                            );
                            crate::event_handler::handle_stackwalk_event(
                                record,
                                &correlator_clone,
                                resolver_for_stacks.as_deref(),
                                &plans_for_stacks,
                                &output_clone,
                            );
                        },
                    )
                    .build()
            };
            trace_builder = trace_builder.enable(stackwalk_provider);
            info!("Internal StackWalk provider registered for stack correlation");
        }

        match trace_builder.start() {
            Ok((trace, handle)) => {
                // Apply kernel stack tracing for any provider that requested it.
                // Must be done after the session is started so the control handle is valid.
                if needs_stacks {
                    crate::etw_privileges::enable_system_profile_privilege_or_warn();
                }
                apply_kernel_stack_tracing_from_config(&config.kernel_traces, &trace);

                // Register the correlator for shutdown flush so events pending at
                // session teardown are still emitted (without a stack trace).
                if let Some(ref correlator_arc) = stack_correlator {
                    pending_correlator_flush.push((correlator_arc.clone(), output.clone()));
                }

                let processor = spawn_trace_processor(handle, &kernel_session_name, None);
                forced_stop_sessions
                    .lock()
                    .push(kernel_session_name.clone());
                sessions.push(SessionHandle {
                    trace: TraceHolder::Kernel(trace),
                    is_tapped: false,
                    is_internal: false,
                    identity_feeder: false,
                    session_name: kernel_session_name,
                    processor: Some(processor),
                });
            }
            Err(e) => {
                log_session_start_failure("kernel", &kernel_session_name, &e, false);
                return errors::SEALIGHTER_ERROR_NO_SESSION_CREATED;
            }
        }
    }

    // Kernel logger sessions (the user's `-Kernel` and this cache one) start BEFORE the tapped
    // sessions: the SecurityTrace ControlTraceW hook installed for a tap must not be active while
    // another session is started (it overflowed the stack when a kernel session started under it).
    // Kernel process cache session (command lines for the identity cache). Started after    // the user's own kernel session so that, with a single free kernel logger slot, the
    // user's trace gets it and this optional session is the one that falls back.
    if config_needs_process_cache(config) && running.load(Ordering::Relaxed) {
        let kernel_cache_session_name = format!("{}-ProcessCacheKernel", session_name);
        info!(
            session = %kernel_cache_session_name,
            "Starting kernel process cache trace for command lines (uses one kernel logger slot)"
        );
        match start_process_cache_kernel_session(&kernel_cache_session_name) {
            Ok((trace, handle)) => {
                let processor = spawn_trace_processor(handle, &kernel_cache_session_name, None);
                crate::identity_wait::set_kernel_feeder_active();
                forced_stop_sessions
                    .lock()
                    .push(kernel_cache_session_name.clone());
                sessions.push(SessionHandle {
                    trace: TraceHolder::Kernel(trace),
                    is_tapped: false,
                    is_internal: true,
                    identity_feeder: true,
                    session_name: kernel_cache_session_name,
                    processor: Some(processor),
                });
            }
            Err(e) => {
                warn!(
                    session = %kernel_cache_session_name,
                    error = ?e,
                    "Failed to start kernel process cache trace (kernel logger sessions are limited system-wide, and Administrator rights are required); command lines come from the user-mode cache and live lookups only"
                );
            }
        }
    }

    // ---- Create tapped sessions ----
    for (tap_session_name, providers) in &tapped_sessions {
        if !running.load(Ordering::Relaxed) {
            break;
        }
        info!(
            session = %tap_session_name,
            providers = providers.len(),
            "Tapping into existing ETW session"
        );
        if config.session_properties.session_tuning().is_set() {
            info!(
                session = %tap_session_name,
                "buffer_size, minimum_buffers, maximum_buffers and flush_timer are ignored for a tapped session (its owner configured it)"
            );
        }

        for ut in providers.iter().filter(|ut| ut.resolve_symbols) {
            warn!(
                session = %tap_session_name,
                provider = %ut.provider_name,
                "resolve_symbols on a tapped session: stack traces may not be available. Sealighter did not \
                 create this session, so `stack_trace` is only present if the session owner enabled stack \
                 capture on the provider; address properties are still symbolized"
            );
        }

        let mut trace_builder = UserTrace::new().named(tap_session_name.to_string());

        for ut in providers {
            match build_provider(ut, &output, &buffer_manager, &symbol_plans, &qpc_clock) {
                Ok(provider) => {
                    trace_builder = trace_builder.enable(provider);
                }
                Err(code) => return code,
            }
        }

        // If any provider for this session requests the SecurityTrace bypass, install
        // the ControlTraceW hook before open_existing(). The hook must remain active
        // until the session ends — ProcessTrace also queries session properties.
        let needs_bypass = providers.iter().any(|ut| ut.security_trace_bypass);
        if needs_bypass && !security_trace_bypass_active {
            match crate::security_trace_bypass::install(tap_session_name) {
                Ok(()) => security_trace_bypass_active = true,
                Err(e) => {
                    warn!(
                        session = %tap_session_name,
                        error = ?e,
                        "SecurityTrace bypass install failed; tap may fail with ACCESS_DENIED"
                    );
                }
            }
        }

        let tap_result = tap_existing_session(trace_builder, tap_session_name, &tap_failure);

        match tap_result {
            Ok(trace) => {
                // Note: EnableTraceEx2 is not applied for tapped sessions
                // since the trace handle is consumed by the processing thread
                sessions.push(SessionHandle {
                    trace: TraceHolder::User(trace),
                    is_tapped: true,
                    is_internal: false,
                    identity_feeder: false,
                    session_name: tap_session_name.to_string(),
                    processor: None,
                });
            }
            Err(e) => {
                if security_trace_bypass_active {
                    crate::security_trace_bypass::uninstall();
                    security_trace_bypass_active = false;
                }
                if is_access_denied(&e) {
                    log_session_start_failure("tapped", tap_session_name, &e, false);
                    return errors::SEALIGHTER_ERROR_NO_SESSION_CREATED;
                }
                warn!(
                    session = %tap_session_name,
                    error = ?e,
                    "Failed to tap into existing ETW session -- it may not exist or may require elevated privileges"
                );
            }
        }
    }

    let stop_during_startup = !running.load(Ordering::Relaxed);
    if stop_during_startup {
        info!("Stop requested during startup; skipping the remaining startup steps");
    }
    if sessions.is_empty() && !stop_during_startup {
        error!("No ETW sessions were created successfully");
        return errors::SEALIGHTER_ERROR_NO_SESSION_CREATED;
    }

    let owned_count = sessions
        .iter()
        .filter(|s| !s.is_tapped && !s.is_internal)
        .count();
    let tapped_count = sessions
        .iter()
        .filter(|s| s.is_tapped && !s.is_internal)
        .count();
    if tapped_count > 0 {
        // A refused tap (typically: no Administrator rights) only fails on the processing
        // thread, right after the connection is made. Give it a moment so the failure is
        // reported instead of "running".
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        while tap_failure.lock().is_none()
            && std::time::Instant::now() < deadline
            && running.load(Ordering::Relaxed)
        {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    if tap_failure.lock().is_none() && running.load(Ordering::Relaxed) {
        info!("-----------------------------------------");
        info!(
            "Sealighter running ({} owned, {} tapped sessions). Press Ctrl+C to stop.",
            owned_count, tapped_count,
        );
    }

    // Timed flush of the `buffers` groups (`buffering_timout_seconds`, default 30 s). It runs
    // until the sessions are stopped; the final flush at shutdown picks up what is left.
    let buffer_flusher = if buffer_manager.has_buffers() {
        let interval = config.session_properties.buffering_timeout();
        let sink_output = output.clone();
        let sink_plans = symbol_plans.clone();
        match crate::buffering::BufferFlusher::start(
            buffer_manager.clone(),
            interval,
            move |mut event| {
                sink_plans.symbolize(&mut event);
                sink_output.output_event(&event);
            },
        ) {
            Ok(flusher) => {
                info!(
                    interval_seconds = interval.as_secs(),
                    "Buffered event groups are written every {} s and at shutdown",
                    interval.as_secs()
                );
                Some(flusher)
            }
            Err(e) => {
                warn!(
                    error = %e,
                    "Failed to start the buffer flush thread; buffered groups are written only at shutdown"
                );
                None
            }
        }
    } else {
        None
    };

    // Wait for Ctrl+C, or for a tapped session to fail (its error is already logged).
    let mut exit_code = 0;
    while running.load(Ordering::Relaxed) {
        if let Some(failure) = tap_failure.lock().take() {
            error!(
                session = %failure.session_name,
                exit_code = failure.exit_code,
                "Tapped ETW session '{}' failed; exiting",
                failure.session_name
            );
            exit_code = failure.exit_code;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    info!("Shutting down...");

    if security_trace_bypass_active {
        crate::security_trace_bypass::uninstall();
    }

    // Drain instead of discard (see `stop_and_drain`): first the identity feeders, so every
    // registration ETW already buffered reaches the cache, then the waits for registrations
    // are aborted (a late registration can no longer come) and the other sessions deliver
    // their buffered events without waiting per event.
    let (feeders, other_sessions): (Vec<_>, Vec<_>) = sessions
        .into_iter()
        .partition(|session| session.identity_feeder);
    stop_and_drain(feeders);
    crate::identity_wait::begin_shutdown();
    stop_and_drain(other_sessions);

    // Stop the timed flush (joins its thread) before the final flush so the two never race.
    drop(buffer_flusher);

    // Emit suppressed-event groups (with header.buffered_count) through the normal
    // output path now that no more events can arrive.
    for mut event in buffer_manager.flush_all() {
        symbol_plans.symbolize(&mut event);
        output.output_event(&event);
    }

    // Drain any events that were waiting for StackWalk correlation but never matched
    // (e.g. StackWalk never arrived, or session ended before the match). One summary line
    // per trace instead of one line per event.
    for (correlator, out) in pending_correlator_flush {
        let mut without_stack: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for mut event in correlator.drain_all() {
            let trace_name = event["header"]["trace_name"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            *without_stack.entry(trace_name).or_default() += 1;
            symbol_plans.symbolize(&mut event);
            out.output_event(&event);
        }
        for (trace_name, count) in without_stack {
            warn!(
                trace_name = %trace_name,
                count,
                "Emitted {} event(s) without stack trace at shutdown (no StackWalk arrived)",
                count
            );
        }
    }

    exit_code
}

/// Remote-symbol startup that blocks: wait for the module rundown, register the kernel
/// drivers, then prefetch the PDBs (60 s budget). Runs on a worker thread so the caller can
/// abandon it on Ctrl+C.
#[cfg(windows)]
fn remote_symbol_startup(resolver: &SymbolResolver, target_pid: u32) {
    let startup_phase = std::time::Instant::now();
    let modules_ready = resolver.wait_for_initial_modules(std::time::Duration::from_secs(5));
    info!(
        pid = target_pid,
        elapsed_ms = startup_phase.elapsed().as_millis(),
        "Remote symbol startup: module rundown wait finished"
    );
    if !modules_ready {
        warn!(
            pid = target_pid,
            "No remote modules registered from DCStart rundown; remote symbol resolution will likely fail"
        );
    }

    let startup_phase = std::time::Instant::now();
    match resolver.register_kernel_modules() {
        Ok(count) => info!(
            pid = target_pid,
            registered = count,
            "Kernel modules added to PDB symbol map"
        ),
        Err(e) => {
            warn!(pid = target_pid, error = %e, "Failed to register kernel modules for PDB symbol resolution")
        }
    }
    info!(
        pid = target_pid,
        elapsed_ms = startup_phase.elapsed().as_millis(),
        "Remote symbol startup: kernel module registration finished"
    );

    let startup_phase = std::time::Instant::now();
    if let Err(e) = resolver.prefetch_all_pdbs(std::time::Duration::from_secs(60)) {
        warn!(pid = target_pid, error = %e, "PDB prefetch encountered errors; continuing with partial cache");
    }
    info!(
        pid = target_pid,
        elapsed_ms = startup_phase.elapsed().as_millis(),
        "Remote symbol startup: PDB prefetch finished"
    );
}

/// Best-effort stop of a running ETW session by name: the forced-exit path of a second
/// Ctrl+C (the owning `Trace` objects are not reachable from the handler thread) and the
/// regular shutdown, which must not go through `Trace::stop` (see `stop_and_drain`).
/// Returns whether the session was stopped.
#[cfg(windows)]
fn stop_session_by_name(session_name: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Diagnostics::Etw::{
        ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_PROPERTIES,
    };

    const NAME_BYTES: usize = 1024 * 2;
    let total = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 2 * NAME_BYTES;
    // u64-backed buffer keeps the EVENT_TRACE_PROPERTIES header aligned.
    let mut buf = vec![0u64; total.div_ceil(8)];
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    let wide: Vec<u16> = session_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `buf` is zeroed, large enough for the header plus name/file-name areas, and
    // outlives the call; `wide` is NUL-terminated.
    let status = unsafe {
        (*props).Wnode.BufferSize = total as u32;
        (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (*props).LogFileNameOffset =
            (std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + NAME_BYTES) as u32;
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            PCWSTR(wide.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    if status.is_ok() {
        info!(session = %session_name, "ETW session stopped");
        true
    } else {
        warn!(session = %session_name, status = status.0, "ControlTrace(STOP) did not stop the session");
        false
    }
}

/// Longest wait, per group of sessions, for the processing threads to deliver the events
/// buffered when the sessions were stopped.
#[cfg(windows)]
const SHUTDOWN_DRAIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

/// Wait until the threads finished or `budget` elapsed in total; returns the names of those
/// that did not finish (their handles are dropped, which detaches the threads).
#[cfg_attr(not(windows), allow(dead_code))]
fn join_within(
    threads: Vec<(String, std::thread::JoinHandle<()>)>,
    budget: std::time::Duration,
) -> Vec<String> {
    let deadline = std::time::Instant::now() + budget;
    let mut unfinished = Vec::new();
    for (name, handle) in threads {
        while !handle.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if handle.is_finished() {
            let _ = handle.join();
        } else {
            unfinished.push(name);
        }
    }
    unfinished
}

/// A tapped session whose processing thread ended with an error.
#[cfg(windows)]
struct TapFailure {
    session_name: String,
    exit_code: i32,
}

/// Where tapped-session processing threads report a failure to the main loop.
#[cfg(windows)]
type TapFailureSlot = Arc<parking_lot::Mutex<Option<TapFailure>>>;

/// Spawn a background thread that runs ProcessTrace on a trace handle; the returned handle
/// lets the shutdown wait until the buffered events were delivered.
///
/// With `tap_failure` set (tapped sessions), an error from ProcessTrace is also reported to
/// the main loop, which then exits instead of idling without events: exit code 11 for
/// "Access is denied" (with the Administrator hint), 15 for any other error.
#[cfg(windows)]
fn spawn_trace_processor(
    handle: ferrisetw::native::TraceHandle,
    session_name: &str,
    tap_failure: Option<&TapFailureSlot>,
) -> std::thread::JoinHandle<()> {
    let process_session_name = session_name.to_string();
    let tap_failure = tap_failure.cloned();
    std::thread::spawn(move || {
        info!(
            session = %process_session_name,
            "Starting to process events from session"
        );
        if let Err(e) = ferrisetw::UserTrace::process_from_handle(handle) {
            let access_denied = is_access_denied(&e);
            if access_denied {
                error!(
                    session = %process_session_name,
                    error = ?e,
                    "Error processing events from session '{}': Access is denied. \
                     Administrator rights are required to read ETW sessions; run from an \
                     elevated prompt.",
                    process_session_name
                );
            } else {
                error!(
                    session = %process_session_name,
                    error = ?e,
                    "Error processing events from session"
                );
            }
            if let Some(slot) = &tap_failure {
                slot.lock().get_or_insert(TapFailure {
                    session_name: process_session_name.clone(),
                    exit_code: if access_denied {
                        errors::SEALIGHTER_ERROR_NO_SESSION_CREATED
                    } else {
                        errors::SEALIGHTER_ERROR_SESSION_PROCESSING
                    },
                });
            }
        }
        info!(
            session = %process_session_name,
            "Stopped processing events from session"
        );
    })
}

#[cfg(windows)]
struct TraceFilterContext {
    early_filter: Option<Arc<filters::PredicateBox>>,
    deferred_process_name_filter: Option<Arc<filters::PredicateBox>>,
    deferred_command_line_filter: Option<Arc<filters::PredicateBox>>,
    process_name_pid_property: Option<String>,
    process_command_line_pid_property: Option<String>,
}

#[cfg(windows)]
fn build_filter_context(filter_config: Option<&crate::config::FilterConfig>) -> TraceFilterContext {
    let Some(config) = filter_config else {
        return TraceFilterContext {
            early_filter: None,
            deferred_process_name_filter: None,
            deferred_command_line_filter: None,
            process_name_pid_property: None,
            process_command_line_pid_property: None,
        };
    };
    let split = filters::build_split_filter(config);
    TraceFilterContext {
        early_filter: split.early.map(Arc::new),
        deferred_process_name_filter: split.process_name.map(Arc::new),
        deferred_command_line_filter: split.command_line.map(Arc::new),
        process_name_pid_property: filters::process_name_pid_property_from_config(config),
        process_command_line_pid_property: filters::process_command_line_pid_property_from_config(
            config,
        ),
    }
}

#[cfg(windows)]
fn config_uses_process_identity_filters(config: &SealighterConfig) -> bool {
    fn uses_process_identity(fp: &FilterPredicates) -> bool {
        fp.process_name_contains.is_some()
            || fp.process_name_is.is_some()
            || fp.command_line_contains.is_some()
            || fp.command_line_is.is_some()
    }

    let trace_uses = |filters: &Option<crate::config::FilterConfig>| {
        let Some(filters) = filters else {
            return false;
        };
        filters.any_of.as_ref().is_some_and(uses_process_identity)
            || filters.all_of.as_ref().is_some_and(uses_process_identity)
            || filters.none_of.as_ref().is_some_and(uses_process_identity)
    };

    config.user_traces.iter().any(|ut| trace_uses(&ut.filters))
        || config
            .kernel_traces
            .iter()
            .any(|kt| trace_uses(&kt.filters))
}

#[cfg(windows)]
fn trace_uses_process_enrichment(ut: &UserTraceConfig) -> bool {
    ut.enrich_process_name
        || !ut.enrich_process_name_fields.is_empty()
        || ut.enrich_process_command_line
        || !ut.enrich_process_command_line_fields.is_empty()
}

#[cfg(windows)]
fn kernel_trace_uses_process_enrichment(kt: &KernelTraceConfig) -> bool {
    kt.enrich_process_name
        || !kt.enrich_process_name_fields.is_empty()
        || kt.enrich_process_command_line
        || !kt.enrich_process_command_line_fields.is_empty()
}

/// Returns true when the dedicated process cache session is needed.
#[cfg(windows)]
fn config_needs_process_cache(config: &SealighterConfig) -> bool {
    config_uses_process_identity_filters(config)
        || config.user_traces.iter().any(trace_uses_process_enrichment)
        || config
            .kernel_traces
            .iter()
            .any(kernel_trace_uses_process_enrichment)
}

/// ETW opcodes of the kernel image_load class.
#[cfg(windows)]
const IMAGE_LOAD_UNLOAD_OPCODE: u8 = 2;
#[cfg(windows)]
const IMAGE_LOAD_DCSTART_OPCODE: u8 = 3;
#[cfg(windows)]
const IMAGE_LOAD_LOAD_OPCODE: u8 = 10;

/// ETW opcode of the kernel process class "start" event (process creation).
#[cfg(windows)]
const PROCESS_START_OPCODE: u8 = 1;

/// Start an internal kernel session that keeps the remote target's module list
/// current for symbol resolution.
///
/// - image_load DCStart (rundown at session start) and Load events register modules;
/// - image_load Unload events remove the module mapped at that base;
/// - process Start events for the target PID drop modules registered before the
///   new process started (PID reuse).
#[cfg(windows)]
fn start_symbol_module_session(
    session_name: &str,
    target_pid: u32,
    resolver: Arc<SymbolResolver>,
) -> Result<(ferrisetw::KernelTrace, ferrisetw::native::TraceHandle), ferrisetw::trace::TraceError>
{
    use ferrisetw::parser::Parser;
    use ferrisetw::provider::kernel_providers::{IMAGE_LOAD_PROVIDER, PROCESS_PROVIDER};
    use ferrisetw::provider::Provider;
    use ferrisetw::KernelTrace;

    let process_resolver = Arc::clone(&resolver);

    let image_provider = Provider::kernel(&IMAGE_LOAD_PROVIDER)
        .add_callback(
            move |record: &ferrisetw::EventRecord, schema_locator: &ferrisetw::SchemaLocator| {
                let opcode = record.opcode();
                if !matches!(
                    opcode,
                    IMAGE_LOAD_DCSTART_OPCODE | IMAGE_LOAD_LOAD_OPCODE | IMAGE_LOAD_UNLOAD_OPCODE
                ) {
                    return;
                }

                let Ok(schema) = schema_locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);

                let Some(event_pid) = parse_image_load_pid(&parser) else {
                    return;
                };
                if event_pid != target_pid as u64 {
                    return;
                }

                let Some(image_base) = parse_image_load_u64(&parser, "ImageBase") else {
                    return;
                };

                if opcode == IMAGE_LOAD_UNLOAD_OPCODE {
                    match resolver.unregister_remote_module(image_base) {
                        Ok(true) => tracing::debug!(
                            pid = target_pid,
                            base = format_args!("{image_base:#x}"),
                            "Remote module unloaded"
                        ),
                        Ok(false) => {}
                        Err(e) => tracing::debug!(
                            pid = target_pid,
                            error = %e,
                            "Failed to unregister remote module from image_load Unload event"
                        ),
                    }
                    return;
                }

                let Some(image_size) = parse_image_load_u32(&parser, "ImageSize") else {
                    return;
                };
                let Ok(file_name) = parser.try_parse::<String>("FileName") else {
                    return;
                };

                if let Err(e) = resolver.register_remote_module(
                    &file_name,
                    image_base,
                    image_size,
                    record.raw_timestamp(),
                ) {
                    tracing::debug!(
                        pid = target_pid,
                        path = %file_name,
                        opcode,
                        error = %e,
                        "Failed to register remote module from image_load event"
                    );
                }
            },
        )
        .build();

    let process_provider = Provider::kernel(&PROCESS_PROVIDER)
        .add_callback(
            move |record: &ferrisetw::EventRecord, schema_locator: &ferrisetw::SchemaLocator| {
                if record.opcode() != PROCESS_START_OPCODE {
                    return;
                }

                let Ok(schema) = schema_locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);

                let Some(event_pid) = parse_image_load_pid(&parser) else {
                    return;
                };
                if event_pid != target_pid as u64 {
                    return;
                }

                // A new process now owns the target PID: everything registered by
                // earlier events belongs to the previous owner.
                match process_resolver.remove_modules_loaded_before(record.raw_timestamp()) {
                    Ok(removed) if removed > 0 => tracing::info!(
                        pid = target_pid,
                        removed,
                        "Target PID was reused by a new process; dropped modules of the previous process"
                    ),
                    Ok(_) => {}
                    Err(e) => tracing::debug!(
                        pid = target_pid,
                        error = %e,
                        "Failed to drop modules on target process start"
                    ),
                }
            },
        )
        .build();

    let trace_builder = KernelTrace::new()
        .named(session_name.to_string())
        .enable(image_provider)
        .enable(process_provider);
    trace_builder.start()
}

#[cfg(windows)]
fn parse_image_load_pid(parser: &ferrisetw::parser::Parser) -> Option<u64> {
    parser
        .try_parse::<u32>("ProcessId")
        .map(|v| v as u64)
        .or_else(|_| parser.try_parse::<u64>("ProcessId"))
        .or_else(|_| {
            parser
                .try_parse::<ferrisetw::parser::Pointer>("ProcessId")
                .map(|v| *v as u64)
        })
        .ok()
}

#[cfg(windows)]
fn parse_image_load_u64(parser: &ferrisetw::parser::Parser, name: &str) -> Option<u64> {
    parser
        .try_parse::<u64>(name)
        .ok()
        .or_else(|| {
            parser
                .try_parse::<ferrisetw::parser::Pointer>(name)
                .ok()
                .map(|v| *v as u64)
        })
        .or_else(|| parser.try_parse::<u32>(name).ok().map(|v| v as u64))
}

#[cfg(windows)]
fn parse_image_load_u32(parser: &ferrisetw::parser::Parser, name: &str) -> Option<u32> {
    parser
        .try_parse::<u32>(name)
        .ok()
        .or_else(|| parser.try_parse::<u64>(name).ok().map(|v| v as u32))
}

/// Start an internal session that listens only for process creation events.
/// This session does not output events; it only updates the process cache.
#[cfg(windows)]
fn start_process_cache_session(
    session_name: &str,
) -> Result<(ferrisetw::UserTrace, ferrisetw::native::TraceHandle), ferrisetw::trace::TraceError> {
    use ferrisetw::provider::{EventFilter, Provider};
    use ferrisetw::UserTrace;

    let provider = Provider::by_guid(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716u128)
        .any(0x10) // Kernel-Process create/start keywords
        .add_filter(EventFilter::ByEventIds(vec![1, 15])) // ProcessStart (1) and ProcessRundown (15)
        .add_callback(
            move |record: &ferrisetw::EventRecord, schema_locator: &ferrisetw::SchemaLocator| {
                let Ok(schema) = schema_locator.event_schema(record) else {
                    return;
                };
                let parser = ferrisetw::parser::Parser::create(record, &schema);

                let pid = parser
                    .try_parse::<u32>("ProcessID")
                    .map(|v| v as u64)
                    .or_else(|_| parser.try_parse::<u64>("ProcessID"))
                    .or_else(|_| {
                        parser
                            .try_parse::<ferrisetw::parser::Pointer>("ProcessID")
                            .map(|v| *v as u64)
                    })
                    .ok();

                let image_name = parser
                    .try_parse::<String>("ImageName")
                    .or_else(|_| parser.try_parse::<String>("ImageFileName"))
                    .ok();

                let command_line = parser.try_parse::<String>("CommandLine").ok();

                if let (Some(pid), Some(event)) =
                    (pid, filters::ProcessEvent::from_event_id(record.event_id()))
                {
                    filters::register_process_from_etw(
                        event,
                        pid,
                        image_name.as_deref(),
                        command_line.as_deref(),
                        crate::qpc_clock::event_stamp(record.raw_timestamp()),
                    );
                }
            },
        )
        .build();

    let trace_builder = UserTrace::new()
        .named(session_name.to_string())
        .enable(provider);
    start_owned_session(trace_builder, session_name)
}

/// Start an internal kernel session (process class only) that feeds the process cache:
/// opcode 1 (Start) and opcode 3 (DCStart rundown, delivered automatically when the session
/// starts) register ProcessId, the bare ImageFileName and the CommandLine. End events
/// (opcodes 2/4) and the other process-class opcodes are ignored. Does not output events.
#[cfg(windows)]
fn start_process_cache_kernel_session(
    session_name: &str,
) -> Result<(ferrisetw::KernelTrace, ferrisetw::native::TraceHandle), ferrisetw::trace::TraceError>
{
    use ferrisetw::parser::Parser;
    use ferrisetw::provider::kernel_providers::PROCESS_PROVIDER;
    use ferrisetw::provider::Provider;
    use ferrisetw::KernelTrace;

    let provider = Provider::kernel(&PROCESS_PROVIDER)
        .add_callback(
            move |record: &ferrisetw::EventRecord, schema_locator: &ferrisetw::SchemaLocator| {
                let Some(event) =
                    filters::ProcessEvent::from_kernel_process_opcode(record.opcode())
                else {
                    return;
                };
                let Ok(schema) = schema_locator.event_schema(record) else {
                    return;
                };
                let parser = Parser::create(record, &schema);
                let Some(pid) = parse_image_load_pid(&parser) else {
                    return;
                };
                let image_name = parser.try_parse::<String>("ImageFileName").ok();
                let command_line = parser.try_parse::<String>("CommandLine").ok();
                filters::register_process_from_etw(
                    event,
                    pid,
                    image_name.as_deref(),
                    command_line.as_deref(),
                    crate::qpc_clock::event_stamp(record.raw_timestamp()),
                );
            },
        )
        .build();

    KernelTrace::new()
        .named(session_name.to_string())
        .enable(provider)
        .start()
}

/// Issue CAPTURE_STATE for the Kernel-Process provider on the process-name cache
/// session so rundown events (event ID 15) are delivered immediately, pre-filling the
/// PID/name cache with processes that were already running at startup.
///
/// The provider is already enabled by [`start_process_cache_session`] (keywords, level
/// and the event-ID filter); it is deliberately not re-enabled here, because a second
/// ENABLE_PROVIDER without the filter descriptor would drop the event-ID filter.
///
/// Must be called after [`spawn_trace_processor`] so the processing thread is ready
/// to receive the rundown events that CAPTURE_STATE triggers.
#[cfg(windows)]
fn apply_process_cache_capture_state(session_handle: u64, session_name: &str) {
    let Some(guid) = resolve_provider_guid("Microsoft-Windows-Kernel-Process") else {
        warn!(
            session = %session_name,
            "Could not resolve Kernel-Process GUID for process cache capture state"
        );
        return;
    };

    let guid_bytes = etw_control::uuid_to_guid_bytes(&guid);
    if let Err(e) = etw_control::capture_provider_state(session_handle, &guid_bytes) {
        warn!(
            session = %session_name,
            error = ?e,
            "Failed to request capture state for process cache session"
        );
    } else {
        info!(
            session = %session_name,
            "Process rundown requested; cache will be pre-filled with already-running processes"
        );
    }
}

/// Apply the `enable_ex2_keywords` EnableTraceEx2 calls. Each call REPLACES the provider's
/// enable settings (the last mask wins; see the config docs).
///
/// `session_handle` must be the CONTROLTRACE_HANDLE value from `UserTrace::control_handle_value()`,
/// not the PROCESSTRACE_HANDLE returned by `TraceBuilder::start()`.
#[cfg(windows)]
fn apply_enable_ex2(providers: &[&UserTraceConfig], session_handle: u64) {
    for ut in providers {
        if !ut.enable_ex2_keywords.is_empty() {
            if let Some(guid) = resolve_provider_guid(&ut.provider_name) {
                let guid_bytes = etw_control::uuid_to_guid_bytes(&guid);
                let level = ut.level as u8;
                if let Err(e) = etw_control::enable_additional_keywords(
                    session_handle,
                    &guid_bytes,
                    &ut.enable_ex2_keywords,
                    level,
                ) {
                    warn!(
                        provider = %ut.provider_name,
                        error = ?e,
                        "Failed to apply EnableTraceEx2 additional keywords"
                    );
                }
            }
        }
    }
}

/// EnableTraceEx2 `EnableProperty` bits for a user-mode provider: `trace_flags` plus
/// `EVENT_ENABLE_PROPERTY_STACK_TRACE` when `report_stacktrace` is set. Shared by the
/// initial provider enable ([`build_provider`]) and the capture-state re-enable so both
/// carry identical settings.
#[cfg(windows)]
fn provider_enable_property(ut: &UserTraceConfig) -> u32 {
    use ferrisetw::provider::TraceFlags;

    let mut flags = ut.trace_flags.unwrap_or(0) as u32;
    if ut.report_stacktrace {
        flags |= TraceFlags::EVENT_ENABLE_PROPERTY_STACK_TRACE.bits();
    }
    TraceFlags::from_bits_truncate(flags).bits()
}

/// For providers with `capture_state: true`, send ENABLE_PROVIDER then CAPTURE_STATE
/// to request a rundown of the provider's current state. The ENABLE_PROVIDER call
/// is always issued first, with the same keywords, level and enable property
/// (`trace_flags` / `report_stacktrace`) the provider was originally enabled with, to
/// guarantee the correct ordering regardless of `enable_ex2_keywords`.
#[cfg(windows)]
fn apply_capture_state(providers: &[&UserTraceConfig], session_handle: u64) {
    for ut in providers {
        if ut.capture_state {
            if let Some(guid) = resolve_provider_guid(&ut.provider_name) {
                let guid_bytes = etw_control::uuid_to_guid_bytes(&guid);
                let request = etw_control::EnableTraceEx2Request {
                    provider_guid: guid_bytes,
                    keywords_any: ut.keywords_any.unwrap_or(0),
                    keywords_all: ut.keywords_all.unwrap_or(0),
                    level: ut.level as u8,
                    enable_flags: provider_enable_property(ut),
                };
                if let Err(e) = etw_control::enable_provider_on_session(session_handle, &request) {
                    warn!(
                        provider = %ut.provider_name,
                        error = ?e,
                        "Failed to send ENABLE_PROVIDER before capture state"
                    );
                    continue;
                }
                if let Err(e) = etw_control::capture_provider_state(session_handle, &guid_bytes) {
                    warn!(
                        provider = %ut.provider_name,
                        error = ?e,
                        "Failed to request capture state"
                    );
                }
            }
        }
    }
}

/// Build a ferrisetw Provider from a UserTraceConfig.
#[cfg(windows)]
fn build_provider(
    ut: &UserTraceConfig,
    output: &Arc<OutputManager>,
    buffer_manager: &Arc<BufferManager>,
    symbol_plans: &Arc<SymbolPlans>,
    qpc_clock: &Arc<QpcClock>,
) -> Result<ferrisetw::provider::Provider, i32> {
    use ferrisetw::provider::{Provider, TraceFlags};

    let guid = match resolve_provider_guid(&ut.provider_name) {
        Some(g) => g,
        None => {
            error!(
                "Failed to resolve provider: '{}': {}",
                ut.provider_name,
                crate::provider_names::unresolved_hint(&ut.provider_name)
            );
            return Err(errors::SEALIGHTER_ERROR_NO_PROVIDER);
        }
    };

    info!(
        provider = %ut.provider_name,
        trace_name = %ut.trace_name,
        guid = %guid,
        "Configuring provider"
    );

    let filter_ctx = build_filter_context(ut.filters.as_ref());

    let context = SealighterContext {
        trace_name: ut.trace_name.clone(),
        provider_name: ut.provider_name.clone(),
        dump_raw_event: ut.dump_raw_event,
        symbol_plans: symbol_plans.clone(),
        early_filter: filter_ctx.early_filter,
        deferred_process_name_filter: filter_ctx.deferred_process_name_filter,
        deferred_command_line_filter: filter_ctx.deferred_command_line_filter,
        process_name_pid_property: filter_ctx.process_name_pid_property,
        process_command_line_pid_property: filter_ctx.process_command_line_pid_property,
        enrich_process_name: ut.enrich_process_name,
        enrich_process_name_fields: ut.enrich_process_name_fields.clone(),
        enrich_process_command_line: ut.enrich_process_command_line,
        enrich_process_command_line_fields: ut.enrich_process_command_line_fields.clone(),
        decode_token_groups: ut.decode_token_groups,
        parse_event_stack: ut.report_stacktrace,
        stack_correlator: None,
        qpc_clock: qpc_clock.clone(),
    };

    let output_clone = output.clone();
    let buffer_clone = buffer_manager.clone();

    let mut provider_builder = Provider::by_guid(guid.as_u128()).add_callback(
        move |record: &ferrisetw::EventRecord, schema_locator: &ferrisetw::SchemaLocator| {
            crate::event_handler::handle_event(
                record,
                schema_locator,
                &context,
                &output_clone,
                &buffer_clone,
            );
        },
    );

    // Set keywords
    if let Some(kw_any) = ut.keywords_any {
        info!(keywords_any = format!("0x{:X}", kw_any));
        provider_builder = provider_builder.any(kw_any);
    }
    if let Some(kw_all) = ut.keywords_all {
        info!(keywords_all = format!("0x{:X}", kw_all));
        provider_builder = provider_builder.all(kw_all);
    }

    // Set level
    provider_builder = provider_builder.level(ut.level as u8);

    // Set trace flags (EnableProperty)
    let flags = provider_enable_property(ut);
    if ut.report_stacktrace {
        info!("Stacktrace reporting enabled");
    }
    if flags != 0 {
        provider_builder = provider_builder.trace_flags(TraceFlags::from_bits_truncate(flags));
    }

    Ok(provider_builder.build())
}

/// Start an owned trace session. The ferrisetw builder defaults to `stop_if_exist`: a leftover
/// session with the same name is stopped silently and replaced, and the run continues (a live
/// instance that owns that session stops receiving events). `AlreadyExist` only surfaces if
/// another session with that name is created between the stop and the start; the session is
/// then stopped and the error returned (the builder is consumed, so there is no retry).
#[cfg(windows)]
fn start_owned_session(
    trace_builder: ferrisetw::trace::TraceBuilder<ferrisetw::UserTrace>,
    session_name: &str,
) -> Result<(ferrisetw::UserTrace, ferrisetw::native::TraceHandle), ferrisetw::trace::TraceError> {
    use ferrisetw::native::EvntraceNativeError;
    use ferrisetw::trace::TraceError;

    match trace_builder.start() {
        Ok(result) => Ok(result),
        Err(TraceError::EtwNativeError(EvntraceNativeError::AlreadyExist)) => {
            info!(
                session = %session_name,
                "ETW session already exists; stopping it (this run fails, start again to create a fresh session)"
            );
            ferrisetw::trace::stop_trace_by_name(session_name)?;
            // The builder was consumed by start(), so the caller cannot retry here.
            Err(TraceError::EtwNativeError(
                EvntraceNativeError::AlreadyExist,
            ))
        }
        Err(e) => Err(e),
    }
}

/// True when `err` is an ETW "Access is denied" (the process is not elevated).
#[cfg(windows)]
fn is_access_denied(err: &ferrisetw::trace::TraceError) -> bool {
    use ferrisetw::native::EvntraceNativeError;
    use ferrisetw::trace::TraceError;
    match err {
        TraceError::EtwNativeError(EvntraceNativeError::IoError(io)) => {
            // ERROR_ACCESS_DENIED as a Win32 code or as HRESULT 0x80070005.
            matches!(io.raw_os_error(), Some(5) | Some(-2147024891))
        }
        _ => false,
    }
}

/// True when an OS error code is ERROR_NO_SYSTEM_RESOURCES (1450, "Insufficient system
/// resources exist to complete the requested service"), as a Win32 code or as HRESULT
/// 0x800705AA. ETW reports it when every session slot of a logger type is taken.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_no_system_resources_code(code: Option<i32>) -> bool {
    matches!(code, Some(1450) | Some(-2147023446))
}

/// True when `err` is ETW "Insufficient system resources" (no free logger session).
#[cfg(windows)]
fn is_no_system_resources(err: &ferrisetw::trace::TraceError) -> bool {
    use ferrisetw::native::EvntraceNativeError;
    use ferrisetw::trace::TraceError;
    match err {
        TraceError::EtwNativeError(EvntraceNativeError::IoError(io)) => {
            is_no_system_resources_code(io.raw_os_error())
        }
        _ => false,
    }
}

/// Provider GUID of Microsoft-Windows-Threat-Intelligence.
const THREAT_INTEL_PROVIDER_GUID: &str = "f4e1897c-bb5d-5668-f1d8-040f4d8dd344";

/// True when any provider in `providers` resolves to Microsoft-Windows-Threat-Intelligence.
#[cfg(windows)]
fn includes_threat_intel_provider(providers: &[&UserTraceConfig]) -> bool {
    let ti = uuid::Uuid::parse_str(THREAT_INTEL_PROVIDER_GUID).ok();
    providers
        .iter()
        .any(|p| ti.is_some() && resolve_provider_guid(&p.provider_name) == ti)
}

/// Log why an ETW session failed to start. Access denied gets an explanation: the
/// Administrator hint when not elevated, or (for sessions containing the Threat-Intelligence
/// provider) the fact that the provider refuses non-protected consumers even when elevated.
/// The original error text is always kept.
#[cfg(windows)]
fn log_session_start_failure(
    kind: &str,
    session_name: &str,
    err: &ferrisetw::trace::TraceError,
    has_threat_intel: bool,
) {
    if is_access_denied(err) {
        if has_threat_intel && crate::etw_privileges::is_process_elevated() {
            error!(
                session = %session_name,
                error = ?err,
                "Failed to start {} ETW session '{}': Access is denied even though the process is \
                 elevated. Microsoft-Windows-Threat-Intelligence refuses sessions from consumers \
                 that are not protected/ELAM-registered. Tapping an existing session that already \
                 carries the provider (tap_session) is the supported route.",
                kind,
                session_name
            );
        } else {
            error!(
                session = %session_name,
                error = ?err,
                "Failed to start {} ETW session '{}': Access is denied. \
                 Administrator rights are required to start ETW sessions; run from an elevated prompt.",
                kind,
                session_name
            );
        }
    } else if kind == "kernel" && is_no_system_resources(err) {
        error!(
            session = %session_name,
            error = ?err,
            "Failed to start {} ETW session '{}': no kernel logger session is free. Only about 8 \
             kernel logger sessions exist system-wide and other tools or sessions hold them; stop \
             the ones you do not need (list them with `logman query -ets`).",
            kind,
            session_name
        );
    } else {
        error!(
            session = %session_name,
            error = ?err,
            "Failed to start {} ETW session '{}'",
            kind,
            session_name
        );
    }
}

/// Query whether a real-time ETW session with this name is running. Only an explicit
/// "instance not found" answer counts as missing; other errors (e.g. access denied for a
/// protected session) are treated as existing so the tap attempt reports them.
#[cfg(windows)]
fn tapped_session_exists(session_name: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_WMI_INSTANCE_NOT_FOUND;
    use windows::Win32::System::Diagnostics::Etw::{
        ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES,
    };

    const NAME_BYTES: usize = 1024 * 2;
    let total = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + 2 * NAME_BYTES;
    // u64-backed buffer keeps the EVENT_TRACE_PROPERTIES header aligned.
    let mut buf = vec![0u64; total.div_ceil(8)];
    let props = buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES;
    let wide: Vec<u16> = session_name
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `buf` is zeroed, large enough for the header plus name/file-name areas, and
    // outlives the call; `wide` is NUL-terminated.
    let status = unsafe {
        (*props).Wnode.BufferSize = total as u32;
        (*props).LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        (*props).LogFileNameOffset =
            (std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + NAME_BYTES) as u32;
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            PCWSTR(wide.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    status != ERROR_WMI_INSTANCE_NOT_FOUND
}

/// Tap into an existing ETW session using open_existing().
/// Returns the UserTrace which must be kept alive for the session duration.
#[cfg(windows)]
fn tap_existing_session(
    trace_builder: ferrisetw::trace::TraceBuilder<ferrisetw::UserTrace>,
    session_name: &str,
    tap_failure: &TapFailureSlot,
) -> Result<ferrisetw::UserTrace, ferrisetw::trace::TraceError> {
    info!(session = %session_name, "Tapping into existing ETW session");

    // open_existing() comes from the ferrisetw fork at
    // github.com/ofir286/ferrisetw (branch: sealighter-rs)
    let (trace, handle) = trace_builder.open_existing()?;

    spawn_trace_processor(handle, session_name, Some(tap_failure));

    // Return the trace - it must stay alive to keep the tapped session connected.
    // When the trace is dropped (on program exit), the connection is closed.
    Ok(trace)
}

/// Try to resolve a provider name to a UUID: GUID, built-in friendly name, or any
/// provider registered on this machine (see `provider_names`).
fn resolve_provider_guid(name: &str) -> Option<uuid::Uuid> {
    crate::provider_names::resolve_user_provider(name)
}

/// Map a kernel provider name to its ferrisetw KernelProvider static.
/// The KernelProvider encodes both the event GUID and the EVENT_TRACE_FLAG_* value
/// used in EVENT_TRACE_PROPERTIES.EnableFlags when starting a KernelTrace session.
#[cfg(windows)]
pub(crate) fn kernel_provider_flags(
    name: &str,
) -> Option<&'static ferrisetw::provider::kernel_providers::KernelProvider> {
    use ferrisetw::provider::kernel_providers::*;
    match name {
        "process" => Some(&PROCESS_PROVIDER),
        "thread" => Some(&THREAD_PROVIDER),
        "image_load" => Some(&IMAGE_LOAD_PROVIDER),
        "process_counter" => Some(&PROCESS_COUNTER_PROVIDER),
        "context_switch" => Some(&CONTEXT_SWITCH_PROVIDER),
        "dpc" => Some(&DPC_PROVIDER),
        "interrupt" => Some(&INTERRUPT_PROVIDER),
        "system_call" => Some(&SYSTEM_CALL_PROVIDER),
        "disk_io" => Some(&DISK_IO_PROVIDER),
        "disk_file_io" => Some(&DISK_FILE_IO_PROVIDER),
        "disk_init_io" | "disk_io_init" => Some(&DISK_IO_INIT_PROVIDER),
        "thread_dispatch" => Some(&THREAD_DISPATCHER_PROVIDER),
        "memory_page_fault" => Some(&MEMORY_PAGE_FAULT_PROVIDER),
        "memory_hard_fault" => Some(&MEMORY_HARD_FAULT_PROVIDER),
        "virtual_alloc" => Some(&VIRTUAL_ALLOC_PROVIDER),
        "network_tcpip" => Some(&TCP_IP_PROVIDER),
        "registry" => Some(&REGISTRY_PROVIDER),
        "alpc" => Some(&ALPC_PROVIDER),
        "split_io" => Some(&SPLIT_IO_PROVIDER),
        "driver" => Some(&DRIVER_PROVIDER),
        "profile" => Some(&PROFILE_PROVIDER),
        "file_io" => Some(&FILE_IO_PROVIDER),
        "file_init_io" => Some(&FILE_INIT_IO_PROVIDER),
        "debug_print" => Some(&DEBUG_PRINT_PROVIDER),
        "vamap_provider" | "vamap" => Some(&VAMAP_PROVIDER),
        "object_manager" => Some(&OBJECT_MANAGER_PROVIDER),
        _ => {
            warn!(
                provider = %name,
                "Unknown kernel provider name. Valid names: process, thread, image_load, \
                 process_counter, context_switch, dpc, interrupt, system_call, disk_io, \
                 disk_file_io, disk_init_io, thread_dispatch, memory_page_fault, \
                 memory_hard_fault, virtual_alloc, network_tcpip, registry, alpc, split_io, \
                 driver, profile, file_io, file_init_io, debug_print, vamap_provider, \
                 object_manager"
            );
            None
        }
    }
}

/// Static `KernelProvider` for the ETW StackWalk provider (`{DEF2FE46-7BD6-4B80-BD94-F57FE20D0CE3}`).
///
/// When `TraceSetInformation(TraceStackTracingInfo)` is configured on a kernel session,
/// the kernel emits StackWalk events with this GUID immediately after each matched event.
/// Registering this provider in the session causes ferrisetw to route those events to our
/// callback instead of silently discarding them (ferrisetw dispatches only by GUID match).
///
/// flags=0 and group_mask=0 mean this provider adds nothing to `EnableFlags` or group masks
/// — it is purely a callback registration handle.
#[cfg(windows)]
static STACK_WALK_KERNEL_PROVIDER: ferrisetw::provider::kernel_providers::KernelProvider =
    ferrisetw::provider::kernel_providers::KernelProvider::new(
        windows::core::GUID {
            data1: 0xDEF2FE46,
            data2: 0x7BD6,
            data3: 0x4B80,
            data4: [0xBD, 0x94, 0xF5, 0x7F, 0xE2, 0x0D, 0x0C, 0xE3],
        },
        0,
    );

/// Build a ferrisetw kernel Provider from a KernelTraceConfig. `opcode_filter` (see
/// `kernel_classes`) drops the events of other classes that share this class's GUID.
#[cfg(windows)]
fn build_kernel_provider(
    kt: &KernelTraceConfig,
    opcode_filter: Option<crate::kernel_classes::OpcodeFilter>,
    output: &Arc<OutputManager>,
    buffer_manager: &Arc<BufferManager>,
    symbol_plans: &Arc<SymbolPlans>,
    stack_correlator: &Option<Arc<StackCorrelationBuffer>>,
    qpc_clock: &Arc<QpcClock>,
) -> Result<ferrisetw::provider::Provider, i32> {
    use ferrisetw::provider::Provider;

    let kp = match kernel_provider_flags(&kt.provider_name) {
        Some(kp) => kp,
        None => {
            error!("Failed to resolve kernel provider: '{}'", kt.provider_name);
            return Err(errors::SEALIGHTER_ERROR_NO_PROVIDER);
        }
    };

    info!(
        provider = %kt.provider_name,
        trace_name = %kt.trace_name,
        "Configuring kernel provider"
    );

    if kt.report_stacktrace && kt.report_stacktrace_opcodes.is_empty() {
        warn!(
            provider = %kt.provider_name,
            trace_name = %kt.trace_name,
            "report_stacktrace is true but report_stacktrace_opcodes is empty - no stacks will be captured. \
             Add opcode values, e.g. [34] for DuplicateHandle."
        );
    }

    let filter_ctx = build_filter_context(kt.filters.as_ref());

    let context = SealighterContext {
        trace_name: kt.trace_name.clone(),
        provider_name: kt.provider_name.clone(),
        dump_raw_event: kt.dump_raw_event,
        symbol_plans: symbol_plans.clone(),
        early_filter: filter_ctx.early_filter,
        deferred_process_name_filter: filter_ctx.deferred_process_name_filter,
        deferred_command_line_filter: filter_ctx.deferred_command_line_filter,
        process_name_pid_property: filter_ctx.process_name_pid_property,
        process_command_line_pid_property: filter_ctx.process_command_line_pid_property,
        enrich_process_name: kt.enrich_process_name,
        enrich_process_name_fields: kt.enrich_process_name_fields.clone(),
        enrich_process_command_line: kt.enrich_process_command_line,
        enrich_process_command_line_fields: kt.enrich_process_command_line_fields.clone(),
        decode_token_groups: kt.decode_token_groups,
        parse_event_stack: true,
        stack_correlator: if kt.report_stacktrace && !kt.report_stacktrace_opcodes.is_empty() {
            stack_correlator.clone()
        } else {
            None
        },
        qpc_clock: qpc_clock.clone(),
    };

    let output_clone = output.clone();
    let buffer_clone = buffer_manager.clone();

    Ok(Provider::kernel(kp)
        .add_callback(
            move |record: &ferrisetw::EventRecord, schema_locator: &ferrisetw::SchemaLocator| {
                if let Some(filter) = &opcode_filter {
                    if !filter.accepts(record.opcode()) {
                        return;
                    }
                }
                crate::event_handler::handle_event(
                    record,
                    schema_locator,
                    &context,
                    &output_clone,
                    &buffer_clone,
                );
            },
        )
        .build())
}

/// After a kernel trace session is started, call `TraceSetInformation` to request
/// stack traces for every (provider GUID, opcode) pair declared in the config.
///
/// Only providers that have `report_stacktrace: true` and a non-empty
/// `report_stacktrace_opcodes` list are processed.
#[cfg(windows)]
fn apply_kernel_stack_tracing_from_config(
    kernel_traces: &[KernelTraceConfig],
    trace: &ferrisetw::KernelTrace,
) {
    let session_handle = trace.control_handle_value();

    // Collect all (guid_bytes, opcode) pairs across all kernel trace configs.
    let mut entries: Vec<([u8; 16], u8)> = Vec::new();

    for kt in kernel_traces {
        if !kt.report_stacktrace || kt.report_stacktrace_opcodes.is_empty() {
            continue;
        }

        let kp = match kernel_provider_flags(&kt.provider_name) {
            Some(kp) => kp,
            None => {
                warn!(
                    provider = %kt.provider_name,
                    "Cannot enable stack tracing: unknown kernel provider"
                );
                continue;
            }
        };

        // Convert windows::core::GUID to the [u8; 16] format used by etw_control.
        let guid = &kp.guid;
        let mut guid_bytes = [0u8; 16];
        guid_bytes[0..4].copy_from_slice(&guid.data1.to_le_bytes());
        guid_bytes[4..6].copy_from_slice(&guid.data2.to_le_bytes());
        guid_bytes[6..8].copy_from_slice(&guid.data3.to_le_bytes());
        guid_bytes[8..16].copy_from_slice(&guid.data4);

        for &opcode in &kt.report_stacktrace_opcodes {
            entries.push((guid_bytes, opcode));
        }

        info!(
            provider = %kt.provider_name,
            opcodes = ?kt.report_stacktrace_opcodes,
            "Kernel stack tracing requested"
        );
    }

    if entries.is_empty() {
        return;
    }

    if let Err(e) = crate::etw_control::apply_kernel_stack_tracing(session_handle, &entries) {
        warn!(
            error = ?e,
            "Failed to enable kernel stack tracing via TraceSetInformation; \
             stack_trace fields will be absent from kernel events"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{is_no_system_resources_code, join_within};
    use std::time::{Duration, Instant};

    #[test]
    fn recognizes_no_system_resources_codes() {
        assert!(is_no_system_resources_code(Some(1450)));
        // HRESULT form seen in the failure log: 0x800705AA
        assert!(is_no_system_resources_code(Some(-2147023446)));
        assert!(!is_no_system_resources_code(Some(5)));
        assert!(!is_no_system_resources_code(None));
    }

    #[test]
    fn join_within_waits_for_a_finishing_thread_and_reports_a_stuck_one() {
        let (release, gate) = std::sync::mpsc::channel::<()>();
        let quick = (
            "quick".to_string(),
            std::thread::spawn(|| std::thread::sleep(Duration::from_millis(30))),
        );
        let stuck = (
            "stuck".to_string(),
            std::thread::spawn(move || {
                let _ = gate.recv();
            }),
        );
        let started = Instant::now();
        let unfinished = join_within(vec![quick, stuck], Duration::from_millis(300));
        assert_eq!(unfinished, vec!["stuck".to_string()]);
        assert!(started.elapsed() < Duration::from_secs(5));
        // lets the stuck thread end
        drop(release);
    }
}
