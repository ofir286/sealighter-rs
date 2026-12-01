//! Interactive config writer: `sealighter --new-config [output.json]`.
//!
//! The wizard walks the config schema (see `cli_help.rs`) instead of keeping its own
//! field list: every field prompt shows the description from the doc comment in
//! `config.rs`, and a field added to the config structs shows up in the walk
//! automatically. Only the guided filter builder and a few decisions (provider
//! choice, `tap_session`, output file) know field names.
//!
//! All terminal I/O goes through the [`Prompter`] trait so the logic can be driven
//! by scripted answers in tests. Prompts and messages go to stderr; nothing is
//! written to stdout.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use dialoguer::theme::ColorfulTheme;
use dialoguer::{Confirm, Input, Select};
use serde_json::{json, Map, Value};

use crate::cli_help::{self, child_path, Field, Kind, Node};
use crate::config::{format_config_parse_error, SealighterConfig};
use crate::provider_names;
use crate::util;

/// Suggested name for the saved config when none is given on the command line.
const DEFAULT_CONFIG_FILENAME: &str = "sealighter_config.json";

/// Suggested path for the event output file.
const DEFAULT_EVENTS_FILENAME: &str = "sealighter-events.jsonl";

/// Upper bound for "how many ...?" answers.
const MAX_COUNT: usize = 50;

/// Longest select list shown without scrolling.
const MENU_PAGE: usize = 15;

/// `user_traces` fields that have no effect on a tapped session (as documented on
/// `tap_session` in `config.rs`); the wizard does not ask for them once a tap is chosen.
const TAP_IGNORED_FIELDS: &[&str] = &[
    "keywords_any",
    "keywords_all",
    "level",
    "trace_flags",
    "report_stacktrace",
    "enable_ex2_keywords",
    "capture_state",
];

const CHOICE_SKIP: &str = "Skip (leave out of the file)";
const CHOICE_SET: &str = "Set a value";
const CHOICE_SKIP_REST: &str = "Skip all remaining optional fields";
const CHOICE_SYMBOLS_LOCAL: &str = "Neither (local DbgHelp symbol resolution)";
const CHOICE_SYMBOLS_PROCESS: &str = "Process image name (symbol_resolve_process)";
const CHOICE_SYMBOLS_PID: &str = "PID (symbol_resolve_pid)";

/// Terminal I/O used by the wizard.
pub trait Prompter {
    /// Show a message.
    fn say(&mut self, text: &str);
    /// Ask for a line of text; the answer is trimmed. An empty answer yields `default`
    /// when there is one, and is only returned empty when `allow_empty` is set.
    fn text(&mut self, prompt: &str, default: Option<&str>, allow_empty: bool) -> Result<String>;
    /// Ask a yes/no question.
    fn confirm(&mut self, prompt: &str, default: bool) -> Result<bool>;
    /// Ask the user to pick one of `items`; returns its index.
    fn select(&mut self, prompt: &str, items: &[String], default: usize) -> Result<usize>;
}

/// [`Prompter`] backed by `dialoguer` on the console.
pub struct TerminalPrompter {
    theme: ColorfulTheme,
}

impl TerminalPrompter {
    pub fn new() -> Self {
        Self {
            theme: crate::prompt_theme::prompt_theme(),
        }
    }
}

impl Prompter for TerminalPrompter {
    fn say(&mut self, text: &str) {
        eprintln!("{text}");
    }

    fn text(&mut self, prompt: &str, default: Option<&str>, allow_empty: bool) -> Result<String> {
        let mut input = Input::<String>::with_theme(&self.theme)
            .with_prompt(prompt)
            .allow_empty(allow_empty);
        if let Some(default) = default {
            input = input.default(default.to_string());
        }
        let answer = input.interact_text()?;
        Ok(answer.trim().to_string())
    }

    fn confirm(&mut self, prompt: &str, default: bool) -> Result<bool> {
        Ok(Confirm::with_theme(&self.theme)
            .with_prompt(prompt)
            .default(default)
            .interact()?)
    }

    fn select(&mut self, prompt: &str, items: &[String], default: usize) -> Result<usize> {
        Ok(Select::with_theme(&self.theme)
            .with_prompt(prompt)
            .items(items)
            .default(default)
            .max_length(MENU_PAGE)
            .interact()?)
    }
}

/// Fail with a clear message unless both stdin and stderr (where prompts are drawn)
/// are consoles.
pub fn ensure_interactive(stdin_is_tty: bool, stderr_is_tty: bool, exe: &str) -> Result<()> {
    if stdin_is_tty && stderr_is_tty {
        return Ok(());
    }
    bail!(
        "--new-config is interactive and needs a console on stdin and stderr (it cannot run \
         with piped or redirected input/output). To write a config without prompts, see \
         `{exe} --help config` and `{exe} --config-schema`."
    )
}

/// Entry point for `--new-config [output.json]`. `exe` is the command the user typed
/// (argv[0]); it is echoed in the final "run it with" line.
pub fn run_new_config(output: Option<&str>, exe: &str) -> Result<()> {
    ensure_interactive(
        std::io::stdin().is_terminal(),
        std::io::stderr().is_terminal(),
        exe,
    )?;

    let mut prompter = TerminalPrompter::new();
    let config = build_config(&mut prompter)?;

    let initial = match output {
        Some(path) => PathBuf::from(path),
        None => PathBuf::from(prompter.text(
            "Save the config as",
            Some(DEFAULT_CONFIG_FILENAME),
            false,
        )?),
    };
    let saved = save_config(&mut prompter, &config, initial)?;

    prompter.say(&format!("\nSaved {}", saved.display()));
    prompter.say(&format!("Run it with:\n    {}", run_command(exe, &saved)));
    prompter.say(
        "Run from an elevated (Administrator) prompt when the config uses kernel traces or \
         security-related providers.",
    );
    prompter.say(&format!(
        "Field reference: `{exe} --help config`. Editor schema: `{exe} --config-schema`."
    ));
    Ok(())
}

/// Command line that runs `config_path`, quoting parts that contain whitespace.
pub fn run_command(exe: &str, config_path: &Path) -> String {
    format!(
        "{} {}",
        quote_if_needed(exe),
        quote_if_needed(&config_path.display().to_string())
    )
}

fn quote_if_needed(text: &str) -> String {
    if text.chars().any(char::is_whitespace) {
        format!("\"{text}\"")
    } else {
        text.to_string()
    }
}

/// Write `config` to `path` (pretty JSON). When the file exists, ask before
/// overwriting and offer another name if the user declines. Returns the path written.
pub fn save_config(p: &mut dyn Prompter, config: &Value, mut path: PathBuf) -> Result<PathBuf> {
    let mut text = serde_json::to_string_pretty(config).context("failed to render the config")?;
    text.push('\n');
    loop {
        if path.exists() {
            let overwrite = p.confirm(
                &format!("{} already exists. Overwrite it?", path.display()),
                false,
            )?;
            if !overwrite {
                let other = p.text("Save the config as", None, false)?;
                path = PathBuf::from(other);
                continue;
            }
        }
        std::fs::write(&path, &text)
            .with_context(|| format!("failed to write {}", path.display()))?;
        return Ok(path);
    }
}

/// Walk the user through a new config. Returns the config as JSON after it was shown
/// and validated by deserializing it into [`SealighterConfig`].
pub fn build_config(p: &mut dyn Prompter) -> Result<Value> {
    let root = cli_help::root_node();
    p.say(
        "sealighter config wizard\n\
         Every field is described as it is asked. Skipped fields are left out of the file and \
         keep their defaults. Run `sealighter --help config` for the full field reference.",
    );
    loop {
        let config = collect(p, &root)?;
        let pretty =
            serde_json::to_string_pretty(&config).context("failed to render the config")?;
        p.say(&format!("\nGenerated config:\n{pretty}"));

        match serde_json::from_value::<SealighterConfig>(config.clone()) {
            Ok(_) => return Ok(config),
            Err(err) => {
                p.say(&format!(
                    "The generated config is not valid:\n{}",
                    format_config_parse_error(&err)
                ));
                if !p.confirm("Start over?", true)? {
                    bail!("aborted: the generated config failed validation");
                }
            }
        }
    }
}

fn collect(p: &mut dyn Prompter, root: &Node) -> Result<Value> {
    let mut config = Map::new();

    p.say("\n== Session ==");
    let (_, session_object) = section_object(root, "session_properties")?;
    config.insert(
        "session_properties".to_string(),
        Value::Object(walk_session(p, session_object)?),
    );

    let (_, user_object) = section_object(root, "user_traces")?;
    let (_, kernel_object) = section_object(root, "kernel_traces")?;

    loop {
        let mut used_names: Vec<String> = Vec::new();

        p.say("\n== User-mode providers ==");
        let user_count = prompt_count(p, "How many user-mode providers?", 1)?;
        let mut user_traces = Vec::new();
        for index in 1..=user_count {
            user_traces.push(walk_provider(
                p,
                "user_traces",
                user_object,
                index,
                &mut used_names,
            )?);
        }

        p.say("\n== Kernel providers ==");
        let kernel_count = prompt_count(p, "How many kernel providers?", 0)?;
        let mut kernel_traces = Vec::new();
        for index in 1..=kernel_count {
            kernel_traces.push(walk_provider(
                p,
                "kernel_traces",
                kernel_object,
                index,
                &mut used_names,
            )?);
        }

        if user_traces.is_empty() && kernel_traces.is_empty() {
            p.say("A config needs at least one provider. Enter at least one user-mode or kernel provider.");
            continue;
        }
        if !user_traces.is_empty() {
            config.insert("user_traces".to_string(), Value::Array(user_traces));
        }
        if !kernel_traces.is_empty() {
            config.insert("kernel_traces".to_string(), Value::Array(kernel_traces));
        }
        return Ok(Value::Object(config));
    }
}

fn find_field<'a>(node: &'a Node, name: &str) -> Result<&'a Field> {
    node.fields.iter().find(|f| f.name == name).ok_or_else(|| {
        anyhow!(
            "the config schema has no field `{name}`; the wizard is out of sync with src/config.rs"
        )
    })
}

fn section_object<'a>(root: &'a Node, name: &str) -> Result<(&'a Field, &'a Node)> {
    let field = find_field(root, name)?;
    let object = field
        .node
        .target_object()
        .ok_or_else(|| anyhow!("config section `{name}` has no fields in the schema"))?;
    Ok((field, object))
}

fn prompt_count(p: &mut dyn Prompter, prompt: &str, default: usize) -> Result<usize> {
    let default_text = default.to_string();
    loop {
        let answer = p.text(prompt, Some(default_text.as_str()), false)?;
        match answer.trim().parse::<usize>() {
            Ok(count) if count <= MAX_COUNT => return Ok(count),
            _ => p.say(&format!("Enter a whole number between 0 and {MAX_COUNT}.")),
        }
    }
}

/// `session_properties`: session name and output destination, then the optional rest.
fn walk_session(p: &mut dyn Prompter, object: &Node) -> Result<Map<String, Value>> {
    let mut out = Map::new();

    let name_field = find_field(object, "session_name")?;
    p.say(&format!("session_name: {}", name_field.node.summary()));
    let default_name = name_field.node.default.as_ref().and_then(Value::as_str);
    let name = p.text("Session name", default_name, false)?;
    out.insert("session_name".to_string(), Value::String(name));

    let format_field = find_field(object, "output_format")?;
    p.say(&format!("output_format: {}", format_field.node.summary()));
    let default_format = format_field.node.default.as_ref().and_then(Value::as_str);
    let format = prompt_string(
        p,
        "Where should events be written?",
        "output_format",
        &format_field.node,
        default_format,
    )?;
    let to_file = format.as_str() == Some("file");
    out.insert("output_format".to_string(), format);

    if to_file {
        let file_field = find_field(object, "output_filename")?;
        p.say(&format!("output_filename: {}", file_field.node.summary()));
        let path = p.text("Output file path", Some(DEFAULT_EVENTS_FILENAME), false)?;
        out.insert("output_filename".to_string(), Value::String(path));
    }

    walk_object(
        p,
        "session_properties",
        object,
        &[
            "session_name",
            "output_format",
            "output_filename",
            "symbol_resolve_pid",
            "symbol_resolve_process",
        ],
        &mut out,
    )?;
    walk_symbol_target(p, object, &mut out)?;
    Ok(out)
}

/// `symbol_resolve_pid` and `symbol_resolve_process` are mutually exclusive, so they are
/// offered as one either/or choice instead of two independent optional fields.
fn walk_symbol_target(
    p: &mut dyn Prompter,
    object: &Node,
    out: &mut Map<String, Value>,
) -> Result<()> {
    let pid_field = find_field(object, "symbol_resolve_pid")?;
    let process_field = find_field(object, "symbol_resolve_process")?;
    p.say(&format!(
        "\nRemote symbol resolution target (at most one of the two fields below):\n\
         symbol_resolve_pid: {}\n\
         symbol_resolve_process: {}",
        pid_field.node.summary(),
        process_field.node.summary()
    ));
    let choices = vec![
        CHOICE_SYMBOLS_LOCAL.to_string(),
        CHOICE_SYMBOLS_PROCESS.to_string(),
        CHOICE_SYMBOLS_PID.to_string(),
    ];
    match p.select(
        "Remote symbol resolution target (`symbol_resolve_process` or `symbol_resolve_pid`)?",
        &choices,
        0,
    )? {
        1 => {
            let name = p.text(
                "Process image name for `symbol_resolve_process` (e.g. lsass.exe)",
                None,
                false,
            )?;
            out.insert("symbol_resolve_process".to_string(), Value::String(name));
        }
        2 => {
            let value = prompt_integer(
                p,
                "Value for `session_properties.symbol_resolve_pid`",
                &pid_field.node,
                None,
            )?;
            out.insert("symbol_resolve_pid".to_string(), value);
        }
        _ => {}
    }
    Ok(())
}

/// One `user_traces` / `kernel_traces` entry: provider, trace name, `tap_session`
/// decision where the schema has it, then every other field.
fn walk_provider(
    p: &mut dyn Prompter,
    section: &str,
    object: &Node,
    index: usize,
    used_names: &mut Vec<String>,
) -> Result<Value> {
    p.say(&format!("\n--- {section} entry {index} ---"));
    let mut out = Map::new();

    let provider_field = find_field(object, "provider_name")?;
    p.say(&format!("provider_name: {}", provider_field.node.summary()));
    let provider = prompt_string(
        p,
        &format!("Provider for {section} entry {index}"),
        "provider_name",
        &provider_field.node,
        None,
    )?;
    let provider_text = cli_help::value_text(&provider);
    out.insert("provider_name".to_string(), provider);

    let trace_field = find_field(object, "trace_name")?;
    p.say(&format!("trace_name: {}", trace_field.node.summary()));
    let default_name = default_trace_name(&provider_text, index, used_names);
    let trace_name = loop {
        let name = p.text(
            &format!("Trace name for {section} entry {index}"),
            Some(default_name.as_str()),
            false,
        )?;
        if used_names.contains(&name) {
            p.say(&format!(
                "`{name}` is already used by another entry; choose a different name."
            ));
            continue;
        }
        break name;
    };
    used_names.push(trace_name.clone());
    out.insert("trace_name".to_string(), Value::String(trace_name));

    let mut skip: Vec<&str> = vec!["provider_name", "trace_name"];
    if let Ok(tap_field) = find_field(object, "tap_session") {
        skip.push("tap_session");
        p.say(cli_help::render_field(tap_field, &child_path(section, "tap_session"), 0).trim_end());
        if p.confirm(
            "Attach to an existing ETW session instead of creating one (`tap_session`)?",
            false,
        )? {
            let session = p.text("Existing session name for `tap_session`", None, false)?;
            out.insert("tap_session".to_string(), Value::String(session));
            skip.extend(TAP_IGNORED_FIELDS.iter().copied());
            p.say(&format!(
                "Not asking for options that have no effect on a tapped session: {}.",
                TAP_IGNORED_FIELDS.join(", ")
            ));
        }
    }

    walk_object(p, section, object, &skip, &mut out)?;

    if out.get("report_stacktrace") == Some(&Value::Bool(true))
        && !out.contains_key("report_stacktrace_opcodes")
    {
        p.say(
            "Note: `report_stacktrace` captures nothing until `report_stacktrace_opcodes` lists \
             at least one opcode. Add it by hand or rerun the wizard.",
        );
    }
    Ok(Value::Object(out))
}

fn default_trace_name(provider: &str, index: usize, used: &[String]) -> String {
    let base = if util::parse_guid(provider).is_some() {
        format!("trace{index}")
    } else {
        provider
            .strip_prefix("Microsoft-Windows-")
            .unwrap_or(provider)
            .to_string()
    };
    if used.contains(&base) {
        format!("{base}-{index}")
    } else {
        base
    }
}

/// Prompt for the required fields of `object` (minus `skip`), then offer the optional
/// ones one by one (Set / Skip / Skip all remaining).
fn walk_object(
    p: &mut dyn Prompter,
    path: &str,
    object: &Node,
    skip: &[&str],
    out: &mut Map<String, Value>,
) -> Result<()> {
    let fields: Vec<&Field> = object
        .fields
        .iter()
        .filter(|f| !f.name.starts_with('$') && !skip.contains(&f.name.as_str()))
        .collect();

    for field in fields.iter().copied().filter(|f| f.required) {
        let field_path = child_path(path, &field.name);
        p.say(cli_help::render_field(field, &field_path, 0).trim_end());
        match prompt_value(p, &field_path, &field.name, &field.node)? {
            Some(value) => {
                out.insert(field.name.clone(), value);
            }
            None => bail!(
                "required field `{field_path}` has no guided prompt; see `sealighter --help config {field_path}`"
            ),
        }
    }

    let optional: Vec<&Field> = fields.iter().copied().filter(|f| !f.required).collect();
    if optional.is_empty() {
        return Ok(());
    }

    let noun = if optional.len() == 1 {
        "1 optional field".to_string()
    } else {
        format!("{} optional fields", optional.len())
    };
    let walk = p.confirm(
        &format!(
            "Walk through the {noun} of `{path}` one by one? (No leaves them all at their defaults)"
        ),
        true,
    )?;
    if !walk {
        return Ok(());
    }

    let choices = vec![
        CHOICE_SKIP.to_string(),
        CHOICE_SET.to_string(),
        CHOICE_SKIP_REST.to_string(),
    ];
    for (position, field) in optional.iter().enumerate() {
        let field_path = child_path(path, &field.name);
        p.say(&format!(
            "\n[{}/{}] {}",
            position + 1,
            optional.len(),
            cli_help::render_field(field, &field_path, 0).trim_end()
        ));
        match p.select(&format!("Set `{field_path}`?"), &choices, 0)? {
            1 => {}
            2 => break,
            _ => continue,
        }

        let value = if field.name == "filters" {
            build_filters(p, &field_path, &field.node)?
        } else {
            let prompted = prompt_value(p, &field_path, &field.name, &field.node)?;
            if prompted.is_none() {
                p.say(&format!(
                    "`{field_path}` has no guided prompt; add it to the file by hand. \
                     See `sealighter --help config {field_path}`."
                ));
            }
            prompted
        };
        if let Some(value) = value {
            if !is_empty_value(&value) {
                out.insert(field.name.clone(), value);
            }
        }
    }
    Ok(())
}

fn is_empty_value(value: &Value) -> bool {
    match value {
        Value::Array(items) => items.is_empty(),
        Value::Object(map) => map.is_empty(),
        _ => false,
    }
}

/// Prompt for one value of the node's type. `None` means the type has no guided prompt
/// (free-form JSON).
fn prompt_value(
    p: &mut dyn Prompter,
    path: &str,
    field_name: &str,
    node: &Node,
) -> Result<Option<Value>> {
    let label = format!("Value for `{path}`");
    match node.kind {
        Kind::Bool => {
            // Setting a flag means turning it on, so offer the opposite of the default.
            let schema_default = node
                .default
                .as_ref()
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(Some(Value::Bool(p.confirm(&label, !schema_default)?)))
        }
        Kind::Integer => {
            let default = node
                .default
                .as_ref()
                .and_then(Value::as_u64)
                .map(|d| d.to_string());
            Ok(Some(prompt_integer(p, &label, node, default.as_deref())?))
        }
        Kind::Number => loop {
            let text = p.text(&label, None, false)?;
            match text
                .trim()
                .parse::<f64>()
                .ok()
                .and_then(serde_json::Number::from_f64)
            {
                Some(number) => return Ok(Some(Value::Number(number))),
                None => p.say("Enter a number."),
            }
        },
        Kind::Text => {
            let default = node.default.as_ref().and_then(Value::as_str);
            Ok(Some(prompt_string(p, &label, field_name, node, default)?))
        }
        Kind::Array => prompt_array(p, path, node),
        Kind::Object => {
            if node.fields.is_empty() {
                return Ok(None);
            }
            let mut map = Map::new();
            walk_object(p, path, node, &[], &mut map)?;
            Ok(Some(Value::Object(map)))
        }
        Kind::Any => Ok(None),
    }
}

/// Parse a decimal or `0x` hexadecimal unsigned integer (underscores allowed).
fn parse_integer(text: &str) -> Option<u64> {
    let cleaned = text.trim().replace('_', "");
    match cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => cleaned.parse::<u64>().ok(),
    }
}

/// Parse and range-check an integer against the schema bounds of `node`.
fn check_integer(text: &str, node: &Node) -> std::result::Result<Value, String> {
    let Some(number) = parse_integer(text) else {
        return Err(format!(
            "`{}` is not a whole number (decimal or 0x hexadecimal).",
            text.trim()
        ));
    };
    if let Some(max) = node.max_integer() {
        if number > max {
            return Err(format!("{number} is above the maximum of {max}."));
        }
    }
    if let Some(min) = node.minimum {
        if min > 0 && number < min as u64 {
            return Err(format!("{number} is below the minimum of {min}."));
        }
    }
    Ok(Value::from(number))
}

fn prompt_integer(
    p: &mut dyn Prompter,
    prompt: &str,
    node: &Node,
    default: Option<&str>,
) -> Result<Value> {
    loop {
        let text = p.text(prompt, default, false)?;
        match check_integer(&text, node) {
            Ok(value) => return Ok(value),
            Err(message) => p.say(&message),
        }
    }
}

fn split_list(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

/// A provider name the controller can resolve: a GUID, a built-in friendly name or (checked
/// on Windows only, where the registered providers can be enumerated) any provider
/// registered on this machine. Elsewhere any non-empty name is accepted and the check
/// happens when sealighter runs on the target machine.
fn validate_provider_name(name: &str) -> std::result::Result<(), String> {
    if name.trim().is_empty() {
        return Err("The provider name must not be empty.".to_string());
    }
    if !cfg!(windows) || provider_names::resolve_user_provider(name).is_some() {
        return Ok(());
    }
    Err(format!(
        "`{name}` is neither a GUID nor a built-in or registered provider name, so sealighter \
         could not resolve it: {}.",
        provider_names::unresolved_hint(name)
    ))
}

/// Prompt for a string: pick from the closed set (`enum`), pick from the examples or
/// type another value, or type a value.
fn prompt_string(
    p: &mut dyn Prompter,
    prompt: &str,
    field_name: &str,
    node: &Node,
    default: Option<&str>,
) -> Result<Value> {
    if !node.allowed.is_empty() {
        let items: Vec<String> = node.allowed.iter().map(cli_help::value_text).collect();
        let start = default
            .and_then(|d| items.iter().position(|item| item.as_str() == d))
            .unwrap_or(0);
        let chosen = p.select(prompt, &items, start)?;
        return Ok(Value::String(items[chosen].clone()));
    }

    if !node.examples.is_empty() {
        let names: Vec<String> = node.examples.iter().map(cli_help::value_text).collect();
        let mut items: Vec<String> = names
            .iter()
            .map(
                |name| match provider_names::friendly_user_provider_guid(name) {
                    Some(guid) => format!("{name}  {{{guid}}}"),
                    None => name.clone(),
                },
            )
            .collect();
        items.push("Other (type a GUID or name)".to_string());
        let chosen = p.select(prompt, &items, 0)?;
        if chosen < names.len() {
            return Ok(Value::String(names[chosen].clone()));
        }
    }

    let typed_prompt = if node.examples.is_empty() {
        prompt.to_string()
    } else {
        format!("{prompt} (type a GUID or name)")
    };
    loop {
        let text = p.text(&typed_prompt, default, false)?;
        if field_name == "provider_name" {
            if let Err(message) = validate_provider_name(&text) {
                p.say(&message);
                continue;
            }
        }
        return Ok(Value::String(text));
    }
}

/// Prompt for an array: a comma-separated list for strings and integers, a counted
/// loop of sub-objects for arrays of objects.
fn prompt_array(p: &mut dyn Prompter, path: &str, node: &Node) -> Result<Option<Value>> {
    let Some(item) = node.items.as_deref() else {
        return Ok(None);
    };
    match item.kind {
        Kind::Integer | Kind::Text => {
            let label = format!("Values for `{path}` (comma-separated)");
            loop {
                let text = p.text(&label, None, false)?;
                let parts = split_list(&text);
                if parts.is_empty() {
                    p.say("Enter at least one value.");
                    continue;
                }
                let mut values = Vec::with_capacity(parts.len());
                let mut error: Option<String> = None;
                for part in &parts {
                    if item.kind == Kind::Integer {
                        match check_integer(part, item) {
                            Ok(value) => values.push(value),
                            Err(message) => {
                                error = Some(message);
                                break;
                            }
                        }
                    } else {
                        values.push(Value::String(part.clone()));
                    }
                }
                match error {
                    Some(message) => p.say(&message),
                    None => return Ok(Some(Value::Array(values))),
                }
            }
        }
        Kind::Object => {
            let count = prompt_count(p, &format!("How many entries for `{path}`?"), 1)?;
            let mut entries = Vec::new();
            for number in 1..=count {
                p.say(&format!("\n{path} entry {number} of {count}"));
                let mut map = Map::new();
                walk_object(p, path, item, &[], &mut map)?;
                entries.push(Value::Object(map));
            }
            Ok(Some(Value::Array(entries)))
        }
        _ => Ok(None),
    }
}

/// How the guided filter builder collects the value of a predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guided {
    /// One or more numbers (event ids, opcodes, ...).
    Numbers,
    /// One or more strings.
    Strings,
    /// A `{ name, value, type }` property comparison.
    Property,
}

fn guided_kind(predicate: &str) -> Option<Guided> {
    match predicate {
        "event_id_is" | "opcode_is" | "process_id_is" | "version_is" => Some(Guided::Numbers),
        "process_name_contains"
        | "process_name_is"
        | "command_line_contains"
        | "command_line_is"
        | "any_field_contains"
        | "activity_id_is" => Some(Guided::Strings),
        name if name.starts_with("property_") => Some(Guided::Property),
        _ => None,
    }
}

/// Guided builder for `filters`: choose which of `any_of` / `all_of` / `none_of` to
/// use, then add predicates to each. Returns `None` when nothing was added.
fn build_filters(p: &mut dyn Prompter, path: &str, node: &Node) -> Result<Option<Value>> {
    let Some(filters) = node.target_object() else {
        return Ok(None);
    };
    p.say(
        "Filters run on parsed events. Each group holds predicates: `any_of` passes when at least \
         one matches, `all_of` when every one matches, `none_of` when none matches. Non-empty \
         groups are AND-ed.",
    );

    let mut out = Map::new();
    for group in &filters.fields {
        let Some(predicates) = group.node.target_object() else {
            continue;
        };
        let group_path = child_path(path, &group.name);
        p.say(&format!("{}: {}", group.name, group.node.summary()));
        if !p.confirm(&format!("Add a `{}` group to `{path}`?", group.name), false)? {
            continue;
        }
        let map = build_predicates(p, &group_path, predicates)?;
        if !map.is_empty() {
            out.insert(group.name.clone(), Value::Object(map));
        }
    }
    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(Value::Object(out)))
    }
}

fn build_predicates(
    p: &mut dyn Prompter,
    group_path: &str,
    predicates: &Node,
) -> Result<Map<String, Value>> {
    let guided: Vec<(&Field, Guided)> = predicates
        .fields
        .iter()
        .filter_map(|f| guided_kind(&f.name).map(|kind| (f, kind)))
        .collect();
    let other: Vec<&str> = predicates
        .fields
        .iter()
        .filter(|f| guided_kind(&f.name).is_none())
        .map(|f| f.name.as_str())
        .collect();
    if !other.is_empty() {
        p.say(&format!(
            "Not offered by this guided builder (add them to the file by hand): {}. \
             See `sealighter --help config {group_path}`.",
            other.join(", ")
        ));
    }

    let mut map = Map::new();
    if guided.is_empty() {
        return Ok(map);
    }
    let names: Vec<String> = guided.iter().map(|(f, _)| f.name.clone()).collect();
    loop {
        let chosen = p.select(&format!("Predicate to add to `{group_path}`"), &names, 0)?;
        let (field, kind) = guided[chosen];
        let predicate_path = child_path(group_path, &field.name);
        p.say(cli_help::render_field(field, &predicate_path, 0).trim_end());

        let value = match kind {
            Guided::Numbers => prompt_numbers(p, &predicate_path)?,
            Guided::Strings => prompt_strings(p, &predicate_path)?,
            Guided::Property => prompt_property(p, &predicate_path, &field.name)?,
        };
        add_predicate(&mut map, &field.name, value);

        if !p.confirm(&format!("Add another predicate to `{group_path}`?"), false)? {
            return Ok(map);
        }
    }
}

/// A single number for one entry, an array for several.
fn prompt_numbers(p: &mut dyn Prompter, predicate_path: &str) -> Result<Value> {
    let label = format!("Values for `{predicate_path}` (comma-separated numbers)");
    let any_integer = Node {
        kind: Kind::Integer,
        type_name: None,
        format: Some("uint64".to_string()),
        minimum: Some(0),
        maximum: None,
        description: String::new(),
        default: None,
        allowed: Vec::new(),
        examples: Vec::new(),
        items: None,
        fields: Vec::new(),
        deny_unknown: false,
    };
    loop {
        let text = p.text(&label, None, false)?;
        let parts = split_list(&text);
        if parts.is_empty() {
            p.say("Enter at least one number.");
            continue;
        }
        let mut values = Vec::with_capacity(parts.len());
        let mut error: Option<String> = None;
        for part in &parts {
            match check_integer(part, &any_integer) {
                Ok(value) => values.push(value),
                Err(message) => {
                    error = Some(message);
                    break;
                }
            }
        }
        match error {
            Some(message) => p.say(&message),
            None => {
                return Ok(if values.len() == 1 {
                    values.remove(0)
                } else {
                    Value::Array(values)
                })
            }
        }
    }
}

/// Strings are asked one per prompt (they may contain commas); an empty answer ends the
/// list. A single string stays a plain string, several become an array.
fn prompt_strings(p: &mut dyn Prompter, predicate_path: &str) -> Result<Value> {
    let mut values: Vec<Value> = Vec::new();
    loop {
        let prompt = if values.is_empty() {
            format!("Value for `{predicate_path}`")
        } else {
            format!("Another value for `{predicate_path}` (empty to finish)")
        };
        let text = p.text(&prompt, None, !values.is_empty())?;
        if text.is_empty() {
            break;
        }
        values.push(Value::String(text));
    }
    Ok(if values.len() == 1 {
        values.remove(0)
    } else {
        Value::Array(values)
    })
}

/// `{ "name": ..., "value": ..., "type": ... }` for a `property_*` predicate.
fn prompt_property(p: &mut dyn Prompter, predicate_path: &str, predicate: &str) -> Result<Value> {
    let name = p.text(
        &format!(
            "Property name for `{predicate_path}` (as it appears under `properties` in events)"
        ),
        None,
        false,
    )?;

    let mut value = Value::Null;
    let mut value_type = "string";
    if predicate == "property_is" {
        let kinds = vec!["string".to_string(), "integer".to_string()];
        let chosen = p.select(&format!("Value type for `{predicate_path}`"), &kinds, 0)?;
        if chosen == 1 {
            value_type = "uint64";
            loop {
                let text = p.text(
                    &format!("Comparison value for `{predicate_path}`"),
                    None,
                    false,
                )?;
                match parse_integer(&text) {
                    Some(number) => {
                        value = Value::from(number);
                        break;
                    }
                    None => p.say("Enter a whole number (decimal or 0x hexadecimal)."),
                }
            }
        }
    }
    if value.is_null() {
        let text = p.text(
            &format!("Comparison value for `{predicate_path}`"),
            None,
            false,
        )?;
        value = Value::String(text);
    }
    Ok(json!({ "name": name, "value": value, "type": value_type }))
}

/// Add `new` under `name`; a second predicate of the same kind turns the entry into an
/// array.
fn add_predicate(map: &mut Map<String, Value>, name: &str, new: Value) {
    let mut all: Vec<Value> = match map.remove(name) {
        None => {
            map.insert(name.to_string(), new);
            return;
        }
        Some(Value::Array(existing)) => existing,
        Some(existing) => vec![existing],
    };
    match new {
        Value::Array(more) => all.extend(more),
        other => all.push(other),
    }
    map.insert(name.to_string(), Value::Array(all));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[derive(Debug, Clone)]
    enum Answer {
        Text(&'static str),
        TextOwned(String),
        Yes,
        No,
        Pick(&'static str),
    }

    /// Answers prompts from rules: the first rule whose needle occurs in the prompt and
    /// that still has answers supplies the next answer. Unmatched prompts take their
    /// default (text/confirm/select); text prompts without a default fail the test.
    struct Scripted {
        rules: Vec<(String, VecDeque<Answer>)>,
        asked: Vec<String>,
        said: Vec<String>,
    }

    impl Scripted {
        fn new(rules: Vec<(&str, Vec<Answer>)>) -> Self {
            Self {
                rules: rules
                    .into_iter()
                    .map(|(needle, answers)| (needle.to_string(), answers.into_iter().collect()))
                    .collect(),
                asked: Vec::new(),
                said: Vec::new(),
            }
        }

        fn next(&mut self, prompt: &str) -> Option<Answer> {
            self.asked.push(prompt.to_string());
            for (needle, answers) in self.rules.iter_mut() {
                if prompt.contains(needle.as_str()) && !answers.is_empty() {
                    return answers.pop_front();
                }
            }
            None
        }

        fn asked_containing(&self, needle: &str) -> usize {
            self.asked.iter().filter(|p| p.contains(needle)).count()
        }

        fn leftover(&self) -> Vec<String> {
            self.rules
                .iter()
                .filter(|(_, answers)| !answers.is_empty())
                .map(|(needle, answers)| format!("{needle}: {answers:?}"))
                .collect()
        }
    }

    impl Prompter for Scripted {
        fn say(&mut self, text: &str) {
            self.said.push(text.to_string());
        }

        fn text(
            &mut self,
            prompt: &str,
            default: Option<&str>,
            allow_empty: bool,
        ) -> Result<String> {
            let answer = match self.next(prompt) {
                Some(Answer::Text(text)) => Some(text.to_string()),
                Some(Answer::TextOwned(text)) => Some(text),
                Some(other) => bail!("prompt `{prompt}` expects text, script gave {other:?}"),
                None => None,
            };
            match answer {
                Some(text) => {
                    if text.is_empty() {
                        if let Some(default) = default {
                            return Ok(default.to_string());
                        }
                        if !allow_empty {
                            bail!("scripted empty answer to non-optional text prompt `{prompt}`");
                        }
                    }
                    Ok(text)
                }
                None => match default {
                    Some(default) => Ok(default.to_string()),
                    None => bail!("no scripted answer for text prompt `{prompt}`"),
                },
            }
        }

        fn confirm(&mut self, prompt: &str, default: bool) -> Result<bool> {
            match self.next(prompt) {
                Some(Answer::Yes) => Ok(true),
                Some(Answer::No) => Ok(false),
                Some(other) => bail!("prompt `{prompt}` expects yes/no, script gave {other:?}"),
                None => Ok(default),
            }
        }

        fn select(&mut self, prompt: &str, items: &[String], default: usize) -> Result<usize> {
            match self.next(prompt) {
                Some(Answer::Pick(label)) => items
                    .iter()
                    .position(|item| item.as_str() == label)
                    .or_else(|| items.iter().position(|item| item.starts_with(label)))
                    .ok_or_else(|| anyhow!("prompt `{prompt}` has no item `{label}`: {items:?}")),
                Some(other) => bail!("prompt `{prompt}` expects a pick, script gave {other:?}"),
                None => Ok(default),
            }
        }
    }

    use Answer::{No, Pick, Text, TextOwned, Yes};

    fn assert_valid(config: &Value) {
        serde_json::from_value::<SealighterConfig>(config.clone())
            .unwrap_or_else(|e| panic!("wizard output does not parse: {e}\n{config:#}"));
    }

    #[test]
    fn scripted_run_builds_a_valid_config() {
        let mut script = Scripted::new(vec![
            ("Session name", vec![Text("Demo-Session")]),
            ("Where should events be written?", vec![Pick("file")]),
            ("Output file path", vec![Text("events.jsonl")]),
            ("`session_properties` one by one", vec![No]),
            ("How many user-mode providers?", vec![Text("2")]),
            ("Provider for user_traces", {
                let mut answers = vec![Pick("Microsoft-Windows-Kernel-Process"), Pick("Other")];
                // Unregistered names are only rejected where the registered
                // providers can be enumerated (Windows).
                if cfg!(windows) {
                    answers.push(Text("not a guid"));
                }
                answers.push(Text("{12345678-1234-1234-1234-123456789ABC}"));
                answers
            }),
            (
                "Trace name for user_traces",
                vec![Text(""), Text("Kernel-Process"), Text("Custom")],
            ),
            ("instead of creating one", vec![No, Yes]),
            (
                "Existing session name for `tap_session`",
                vec![Text("ExampleSession")],
            ),
            ("Set `user_traces.level`?", vec![Pick("Set")]),
            ("Value for `user_traces.level`", vec![Text("0x3f")]),
            ("Set `user_traces.keywords_any`?", vec![Pick("Set")]),
            ("Value for `user_traces.keywords_any`", vec![Text("0x10")]),
            ("Set `user_traces.capture_state`?", vec![Pick("Set")]),
            ("Value for `user_traces.capture_state`", vec![Yes]),
            (
                "Set `user_traces.enrich_process_name_fields`?",
                vec![Pick("Set")],
            ),
            (
                "Values for `user_traces.enrich_process_name_fields`",
                vec![Text("ProcessId, ParentProcessId")],
            ),
            ("Set `user_traces.buffers`?", vec![Pick("Set")]),
            (
                "How many entries for `user_traces.buffers`?",
                vec![Text("1")],
            ),
            ("Value for `user_traces.buffers.event_id`", vec![Text("1")]),
            (
                "Value for `user_traces.buffers.max_before_buffering`",
                vec![Text("5")],
            ),
            (
                "Set `user_traces.buffers.properties_to_match`?",
                vec![Pick("Set")],
            ),
            (
                "Values for `user_traces.buffers.properties_to_match`",
                vec![Text("ImageName")],
            ),
            ("Set `user_traces.filters`?", vec![Pick("Set")]),
            ("`all_of` group", vec![Yes]),
            (
                "Predicate to add to `user_traces.filters.all_of`",
                vec![Pick("event_id_is"), Pick("property_icontains")],
            ),
            (
                "Values for `user_traces.filters.all_of.event_id_is`",
                vec![Text("1, 5")],
            ),
            (
                "Add another predicate to `user_traces.filters.all_of`?",
                vec![Yes, No],
            ),
            (
                "Property name for `user_traces.filters.all_of.property_icontains`",
                vec![Text("ImageName")],
            ),
            (
                "Comparison value for `user_traces.filters.all_of.property_icontains`",
                vec![Text("notepad")],
            ),
            ("How many kernel providers?", vec![Text("1")]),
            ("Provider for kernel_traces", vec![Pick("system_call")]),
            ("Trace name for kernel_traces", vec![Text("")]),
            ("Set `kernel_traces.report_stacktrace`?", vec![Pick("Set")]),
            ("Value for `kernel_traces.report_stacktrace`", vec![Yes]),
            (
                "Set `kernel_traces.report_stacktrace_opcodes`?",
                vec![Pick("Set")],
            ),
            (
                "Values for `kernel_traces.report_stacktrace_opcodes`",
                vec![Text("51")],
            ),
        ]);

        let config = build_config(&mut script).expect("wizard completes");
        assert!(
            script.leftover().is_empty(),
            "unused scripted answers: {:?}",
            script.leftover()
        );
        assert_valid(&config);

        assert_eq!(
            config["session_properties"],
            json!({
                "session_name": "Demo-Session",
                "output_format": "file",
                "output_filename": "events.jsonl"
            })
        );

        let user = config["user_traces"].as_array().expect("user_traces");
        assert_eq!(user.len(), 2);
        assert_eq!(
            user[0],
            json!({
                "provider_name": "Microsoft-Windows-Kernel-Process",
                "trace_name": "Kernel-Process",
                "level": 63,
                "keywords_any": 16,
                "capture_state": true,
                "enrich_process_name_fields": ["ProcessId", "ParentProcessId"],
                "buffers": [{
                    "event_id": 1,
                    "max_before_buffering": 5,
                    "properties_to_match": ["ImageName"]
                }],
                "filters": {
                    "all_of": {
                        "event_id_is": [1, 5],
                        "property_icontains": {
                            "name": "ImageName",
                            "value": "notepad",
                            "type": "string"
                        }
                    }
                }
            })
        );
        assert_eq!(
            user[1],
            json!({
                "provider_name": "{12345678-1234-1234-1234-123456789ABC}",
                "trace_name": "Custom",
                "tap_session": "ExampleSession"
            })
        );

        let kernel = config["kernel_traces"].as_array().expect("kernel_traces");
        assert_eq!(
            kernel[0],
            json!({
                "provider_name": "system_call",
                "trace_name": "system_call",
                "report_stacktrace": true,
                "report_stacktrace_opcodes": [51]
            })
        );

        // The invalid provider and the duplicate trace name were rejected with a message.
        if cfg!(windows) {
            assert!(script.said.iter().any(|s| s.contains("neither a GUID nor")));
        }
        assert!(script
            .said
            .iter()
            .any(|s| s.contains("already used by another entry")));
        // Options with no effect on a tapped session were not asked for the tapped entry
        // (`level` was offered once, for the owned entry only).
        assert_eq!(script.asked_containing("Set `user_traces.level`?"), 1);
        assert_eq!(
            script.asked_containing("Set `user_traces.keywords_any`?"),
            1
        );
    }

    #[test]
    fn every_schema_field_is_offered_by_the_walk() {
        let mut script = Scripted::new(vec![
            ("How many user-mode providers?", vec![Text("1")]),
            ("How many kernel providers?", vec![Text("1")]),
            ("Provider for kernel_traces", vec![Pick("process")]),
        ]);
        let config = build_config(&mut script).expect("wizard completes");
        assert_valid(&config);

        let root = cli_help::root_node();
        for (section, handled) in [
            (
                "user_traces",
                ["provider_name", "trace_name", "tap_session"],
            ),
            ("kernel_traces", ["provider_name", "trace_name", ""]),
        ] {
            let object = root
                .fields
                .iter()
                .find(|f| f.name == section)
                .and_then(|f| f.node.target_object())
                .expect("section object");
            for field in &object.fields {
                if field.name.starts_with('$') || handled.contains(&field.name.as_str()) {
                    continue;
                }
                let needle = format!("Set `{section}.{}`?", field.name);
                assert_eq!(
                    script.asked_containing(&needle),
                    1,
                    "field `{section}.{}` was not offered by the wizard",
                    field.name
                );
            }
        }
        // Defaults only: nothing but the required keys is written.
        assert_eq!(
            config["kernel_traces"][0],
            json!({ "provider_name": "process", "trace_name": "process" })
        );
        assert_eq!(config["session_properties"]["output_format"], "stdout");
    }

    fn symbol_target_choice(answers: Vec<(&str, Vec<Answer>)>) -> Map<String, Value> {
        let root = cli_help::root_node();
        let (_, object) = section_object(&root, "session_properties").expect("session_properties");
        let mut script = Scripted::new(answers);
        let mut out = Map::new();
        walk_symbol_target(&mut script, object, &mut out).expect("walk completes");
        assert!(
            script.leftover().is_empty(),
            "unused scripted answers: {:?}",
            script.leftover()
        );
        out
    }

    #[test]
    fn symbol_target_is_an_either_or_choice() {
        let prompt = "Remote symbol resolution target";

        assert!(symbol_target_choice(vec![]).is_empty());

        let by_name = symbol_target_choice(vec![
            (prompt, vec![Pick("Process image name")]),
            (
                "Process image name for `symbol_resolve_process`",
                vec![Text("lsass.exe")],
            ),
        ]);
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name["symbol_resolve_process"], json!("lsass.exe"));

        let by_pid = symbol_target_choice(vec![
            (prompt, vec![Pick("PID")]),
            (
                "Value for `session_properties.symbol_resolve_pid`",
                vec![Text("not a pid"), Text("820")],
            ),
        ]);
        assert_eq!(by_pid.len(), 1);
        assert_eq!(by_pid["symbol_resolve_pid"], json!(820));
    }

    #[test]
    fn session_walk_does_not_offer_the_symbol_fields_separately() {
        let mut script = Scripted::new(vec![]);
        let root = cli_help::root_node();
        let (_, object) = section_object(&root, "session_properties").expect("session_properties");
        walk_session(&mut script, object).expect("walk completes");
        assert_eq!(
            script.asked_containing("Set `session_properties.symbol_resolve_pid`?"),
            0
        );
        assert_eq!(
            script.asked_containing("Set `session_properties.symbol_resolve_process`?"),
            0
        );
        assert_eq!(
            script.asked_containing("Remote symbol resolution target"),
            1
        );
        assert_eq!(
            script.asked_containing("Set `session_properties.symbol_cache_dir`?"),
            1
        );
    }

    #[test]
    fn config_needs_at_least_one_provider() {
        let mut script = Scripted::new(vec![
            ("How many user-mode providers?", vec![Text("0"), Text("1")]),
            ("How many kernel providers?", vec![Text("0")]),
        ]);
        let config = build_config(&mut script).expect("wizard completes");
        assert_valid(&config);
        assert!(script
            .said
            .iter()
            .any(|s| s.contains("at least one provider")));
        assert_eq!(config["user_traces"].as_array().map(Vec::len), Some(1));
        assert!(config.get("kernel_traces").is_none());
    }

    #[test]
    fn add_predicate_turns_repeats_into_arrays() {
        let mut map = Map::new();
        add_predicate(&mut map, "event_id_is", json!(1));
        assert_eq!(map["event_id_is"], json!(1));
        add_predicate(&mut map, "event_id_is", json!(2));
        assert_eq!(map["event_id_is"], json!([1, 2]));
        add_predicate(&mut map, "event_id_is", json!([3, 4]));
        assert_eq!(map["event_id_is"], json!([1, 2, 3, 4]));

        let first = json!({ "name": "A", "value": "x", "type": "string" });
        let second = json!({ "name": "B", "value": "y", "type": "string" });
        add_predicate(&mut map, "property_equals", first.clone());
        add_predicate(&mut map, "property_equals", second.clone());
        assert_eq!(map["property_equals"], json!([first, second]));
    }

    #[test]
    fn integer_parsing_accepts_hex_and_checks_bounds() {
        assert_eq!(parse_integer("0x10"), Some(16));
        assert_eq!(parse_integer(" 255 "), Some(255));
        assert_eq!(parse_integer("1_000"), Some(1000));
        assert_eq!(parse_integer("abc"), None);
        assert_eq!(parse_integer("-1"), None);

        let root = cli_help::root_node();
        let kernel = root
            .fields
            .iter()
            .find(|f| f.name == "kernel_traces")
            .and_then(|f| f.node.target_object())
            .expect("kernel_traces");
        let opcodes = kernel
            .fields
            .iter()
            .find(|f| f.name == "report_stacktrace_opcodes")
            .and_then(|f| f.node.items.as_deref())
            .expect("opcode element type");
        assert!(check_integer("255", opcodes).is_ok());
        assert!(check_integer("256", opcodes).is_err());
    }

    #[test]
    fn provider_names_are_validated() {
        assert!(validate_provider_name("Microsoft-Windows-Kernel-Process").is_ok());
        assert!(validate_provider_name("{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}").is_ok());
        assert!(validate_provider_name("22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716").is_ok());
        assert!(validate_provider_name("").is_err());
        assert!(validate_provider_name("   ").is_err());
        // Any registered provider name is accepted (checked via TDH on Windows).
        #[cfg(windows)]
        {
            assert!(validate_provider_name("Microsoft-Windows-Security-Auditing").is_ok());
            assert!(validate_provider_name("Some-Other-Provider").is_err());
        }
        #[cfg(not(windows))]
        assert!(validate_provider_name("Some-Other-Provider").is_ok());
    }

    #[test]
    fn non_interactive_stdin_is_rejected_with_a_clear_message() {
        assert!(ensure_interactive(true, true, "sealighter").is_ok());
        for (stdin, stderr) in [(false, true), (true, false), (false, false)] {
            let err = ensure_interactive(stdin, stderr, "sealighter")
                .unwrap_err()
                .to_string();
            assert!(err.contains("--new-config is interactive"), "{err}");
            assert!(err.contains("sealighter --help config"), "{err}");
            assert!(err.contains("sealighter --config-schema"), "{err}");
        }
    }

    #[test]
    fn run_command_quotes_paths_with_spaces() {
        assert_eq!(
            run_command("sealighter.exe", Path::new("config.json")),
            "sealighter.exe config.json"
        );
        assert_eq!(
            run_command(
                r".\target\release\sealighter.exe",
                Path::new("my configs/a.json")
            ),
            r#".\target\release\sealighter.exe "my configs/a.json""#
        );
    }

    #[test]
    fn save_config_asks_before_overwriting() {
        let dir =
            std::env::temp_dir().join(format!("sealighter-wizard-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let existing = dir.join("existing.json");
        std::fs::write(&existing, "original").expect("write existing file");
        let fresh = dir.join("fresh.json");

        let config =
            json!({ "kernel_traces": [{ "trace_name": "t", "provider_name": "process" }] });
        let existing_text = existing.display().to_string();
        let fresh_text = fresh.display().to_string();

        let mut script = Scripted::new(vec![
            ("already exists", vec![No]),
            ("Save the config as", vec![TextOwned(fresh_text)]),
        ]);
        let saved =
            save_config(&mut script, &config, PathBuf::from(&existing_text)).expect("saved");

        assert_eq!(saved, fresh);
        assert_eq!(std::fs::read_to_string(&existing).unwrap(), "original");
        let written = std::fs::read_to_string(&fresh).unwrap();
        assert_valid(&serde_json::from_str::<Value>(&written).unwrap());
        assert!(written.ends_with('\n'));

        let mut script = Scripted::new(vec![("already exists", vec![Yes])]);
        save_config(&mut script, &config, existing.clone()).expect("overwritten");
        assert_ne!(std::fs::read_to_string(&existing).unwrap(), "original");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
