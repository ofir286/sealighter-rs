mod buffering;
#[cfg_attr(not(windows), allow(dead_code))]
mod cancellable_wait;
mod cli_help;
mod config;
mod controller;
mod errors;
mod etw_control;
mod etw_privileges;
mod event_handler;
mod filters;
mod identity_wait;
mod kernel_classes;
mod output;
#[cfg_attr(not(windows), allow(dead_code))]
mod process_select;
mod prompt_theme;
mod provider_names;
mod qpc_clock;
mod security_trace_bypass;
mod stack_correlator;
mod symbols;
mod token_decode;
mod util;
mod wizard;

use anyhow::{Context, Result};
use std::env;
use std::fs;
use std::io::Write;
use tracing_subscriber::EnvFilter;

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Command {
    /// Run the config file at this path.
    Run(String),
    /// `--help`
    Help,
    /// `--help config [section]`
    HelpConfig(Option<String>),
    /// `--config-schema`
    ConfigSchema,
    /// `--new-config [output.json]`
    NewConfig(Option<String>),
}

fn usage_text() -> String {
    "usage: sealighter <config_file>\n       \
     sealighter --new-config [output.json]\n       \
     sealighter --help [config [section]]\n       \
     sealighter --config-schema\n       \
     (add --no-color to any form for plain output; add --property-types to also write the property_types object)"
        .to_string()
}

fn help_text() -> String {
    format!(
        "sealighter {version} - ETW tracing driven by a JSON config file\n\
         \n\
         USAGE:\n    \
         sealighter <config.json>            Run the config; stop with Ctrl+C\n    \
         sealighter --new-config [out.json]  Build a config interactively (prompts for the file name if omitted)\n    \
         sealighter --help config [section]  Describe every config field, e.g. `session_properties` or `user_traces.filters`\n    \
         sealighter --config-schema          Print the config's JSON Schema (for editor validation)\n    \
         sealighter --help                   Show this help\n    \
         --no-color                          With any form: no ANSI colours (same as NO_COLOR=1)\n    \
         --property-types                    With any form: also write the `property_types` object in every event (off by default)\n\
         \n\
         CONFIG HELP:\n    \
         `sealighter --help config` lists the sections and every field with its type, default,\n    \
         allowed values and description; `sealighter --help config <section>` drills into one\n    \
         section (`user_traces`, `kernel_traces`, `user_traces.filters`, `user_traces.buffers`, ...).\n    \
         `sealighter --new-config` asks for the same fields step by step and writes a valid file.\n\
         \n\
         ENVIRONMENT:\n    \
         RUST_LOG    Log verbosity: error, warn, info (default), debug, trace\n    \
         NO_COLOR    Any non-empty value turns ANSI colours off in logs and prompts\n\
         \n\
         Most providers (kernel traces in particular) need an elevated (Administrator) prompt\n\
         to run; the help and config-writing commands above do not.\n",
        version = env!("CARGO_PKG_VERSION")
    )
}

/// Interpret `args` (including the program name at index 0).
///
/// A single argument is a config path, as before; the options only add new forms.
fn parse_args(args: &[String]) -> std::result::Result<Command, String> {
    let rest: Vec<&str> = args.iter().skip(1).map(String::as_str).collect();
    match rest.as_slice() {
        ["--help" | "-h"] => Ok(Command::Help),
        ["--help" | "-h", "config"] => Ok(Command::HelpConfig(None)),
        ["--help" | "-h", "config", section] => Ok(Command::HelpConfig(Some(section.to_string()))),
        ["--help" | "-h", "config", ..] => {
            Err("`--help config` takes at most one section name".to_string())
        }
        ["--help" | "-h", topic, ..] => Err(format!(
            "unknown help topic `{topic}`; available: `--help config [section]`"
        )),
        ["--config-schema"] => Ok(Command::ConfigSchema),
        ["--config-schema", ..] => Err("`--config-schema` takes no arguments".to_string()),
        ["--new-config"] => Ok(Command::NewConfig(None)),
        ["--new-config", path] => Ok(Command::NewConfig(Some(path.to_string()))),
        ["--new-config", ..] => Err("`--new-config` takes at most one output path".to_string()),
        [option] if option.starts_with('-') && !std::path::Path::new(option).exists() => {
            Err(format!("unknown option `{option}`"))
        }
        [path] => Ok(Command::Run(path.to_string())),
        _ => Err("expected exactly one config file".to_string()),
    }
}

/// Remove every `--no-color` argument; true when at least one was present.
fn take_no_color(args: &mut Vec<String>) -> bool {
    let before = args.len();
    args.retain(|a| a != "--no-color");
    args.len() != before
}

/// Remove every `--property-types` argument; true when at least one was present.
fn take_property_types(args: &mut Vec<String>) -> bool {
    let before = args.len();
    args.retain(|a| a != "--property-types");
    args.len() != before
}

fn print_stdout(text: &str) {
    // A closed pipe (`sealighter --config-schema | head`) is not an error worth a panic.
    let _ = std::io::stdout().write_all(text.as_bytes());
}

fn main() -> Result<()> {
    let mut args: Vec<String> = env::args().collect();
    if take_no_color(&mut args) {
        // Single-threaded at this point; everything that reads NO_COLOR starts later.
        env::set_var("NO_COLOR", "1");
    }
    output::set_write_property_types(take_property_types(&mut args));
    let exe = args.first().map(String::as_str).unwrap_or("sealighter");

    // Help, schema and the config wizard never touch ETW and need no privileges.
    let command = match parse_args(&args) {
        Ok(command) => command,
        Err(message) => {
            eprintln!("Error: {message}\n{}", usage_text());
            std::process::exit(errors::SEALIGHTER_ERROR_NOCONFIG);
        }
    };
    let config_path = match command {
        Command::Help => {
            print_stdout(&help_text());
            return Ok(());
        }
        Command::HelpConfig(section) => match cli_help::render_config_help(section.as_deref()) {
            Ok(text) => {
                print_stdout(&text);
                return Ok(());
            }
            Err(message) => {
                eprintln!("Error: {message}");
                std::process::exit(errors::SEALIGHTER_ERROR_NOCONFIG);
            }
        },
        Command::ConfigSchema => {
            print_stdout(&cli_help::config_schema_json());
            print_stdout("\n");
            return Ok(());
        }
        Command::NewConfig(output) => match wizard::run_new_config(output.as_deref(), exe) {
            Ok(()) => return Ok(()),
            Err(err) => {
                eprintln!("Error: {err:#}");
                std::process::exit(errors::SEALIGHTER_ERROR_NOCONFIG);
            }
        },
        Command::Run(path) => path,
    };

    // Initialize tracing/logging
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()))
        .init();

    if !std::path::Path::new(&config_path).exists() {
        eprintln!("Error: Config file doesn't exist: {}", config_path);
        std::process::exit(errors::SEALIGHTER_ERROR_MISSING_CONFIG);
    }

    let config_string = fs::read_to_string(&config_path).context("Failed to read config file")?;

    let exit_code = controller::run_sealighter(&config_string);
    std::process::exit(exit_code);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn single_argument_is_still_a_config_path() {
        assert_eq!(
            parse_args(&args(&["sealighter", "example_config.json"])),
            Ok(Command::Run("example_config.json".to_string()))
        );
    }

    #[test]
    fn no_arguments_or_too_many_is_a_usage_error() {
        assert!(parse_args(&args(&["sealighter"])).is_err());
        assert!(parse_args(&args(&["sealighter", "a.json", "b.json"])).is_err());
    }

    #[test]
    fn help_forms() {
        assert_eq!(
            parse_args(&args(&["sealighter", "--help"])),
            Ok(Command::Help)
        );
        assert_eq!(parse_args(&args(&["sealighter", "-h"])), Ok(Command::Help));
        assert_eq!(
            parse_args(&args(&["sealighter", "--help", "config"])),
            Ok(Command::HelpConfig(None))
        );
        assert_eq!(
            parse_args(&args(&[
                "sealighter",
                "--help",
                "config",
                "user_traces.filters"
            ])),
            Ok(Command::HelpConfig(Some("user_traces.filters".to_string())))
        );
        assert!(parse_args(&args(&["sealighter", "--help", "config", "a", "b"])).is_err());
        let err = parse_args(&args(&["sealighter", "--help", "nothing"])).unwrap_err();
        assert!(err.contains("unknown help topic `nothing`"), "{err}");
    }

    #[test]
    fn schema_and_wizard_forms() {
        assert_eq!(
            parse_args(&args(&["sealighter", "--config-schema"])),
            Ok(Command::ConfigSchema)
        );
        assert!(parse_args(&args(&["sealighter", "--config-schema", "x"])).is_err());
        assert_eq!(
            parse_args(&args(&["sealighter", "--new-config"])),
            Ok(Command::NewConfig(None))
        );
        assert_eq!(
            parse_args(&args(&["sealighter", "--new-config", "out.json"])),
            Ok(Command::NewConfig(Some("out.json".to_string())))
        );
        assert!(parse_args(&args(&["sealighter", "--new-config", "a", "b"])).is_err());
    }

    #[test]
    fn unknown_option_is_rejected() {
        let err =
            parse_args(&args(&["sealighter", "--bogus-option-that-is-not-a-file"])).unwrap_err();
        assert!(err.contains("unknown option"), "{err}");
    }

    #[test]
    fn no_color_is_removed_from_any_position() {
        let mut a = args(&["sealighter", "--no-color", "--new-config", "out.json"]);
        assert!(take_no_color(&mut a));
        assert_eq!(a, args(&["sealighter", "--new-config", "out.json"]));
        let mut b = args(&["sealighter", "cfg.json", "--no-color"]);
        assert!(take_no_color(&mut b));
        assert_eq!(b, args(&["sealighter", "cfg.json"]));
        let mut c = args(&["sealighter", "cfg.json"]);
        assert!(!take_no_color(&mut c));
    }

    #[test]
    fn property_types_is_removed_from_any_position() {
        let mut a = args(&["sealighter", "--property-types", "cfg.json"]);
        assert!(take_property_types(&mut a));
        assert_eq!(a, args(&["sealighter", "cfg.json"]));
        let mut b = args(&[
            "sealighter",
            "--new-config",
            "--property-types",
            "--no-color",
        ]);
        assert!(take_property_types(&mut b));
        assert_eq!(b, args(&["sealighter", "--new-config", "--no-color"]));
        let mut c = args(&["sealighter", "cfg.json"]);
        assert!(!take_property_types(&mut c));
    }

    #[test]
    fn plain_help_mentions_the_config_helpers() {
        let text = help_text();
        for needle in [
            "--help config [section]",
            "--config-schema",
            "--new-config",
            "RUST_LOG",
            "--no-color",
            "--property-types",
        ] {
            assert!(text.contains(needle), "help is missing `{needle}`:\n{text}");
        }
        assert!(usage_text().contains("sealighter --help [config [section]]"));
    }
}
