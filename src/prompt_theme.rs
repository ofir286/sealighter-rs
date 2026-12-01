//! Look of the interactive prompts (`--new-config`, the process picker).
//!
//! Every mark is plain ASCII, so older consoles and non-UTF-8 code pages show no
//! replacement characters. Colour comes from `console`, which switches it off when the
//! `NO_COLOR` environment variable is set (`--no-color` sets it).

use console::style;
use dialoguer::theme::ColorfulTheme;

pub fn prompt_theme() -> ColorfulTheme {
    let mark = |text: &str| style(text.to_string());
    ColorfulTheme {
        prompt_prefix: mark("?").yellow().for_stderr(),
        prompt_suffix: mark(":").black().bright().for_stderr(),
        success_prefix: mark("*").green().for_stderr(),
        success_suffix: mark(":").black().bright().for_stderr(),
        error_prefix: mark("!").red().for_stderr(),
        active_item_prefix: mark(">").green().for_stderr(),
        inactive_item_prefix: mark(" ").for_stderr(),
        checked_item_prefix: mark("[x]").green().for_stderr(),
        unchecked_item_prefix: mark("[ ]").for_stderr(),
        picked_item_prefix: mark(">").green().for_stderr(),
        unpicked_item_prefix: mark(" ").for_stderr(),
        ..ColorfulTheme::default()
    }
}
