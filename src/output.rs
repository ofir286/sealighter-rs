use parking_lot::Mutex;
use serde::ser::{SerializeMap, Serializer};
use serde::Serialize;
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Output format enum, matching the original C++ Sealighter.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OutputFormat {
    Stdout,
    File,
}

/// Thread-safe output manager.
pub struct OutputManager {
    format: OutputFormat,
    file: Option<Arc<Mutex<std::fs::File>>>,
}

impl OutputManager {
    /// Create an stdout output manager.
    pub fn new_stdout() -> Self {
        Self {
            format: OutputFormat::Stdout,
            file: None,
        }
    }

    /// Create a file output manager.
    pub fn new_file(filename: &str) -> Result<Self, std::io::Error> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(filename)?;
        Ok(Self {
            format: OutputFormat::File,
            file: Some(Arc::new(Mutex::new(file))),
        })
    }

    /// Output a JSON event.
    pub fn output_event(&self, event: &Value) {
        let view = OutputView(event, WRITE_PROPERTY_TYPES.load(Ordering::Relaxed));
        match self.format {
            OutputFormat::Stdout => {
                // Pretty-print for stdout (4 space indent, like original)
                let s = serde_json::to_string_pretty(&view).unwrap_or_default();
                println!("{}", s);
            }
            OutputFormat::File => {
                if let Some(file) = &self.file {
                    // Compact (single line) for file output
                    let s = serde_json::to_string(&view).unwrap_or_default();
                    let mut f = file.lock();
                    let _ = writeln!(f, "{}", s);
                }
            }
        }
    }
}

/// Whether written events carry the `property_types` object (`--property-types`).
static WRITE_PROPERTY_TYPES: AtomicBool = AtomicBool::new(false);

/// Turn the `property_types` output on or off; set once in `main` before the run starts.
pub fn set_write_property_types(on: bool) {
    WRITE_PROPERTY_TYPES.store(on, Ordering::Relaxed);
}

/// Serializes an event, omitting the top-level `property_types` key unless enabled.
/// The event itself keeps it: it is used internally (symbolization, filters, enrichment).
struct OutputView<'a>(&'a Value, bool);

impl Serialize for OutputView<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Object(map) if !self.1 => {
                let mut out = serializer.serialize_map(None)?;
                for (key, value) in map.iter().filter(|(k, _)| k.as_str() != "property_types") {
                    out.serialize_entry(key, value)?;
                }
                out.end()
            }
            other => other.serialize(serializer),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn property_types_only_written_when_enabled() {
        let event =
            json!({"header": {}, "properties": {"A": 1}, "property_types": {"A": "UINT64"}});
        let off = serde_json::to_string(&OutputView(&event, false)).unwrap();
        assert!(!off.contains("property_types"), "{off}");
        assert!(off.contains("\"properties\":{\"A\":1}"), "{off}");
        let on = serde_json::to_string(&OutputView(&event, true)).unwrap();
        assert!(on.contains("\"property_types\":{\"A\":\"UINT64\"}"), "{on}");
        assert!(event.get("property_types").is_some());
    }
}
