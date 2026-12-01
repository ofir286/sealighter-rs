//! Config field reference, generated from the JSON Schema of [`SealighterConfig`].
//!
//! The schema is derived from the config structs (`#[derive(JsonSchema)]` in
//! `config.rs`), so descriptions, defaults, required flags and allowed values come
//! from the doc comments and attributes there. Nothing in this module lists config
//! fields by hand.
//!
//! * `sealighter --help config [section]` renders the reference ([`render_config_help`]).
//! * `sealighter --config-schema` prints the schema itself ([`config_schema_json`]).
//! * The config wizard walks the same [`Node`] tree (see `wizard.rs`).

use schemars::generate::SchemaSettings;
use serde_json::{Map, Value};

use crate::config::SealighterConfig;

/// Wrap width for rendered help text.
const WIDTH: usize = 78;

/// Guard against reference cycles in a schema.
const MAX_DEPTH: usize = 12;

/// The JSON Schema (draft 2020-12) of the config file as a JSON value.
pub fn config_schema() -> Value {
    SchemaSettings::draft2020_12()
        .into_generator()
        .into_root_schema_for::<SealighterConfig>()
        .to_value()
}

/// The JSON Schema of the config file, pretty-printed (for `--config-schema`).
pub fn config_schema_json() -> String {
    serde_json::to_string_pretty(&config_schema()).expect("a JSON value always serializes")
}

/// Coarse JSON type of a schema node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Bool,
    Integer,
    Number,
    Text,
    Array,
    Object,
    /// No `type` constraint (any JSON value).
    Any,
}

/// A schema node with `$ref`s resolved and `null` alternatives folded into `nullable`.
#[derive(Debug, Clone)]
pub struct Node {
    pub kind: Kind,
    /// Name of the Rust type for objects reached through a `$ref`.
    pub type_name: Option<String>,
    /// JSON Schema `format`, e.g. `uint64`.
    pub format: Option<String>,
    pub minimum: Option<i64>,
    pub maximum: Option<u64>,
    pub description: String,
    /// Declared default; `null` defaults are dropped (they mean "unset").
    pub default: Option<Value>,
    /// Closed set of values from `enum` / `const`.
    pub allowed: Vec<Value>,
    /// Suggested values from `examples` (other values are also accepted).
    pub examples: Vec<Value>,
    /// Element type for arrays.
    pub items: Option<Box<Node>>,
    /// Properties for objects: required first, then alphabetical, `$`-prefixed keys last.
    pub fields: Vec<Field>,
    /// Object rejects keys that are not listed in `fields`.
    pub deny_unknown: bool,
}

/// A property of an object [`Node`].
#[derive(Debug, Clone)]
pub struct Field {
    pub name: String,
    pub required: bool,
    pub node: Node,
}

impl Node {
    /// The object node that holds this node's sub-fields: the node itself for an
    /// object, the element type for an array of objects.
    pub fn target_object(&self) -> Option<&Node> {
        match self.kind {
            Kind::Object if !self.fields.is_empty() => Some(self),
            Kind::Array => self.items.as_deref().and_then(Node::target_object),
            _ => None,
        }
    }

    /// First paragraph of the description on one line.
    pub fn summary(&self) -> String {
        first_paragraph(&self.description)
    }

    /// Largest accepted integer: the schema `maximum`, else the limit of the `format`.
    pub fn max_integer(&self) -> Option<u64> {
        self.maximum.or(match self.format.as_deref() {
            Some("uint8") => Some(u64::from(u8::MAX)),
            Some("uint16") => Some(u64::from(u16::MAX)),
            Some("uint32") => Some(u64::from(u32::MAX)),
            Some("uint64") => Some(u64::MAX),
            _ => None,
        })
    }
}

/// Build the resolved node tree for the config schema.
pub fn root_node() -> Node {
    let schema = config_schema();
    normalize(&schema, &schema, 0)
}

fn is_null_schema(schema: &Value) -> bool {
    schema.get("type").and_then(Value::as_str) == Some("null")
}

/// Merge `$ref`, single-alternative `anyOf` (optional values) and `type: [T, "null"]`
/// into one flat schema object. Returns the merged keywords, the referenced type name
/// and whether `null` was allowed.
fn flatten(
    root: &Value,
    schema: &Value,
    depth: usize,
) -> (Map<String, Value>, Option<String>, bool) {
    let mut merged = Map::new();
    let mut type_name: Option<String> = None;
    let mut nullable = false;

    let Some(obj) = schema.as_object() else {
        return (merged, type_name, nullable);
    };
    if depth >= MAX_DEPTH {
        return (merged, type_name, nullable);
    }

    if let Some(reference) = obj.get("$ref").and_then(Value::as_str) {
        if let Some(name) = reference.strip_prefix("#/$defs/") {
            if let Some(target) = root.get("$defs").and_then(|defs| defs.get(name)) {
                let (inner, _, inner_nullable) = flatten(root, target, depth + 1);
                merged = inner;
                nullable |= inner_nullable;
                type_name = Some(name.to_string());
            }
        }
    }

    if let Some(alternatives) = obj.get("anyOf").and_then(Value::as_array) {
        let mut non_null: Vec<&Value> = Vec::new();
        for alternative in alternatives {
            if is_null_schema(alternative) {
                nullable = true;
            } else {
                non_null.push(alternative);
            }
        }
        if non_null.len() == 1 {
            let (inner, inner_name, inner_nullable) = flatten(root, non_null[0], depth + 1);
            for (key, value) in inner {
                merged.insert(key, value);
            }
            if inner_name.is_some() {
                type_name = inner_name;
            }
            nullable |= inner_nullable;
        }
    }

    for (key, value) in obj {
        if key == "$ref" || key == "anyOf" {
            continue;
        }
        merged.insert(key.clone(), value.clone());
    }

    let types: Option<Vec<Value>> = merged.get("type").and_then(Value::as_array).cloned();
    if let Some(types) = types {
        let before = types.len();
        let mut rest: Vec<Value> = types
            .into_iter()
            .filter(|t| t.as_str() != Some("null"))
            .collect();
        if rest.len() != before {
            nullable = true;
        }
        if rest.len() == 1 {
            merged.insert("type".to_string(), rest.remove(0));
        } else {
            merged.remove("type");
        }
    }

    (merged, type_name, nullable)
}

fn normalize(root: &Value, schema: &Value, depth: usize) -> Node {
    let (merged, type_name, _nullable) = flatten(root, schema, depth);

    let kind = match merged.get("type").and_then(Value::as_str) {
        Some("boolean") => Kind::Bool,
        Some("integer") => Kind::Integer,
        Some("number") => Kind::Number,
        Some("string") => Kind::Text,
        Some("array") => Kind::Array,
        Some("object") => Kind::Object,
        _ => Kind::Any,
    };

    let required: Vec<&str> = merged
        .get("required")
        .and_then(Value::as_array)
        .map(|names| names.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    let mut fields: Vec<Field> = Vec::new();
    if let Some(properties) = merged.get("properties").and_then(Value::as_object) {
        for (name, sub_schema) in properties {
            fields.push(Field {
                name: name.clone(),
                required: required.contains(&name.as_str()),
                node: normalize(root, sub_schema, depth + 1),
            });
        }
    }
    fields.sort_by_key(|f| (!f.required, f.name.starts_with('$')));

    let items = merged
        .get("items")
        .map(|items| Box::new(normalize(root, items, depth + 1)));

    let mut allowed: Vec<Value> = merged
        .get("enum")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    allowed.retain(|v| !v.is_null());
    if allowed.is_empty() {
        if let Some(constant) = merged.get("const") {
            allowed.push(constant.clone());
        }
    }

    Node {
        kind,
        type_name,
        format: merged
            .get("format")
            .and_then(Value::as_str)
            .map(str::to_string),
        minimum: merged.get("minimum").and_then(Value::as_i64),
        maximum: merged.get("maximum").and_then(Value::as_u64),
        description: merged
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        default: merged.get("default").filter(|v| !v.is_null()).cloned(),
        allowed,
        examples: merged
            .get("examples")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
        items,
        fields,
        deny_unknown: merged.get("additionalProperties") == Some(&Value::Bool(false)),
    }
}

/// First paragraph of a doc-comment description, joined onto one line.
pub fn first_paragraph(text: &str) -> String {
    text.split("\n\n")
        .next()
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Description paragraphs, each joined onto one line; empty paragraphs dropped.
fn paragraphs(text: &str) -> Vec<String> {
    text.split("\n\n")
        .map(|p| p.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|p| !p.is_empty())
        .collect()
}

/// Human-readable type, e.g. `string`, `integer (u64)`, `array of string`.
pub fn type_label(node: &Node) -> String {
    match node.kind {
        Kind::Bool => "boolean".to_string(),
        Kind::Integer => match int_width(node.format.as_deref()) {
            Some(width) => format!("integer ({width})"),
            None => "integer".to_string(),
        },
        Kind::Number => "number".to_string(),
        Kind::Text => "string".to_string(),
        Kind::Array => match &node.items {
            Some(item) => format!("array of {}", type_label(item)),
            None => "array".to_string(),
        },
        Kind::Object => match &node.type_name {
            Some(name) => format!("object ({name})"),
            None => "object".to_string(),
        },
        Kind::Any => "any JSON value".to_string(),
    }
}

fn int_width(format: Option<&str>) -> Option<String> {
    let format = format?;
    if let Some(bits) = format.strip_prefix("uint") {
        return Some(format!("u{bits}"));
    }
    format.strip_prefix("int").map(|bits| format!("i{bits}"))
}

/// Plain text of a JSON value: strings unquoted, everything else as compact JSON.
pub fn value_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn join_values(values: &[Value]) -> String {
    values.iter().map(value_text).collect::<Vec<_>>().join(", ")
}

/// Word-wrap `text` to [`WIDTH`] columns, indenting every line by `indent` spaces.
fn wrap(text: &str, indent: usize) -> String {
    let pad = " ".repeat(indent);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && indent + line.len() + 1 + word.len() > WIDTH {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
        .iter()
        .map(|l| format!("{pad}{l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `(type, required|optional, default ...)` for a field.
fn meta(field: &Field) -> String {
    let mut parts = vec![
        type_label(&field.node),
        if field.required {
            "required".to_string()
        } else {
            "optional".to_string()
        },
    ];
    if let Some(default) = &field.node.default {
        parts.push(format!("default {default}"));
    }
    parts.join(", ")
}

/// Render one field as a block: name and meta line, one-line description, allowed
/// values, examples and a pointer to its sub-fields. `path` is the dotted path of
/// the field (`user_traces.level`).
pub fn render_field(field: &Field, path: &str, indent: usize) -> String {
    let pad = " ".repeat(indent);
    let detail = indent + 4;
    let mut out = format!("{pad}{}  ({})\n", field.name, meta(field));

    let summary = field.node.summary();
    if !summary.is_empty() {
        out.push_str(&wrap(&summary, detail));
        out.push('\n');
    }
    push_value_lists(&mut out, &field.node, detail);
    if field.node.target_object().is_some() {
        out.push_str(&format!(
            "{}details: sealighter --help config {path}\n",
            " ".repeat(detail)
        ));
    }
    out
}

fn push_value_lists(out: &mut String, node: &Node, indent: usize) {
    if !node.allowed.is_empty() {
        out.push_str(&wrap(
            &format!("allowed: {}", join_values(&node.allowed)),
            indent,
        ));
        out.push('\n');
    }
    if !node.examples.is_empty() {
        out.push_str(&wrap(
            &format!(
                "examples (other values accepted): {}",
                join_values(&node.examples)
            ),
            indent,
        ));
        out.push('\n');
    }
}

/// Join a dotted config path: `child_path("user_traces", "level")` is `user_traces.level`.
pub fn child_path(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_string()
    } else {
        format!("{prefix}.{name}")
    }
}

/// Dotted paths of every section (object or array of objects) below `node`.
pub fn section_paths(node: &Node) -> Vec<String> {
    let mut out = Vec::new();
    collect_paths(node, "", &mut out);
    out
}

fn collect_paths(node: &Node, prefix: &str, out: &mut Vec<String>) {
    if let Some(object) = node.target_object() {
        for field in &object.fields {
            if field.node.target_object().is_some() {
                let path = child_path(prefix, &field.name);
                out.push(path.clone());
                collect_paths(&field.node, &path, out);
            }
        }
    }
}

fn unknown_section(root: &Node, requested: &str) -> String {
    let paths = section_paths(root)
        .iter()
        .map(|p| format!("  {p}"))
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "unknown config section `{requested}`.\n\nValid sections:\n{paths}\n\n\
         Run `sealighter --help config` for the full overview, or \
         `sealighter --help config <section>` for one section."
    )
}

/// Render the config reference: the whole overview for `None`, else the section or
/// field at the dotted path (`session_properties`, `user_traces.filters`,
/// `user_traces.level`). The error text lists the valid sections.
pub fn render_config_help(section: Option<&str>) -> Result<String, String> {
    let root = root_node();
    match section {
        None => Ok(render_overview(&root)),
        Some(path) => render_path(&root, path),
    }
}

fn render_overview(root: &Node) -> String {
    let mut out = String::new();
    out.push_str("sealighter config file reference\n");
    out.push_str("================================\n\n");

    for paragraph in paragraphs(&root.description) {
        out.push_str(&wrap(&paragraph, 0));
        out.push('\n');
    }
    out.push_str(&wrap(
        "This reference is generated from the config schema built into this binary \
         (see `sealighter --config-schema`).",
        0,
    ));
    out.push_str("\n\n");

    out.push_str("Top-level keys\n--------------\n");
    for field in &root.fields {
        out.push_str(&render_field(field, &field.name, 2));
    }

    for field in &root.fields {
        let Some(object) = field.node.target_object() else {
            continue;
        };
        out.push('\n');
        out.push_str(&section_heading(field, &field.name));
        out.push_str(&section_body(field, object, &field.name));
    }

    out.push('\n');
    out.push_str(&wrap(
        "Drill into one section with `sealighter --help config <section>`, e.g. \
         `session_properties`, `user_traces`, `user_traces.filters`, `user_traces.buffers`.",
        0,
    ));
    out.push('\n');
    out.push_str(&wrap(
        "Build a config interactively with `sealighter --new-config [output.json]`.",
        0,
    ));
    out.push('\n');
    out
}

fn section_heading(field: &Field, path: &str) -> String {
    let title = match field.node.kind {
        Kind::Array => format!("{path}[]  (each array element has these fields)"),
        _ => path.to_string(),
    };
    format!("{title}\n{}\n", "-".repeat(title.len().min(WIDTH)))
}

/// Section description paragraphs (the field's, then the type's when they add
/// something) and the list of sub-fields.
fn section_body(field: &Field, object: &Node, path: &str) -> String {
    let own = paragraphs(&field.node.description);
    let type_level: Vec<String> = paragraphs(&object.description)
        .into_iter()
        .filter(|text| !own.iter().any(|o| o.contains(text.as_str())))
        .collect();

    let mut out = String::new();
    for paragraph in own.iter().chain(type_level.iter()) {
        out.push_str(&wrap(paragraph, 0));
        out.push('\n');
    }
    if object.deny_unknown {
        out.push_str("Unknown keys in this object are rejected.\n");
    }
    out.push('\n');
    for sub in &object.fields {
        out.push_str(&render_field(sub, &child_path(path, &sub.name), 2));
    }
    out
}

fn render_path(root: &Node, path: &str) -> Result<String, String> {
    let mut node = root;
    let mut found: Option<&Field> = None;
    for segment in path.split('.') {
        let Some(object) = node.target_object() else {
            return Err(unknown_section(root, path));
        };
        let Some(field) = object.fields.iter().find(|f| f.name == segment) else {
            return Err(unknown_section(root, path));
        };
        found = Some(field);
        node = &field.node;
    }
    let Some(field) = found else {
        return Err(unknown_section(root, path));
    };

    if let Some(object) = field.node.target_object() {
        let mut out = section_heading(field, path);
        out.push_str(&section_body(field, object, path));
        return Ok(out);
    }

    // A leaf field: show the full description.
    let mut out = format!("{path}  ({})\n", meta(field));
    for paragraph in paragraphs(&field.node.description) {
        out.push_str(&wrap(&paragraph, 4));
        out.push('\n');
    }
    push_value_lists(&mut out, &field.node, 4);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Collect the dotted path of every property whose own schema has no description.
    fn missing_descriptions(root: &Value, schema: &Value, path: &str, missing: &mut Vec<String>) {
        let (merged, _, _) = flatten(root, schema, 0);
        if let Some(properties) = merged.get("properties").and_then(Value::as_object) {
            for (name, property) in properties {
                let property_path = child_path(path, name);
                let described = property
                    .get("description")
                    .and_then(Value::as_str)
                    .is_some_and(|d| !d.trim().is_empty());
                if !described {
                    missing.push(property_path.clone());
                }
                missing_descriptions(root, property, &property_path, missing);
            }
        }
        if let Some(items) = merged.get("items") {
            missing_descriptions(root, items, path, missing);
        }
    }

    fn field<'a>(node: &'a Node, name: &str) -> &'a Field {
        node.fields
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("field `{name}` not found"))
    }

    #[test]
    fn every_config_field_has_a_description() {
        let schema = config_schema();
        let mut missing = Vec::new();
        missing_descriptions(&schema, &schema, "", &mut missing);
        assert!(
            missing.is_empty(),
            "config fields without a doc comment (add `///` on the field in src/config.rs): {missing:?}"
        );

        let defs = schema["$defs"].as_object().expect("schema has $defs");
        assert!(!defs.is_empty());
        for (name, def) in defs {
            let described = def
                .get("description")
                .and_then(Value::as_str)
                .is_some_and(|d| !d.trim().is_empty());
            assert!(described, "config type `{name}` has no doc comment");
        }
    }

    #[test]
    fn schema_reflects_strictness_defaults_and_allowed_values() {
        let root = root_node();
        assert!(root.deny_unknown, "root must reject unknown keys");

        let session = &field(&root, "session_properties").node;
        let session = session
            .target_object()
            .expect("session_properties is an object");
        assert!(session.deny_unknown);
        let output_format = field(session, "output_format");
        assert_eq!(output_format.node.default, Some(Value::from("stdout")));
        let allowed: Vec<String> = output_format.node.allowed.iter().map(value_text).collect();
        assert_eq!(allowed, vec!["stdout", "file"]);
        assert!(!field(session, "session_name").required);

        let user = field(&root, "user_traces")
            .node
            .target_object()
            .expect("user_traces is an array of objects");
        assert!(field(user, "trace_name").required);
        assert!(field(user, "provider_name").required);
        assert_eq!(field(user, "level").node.default, Some(Value::from(255)));
        assert_eq!(field(user, "level").node.kind, Kind::Integer);
        assert!(field(user, "provider_name")
            .node
            .examples
            .iter()
            .any(|v| v.as_str() == Some("Microsoft-Windows-Kernel-Process")));
        assert_eq!(field(user, "report_stacktrace").node.kind, Kind::Bool);
        assert_eq!(
            field(user, "report_stacktrace").node.default,
            Some(Value::Bool(false))
        );
        assert_eq!(field(user, "buffers").node.kind, Kind::Array);

        let kernel = field(&root, "kernel_traces")
            .node
            .target_object()
            .expect("kernel_traces is an array of objects");
        let kernel_names: Vec<String> = field(kernel, "provider_name")
            .node
            .allowed
            .iter()
            .map(value_text)
            .collect();
        assert!(kernel_names.contains(&"image_load".to_string()));
        assert!(kernel_names.contains(&"object_manager".to_string()));
        assert_eq!(
            field(kernel, "report_stacktrace_opcodes").node.kind,
            Kind::Array
        );
    }

    #[test]
    fn required_fields_come_first_and_schema_key_last() {
        let root = root_node();
        let user = field(&root, "user_traces").node.target_object().unwrap();
        assert!(user.fields[0].required && user.fields[1].required);
        assert!(user.fields[2..].iter().all(|f| !f.required));
        assert_eq!(root.fields.last().map(|f| f.name.as_str()), Some("$schema"));
    }

    #[test]
    fn overview_lists_sections_and_fields() {
        let text = render_config_help(None).expect("overview renders");
        for needle in [
            "session_properties",
            "user_traces",
            "kernel_traces",
            "$schema",
            "output_format",
            "provider_name",
            "Microsoft-Windows-Kernel-Process",
            "object_manager",
            "details: sealighter --help config user_traces.filters",
            "--new-config",
        ] {
            assert!(
                text.contains(needle),
                "overview is missing `{needle}`:\n{text}"
            );
        }
    }

    #[test]
    fn overview_lines_fit_the_wrap_width() {
        let text = render_config_help(None).expect("overview renders");
        for line in text.lines() {
            let single_token = line.split_whitespace().count() <= 1;
            assert!(
                line.chars().count() <= WIDTH || single_token,
                "line exceeds {WIDTH} columns ({}): {line}",
                line.chars().count()
            );
        }
    }

    #[test]
    fn every_section_path_renders() {
        let root = root_node();
        let paths = section_paths(&root);
        for expected in [
            "session_properties",
            "user_traces",
            "user_traces.filters",
            "user_traces.filters.any_of",
            "user_traces.buffers",
            "kernel_traces",
            "kernel_traces.filters",
            "kernel_traces.buffers",
        ] {
            assert!(
                paths.iter().any(|p| p == expected),
                "missing section `{expected}` in {paths:?}"
            );
        }
        for path in &paths {
            let text = render_config_help(Some(path))
                .unwrap_or_else(|e| panic!("section `{path}` failed: {e}"));
            assert!(
                text.contains(path.as_str()),
                "heading for `{path}` missing:\n{text}"
            );
        }
    }

    #[test]
    fn filter_section_lists_predicates() {
        let text = render_config_help(Some("user_traces.filters.any_of")).unwrap();
        for needle in [
            "event_id_is",
            "property_icontains",
            "process_name_contains",
            "max_events_total",
        ] {
            assert!(text.contains(needle), "missing `{needle}`:\n{text}");
        }
    }

    #[test]
    fn leaf_field_shows_full_description() {
        let text = render_config_help(Some("session_properties.symbol_resolve_pid")).unwrap();
        assert!(text.contains("optional"), "{text}");
        assert!(
            text.contains("EnumDeviceDrivers"),
            "full description expected:\n{text}"
        );
    }

    #[test]
    fn symbol_resolve_fields_document_their_exclusivity() {
        let flat = |text: String| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let section = flat(render_config_help(Some("session_properties")).unwrap());
        for (field, other) in [
            ("symbol_resolve_pid", "symbol_resolve_process"),
            ("symbol_resolve_process", "symbol_resolve_pid"),
        ] {
            let needle = format!("mutually exclusive with `{other}`");
            assert!(section.contains(field), "{section}");
            assert!(
                section.contains(&needle),
                "section lacks `{needle}`:\n{section}"
            );
            let path = format!("session_properties.{field}");
            let leaf = flat(render_config_help(Some(path.as_str())).unwrap());
            assert!(leaf.contains("optional"), "{leaf}");
            assert!(leaf.contains(&needle), "{field}:\n{leaf}");
        }
    }

    #[test]
    fn unknown_section_lists_valid_sections() {
        let err = render_config_help(Some("user_trace")).unwrap_err();
        assert!(err.contains("unknown config section `user_trace`"), "{err}");
        assert!(err.contains("Valid sections:"), "{err}");
        assert!(err.contains("  session_properties"), "{err}");
        assert!(err.contains("  user_traces.filters"), "{err}");
        assert!(err.contains("  kernel_traces.buffers"), "{err}");

        let err = render_config_help(Some("session_properties.nope")).unwrap_err();
        assert!(err.contains("Valid sections:"), "{err}");
        let err = render_config_help(Some("session_properties.session_name.deeper")).unwrap_err();
        assert!(err.contains("Valid sections:"), "{err}");
    }

    #[test]
    fn schema_json_is_valid_and_mentions_every_top_level_key() {
        let text = config_schema_json();
        let parsed: Value = serde_json::from_str(&text).expect("schema is valid JSON");
        let properties = parsed["properties"].as_object().expect("root properties");
        for key in [
            "$schema",
            "session_properties",
            "user_traces",
            "kernel_traces",
        ] {
            assert!(properties.contains_key(key), "schema is missing `{key}`");
        }
        assert_eq!(parsed["additionalProperties"], Value::Bool(false));
    }

    #[test]
    fn config_accepts_schema_key() {
        let raw = r#"{
            "$schema": "./sealighter.schema.json",
            "kernel_traces": [{ "trace_name": "t", "provider_name": "process" }]
        }"#;
        serde_json::from_str::<SealighterConfig>(raw).expect("$schema key is accepted");
    }

    #[test]
    fn wrap_breaks_long_text_and_indents() {
        let text = wrap(&"word ".repeat(40), 4);
        assert!(text.lines().count() > 1);
        assert!(text
            .lines()
            .all(|l| l.starts_with("    ") && l.len() <= WIDTH));
    }
}
