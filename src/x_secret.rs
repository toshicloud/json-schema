//! Walking a JSON Schema for `x-secret` paths and redacting secret string values while
//! preserving keys and secret references (`${env:...}`, `${file:...}`, `keychain:...`, `vault://`).
//!
//! [`secret_paths`] reads the schema once into dotted paths in the schema's words (`*` for any key of an open map,
//! any item of a list or any key a `patternProperties` describes); [`visit_secrets`] finds each value a path names in
//! a config, reading a dotted key (`{"otel.headers": …}`) as the nested keys its parts name, and hands it to the
//! caller with the path that matched it. [`visit_secrets_in`] walks the config and the schema together instead, so a
//! definition that holds itself (`model.variants` naming `model`) is followed as deep as the config goes.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

/// Replacement string for redacted secret values.
pub const REDACTED: &str = "<redacted>";

/// Default `${<prefix>...}` secret reference prefixes recognized by [`is_reference`].
pub const DEFAULT_BRACE_PREFIXES: &[&str] = &["env:", "file:"];

/// Default literal secret reference prefixes recognized by [`is_reference`].
pub const DEFAULT_LITERAL_PREFIXES: &[&str] = &["keychain:", "vault://"];

/// Whether `text` is only a reference to a secret rather than a literal secret value, using custom
/// `${<prefix>...}` (`brace_prefixes`) and literal (`literal_prefixes`) schemes.
///
/// A brace-wrapped reference must span the whole string with no inner `}` or `${`, so
/// `${env:A}hunter2${env:B}` is rejected as a literal rather than treated as a reference.
pub fn is_reference_with(
    text: &str,
    brace_prefixes: &[&str],
    literal_prefixes: &[&str],
) -> bool {
    if let Some(inner) = text
        .strip_prefix("${")
        .and_then(|rest| rest.strip_suffix('}'))
    {
        let one = !inner.contains('}') && !inner.contains("${");
        return one && brace_prefixes.iter().any(|prefix| inner.starts_with(prefix));
    }
    literal_prefixes.iter().any(|prefix| text.starts_with(prefix))
}

/// Whether `text` is only a reference to a secret rather than a literal secret value: one `${env:…}` or
/// `${file:…}` with nothing around or between (no inner `}` or `${`), or a `keychain:` or `vault://` source.
/// `${env:A}hunter2${env:B}` holds a literal between two references, so it is no reference.
pub fn is_reference(text: &str) -> bool {
    is_reference_with(text, DEFAULT_BRACE_PREFIXES, DEFAULT_LITERAL_PREFIXES)
}

/// Collect every dotted path in `root` marked `"x-secret": true` (using `*` for open maps, array items and
/// `patternProperties` keys). When `overlay_pointer` is provided, that node also recurses into `root` once (e.g.,
/// for profile overlays that can set any top-level key). A `$ref` that names no `#/$defs/<name>` definition makes
/// its whole value a secret, so a schema the walk can't read fails closed. A definition reached again below itself
/// (`model.variants` naming `model`) isn't walked again, so no path names a secret below that second visit.
pub fn secret_paths(root: &Value, overlay_pointer: Option<&str>) -> Vec<String> {
    let overlay = overlay_pointer.and_then(|ptr| root.pointer(ptr));
    let defs = root.get("$defs").and_then(Value::as_object);
    let walker = SchemaWalker {
        root,
        overlay,
        defs,
    };
    let mut marked = BTreeSet::new();
    walker.collect(root, &mut Vec::new(), &mut Vec::new(), &mut marked);
    marked.into_iter().collect()
}

struct SchemaWalker<'a> {
    root: &'a Value,
    overlay: Option<&'a Value>,
    defs: Option<&'a Map<String, Value>>,
}

impl SchemaWalker<'_> {
    fn collect(&self, node: &Value, path: &mut Vec<String>, followed: &mut Vec<String>, out: &mut BTreeSet<String>) {
        if node.get("x-secret").and_then(Value::as_bool) == Some(true) {
            out.insert(path.join("."));
            return;
        }
        let mut follow = |name: &str, def: &Value, path: &mut Vec<String>, out: &mut BTreeSet<String>| {
            if !followed.iter().any(|seen| seen == name) {
                followed.push(name.to_owned());
                self.collect(def, path, followed, out);
                followed.pop();
            }
        };
        if self.overlay.is_some_and(|ov| std::ptr::eq(node, ov)) {
            follow("#", self.root, path, out);
        }
        if let Some(reference) = node.get("$ref") {
            let resolved = reference.as_str().and_then(|reference| reference.strip_prefix("#/$defs/"))
                .and_then(|name| self.defs.and_then(|defs| defs.get_key_value(name)));
            let Some((name, def)) = resolved else {
                out.insert(path.join("."));
                return;
            };
            follow(name, def, path, out);
        }
        for (key, value) in node.get("properties").and_then(Value::as_object).into_iter().flatten() {
            path.push(key.clone());
            self.collect(value, path, followed, out);
            path.pop();
        }
        for value in [node.get("additionalProperties"), node.get("items")].into_iter().flatten() {
            if value.is_object() {
                path.push("*".to_owned());
                self.collect(value, path, followed, out);
                path.pop();
            }
        }
        for value in node.get("patternProperties").and_then(Value::as_object).into_iter().flat_map(Map::values) {
            path.push("*".to_owned());
            self.collect(value, path, followed, out);
            path.pop();
        }
        for word in ["oneOf", "anyOf", "allOf"] {
            for value in node.get(word).and_then(Value::as_array).into_iter().flatten() {
                self.collect(value, path, followed, out);
            }
        }
    }
}

/// Redact every string at or under any dotted path in `paths` inside `overlay`, mapping each key
/// piece through `normalize_part` (e.g. stripping `!replace` suffixes).
pub fn redact_map(
    overlay: &mut Map<String, Value>,
    paths: &[String],
    normalize_part: impl Fn(&str) -> &str,
) {
    let mut root = Value::Object(std::mem::take(overlay));
    redact_value(&mut root, paths, normalize_part);
    if let Value::Object(map) = root {
        *overlay = map;
    }
}

/// Redact every non-reference string at or under any dotted path in `paths` inside `root`, as [`visit_secrets`]
/// finds them.
pub fn redact_value(root: &mut Value, paths: &[String], normalize_part: impl Fn(&str) -> &str) {
    visit_secrets(root, paths, normalize_part, &mut |_, node| hide(node));
}

/// Every text a secret holds in `root`: each non-empty string at or under a value a path in `paths` names, as
/// [`visit_secrets`] finds them, except one that is only a reference ([`is_reference`]) or already [`REDACTED`]. A
/// caller hides each wherever else it is echoed too.
pub fn secret_texts(root: &Value, paths: &[String], normalize_part: impl Fn(&str) -> &str) -> Vec<String> {
    let mut found = Vec::new();
    for (location, _) in locations(root, paths, &normalize_part) {
        if let Some(node) = location.iter().try_fold(root, |node, step| step.get(node)) {
            texts(node, &mut found);
        }
    }
    found
}

/// Push each non-empty string at or under `node` that is neither only a reference ([`is_reference`]) nor [`REDACTED`].
fn texts(node: &Value, into: &mut Vec<String>) {
    match node {
        Value::String(text) if !text.is_empty() && text != REDACTED && !is_reference(text) => into.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| texts(item, into)),
        Value::Object(map) => map.values().for_each(|value| texts(value, into)),
        _ => {}
    }
}

/// Call `at` with each secret value in `root` and the path of `paths` that names it, in the schema's words (`*` for
/// any key or item, as [`secret_paths`] writes it). A key's dotted parts are read as the nested keys they name, each
/// piece mapped through `normalize_part` (e.g. stripping `!replace` suffixes), so a dotted key reaching past a
/// secret is that secret; a list a path doesn't step into with `*` is walked item by item at the same path. Each
/// value is visited once, in document order, and none under one already visited.
pub fn visit_secrets(
    root: &mut Value,
    paths: &[String],
    normalize_part: impl Fn(&str) -> &str,
    at: &mut dyn FnMut(&str, &mut Value),
) {
    for (location, path) in locations(root, paths, &normalize_part) {
        if let Some(node) = location.iter().try_fold(&mut *root, |node, step| step.get_mut(node)) {
            at(&paths[path], node);
        }
    }
}

/// Replace every non-reference string at or under `node` with [`REDACTED`].
pub fn hide(node: &mut Value) {
    match node {
        Value::Object(map) => {
            for value in map.values_mut() {
                hide(value);
            }
        }
        Value::Array(items) => {
            for item in items {
                hide(item);
            }
        }
        Value::String(text) if !is_reference(text) => *text = REDACTED.to_owned(),
        _ => {}
    }
}

/// Call `at` with each secret in `root` and its path in the schema's words (`*` for any key of an open map or a
/// `patternProperties` map, or any item of a list; a property's own name otherwise), walking `root` and `schema`
/// together. A value is a secret when a schema describing it marks `x-secret`, each `$ref` followed for the value it
/// describes, so a definition that holds itself (`model.variants` naming `model`) is followed as deep as `root` goes;
/// a value under a `$ref` that names no `#/$defs/<name>` definition is a secret whole. Each branch of a `oneOf`,
/// `anyOf` or `allOf` describes the value too, and the node at `overlay_pointer` (a profile) is described by the whole
/// `schema` besides, so a secret it sets is found where the same key at the top is; a pointer naming nothing makes
/// `root` a secret whole (fail closed). A key's dotted parts are read every way they can name nested keys, each piece
/// mapped through `normalize_part` (e.g. stripping `!replace` suffixes). The secrets are found first and handed over
/// after, each once, in document order, and none under one handed over, whichever reading of a dotted key found it.
pub fn visit_secrets_in(
    root: &mut Value,
    schema: &Value,
    overlay_pointer: Option<&str>,
    normalize_part: impl Fn(&str) -> &str,
    at: &mut dyn FnMut(&str, &mut Value),
) {
    let overlay = match overlay_pointer.map(|pointer| schema.pointer(pointer)) {
        Some(None) => return at("", root),
        found => found.flatten(),
    };
    let mut found: BTreeMap<*const Value, String> = BTreeMap::new();
    Joint { schema, overlay, normalize_part: &normalize_part }.visit(root, vec![schema], &mut Vec::new(), &mut |path, node| {
        found.entry(std::ptr::from_ref(&*node)).or_insert_with(|| path.to_owned());
    });
    let mut kept = Vec::new();
    outermost(root, &found, &mut Vec::new(), &mut kept);
    for (location, path) in kept {
        if let Some(node) = location.iter().try_fold(&mut *root, |node, step| step.get_mut(node)) {
            at(path, node);
        }
    }
}

/// Where each value `found` names lies at or below `node`, at `here`, in document order, leaving out one under another.
fn outermost<'f>(node: &Value, found: &'f BTreeMap<*const Value, String>, here: &mut Vec<Step>, kept: &mut Vec<(Vec<Step>, &'f str)>) {
    if let Some(path) = found.get(&std::ptr::from_ref(node)) {
        return kept.push((here.clone(), path));
    }
    let held: Vec<(Step, &Value)> = match node {
        Value::Object(map) => map.iter().map(|(key, value)| (Step::Key(key.clone()), value)).collect(),
        Value::Array(items) => items.iter().enumerate().map(|(index, item)| (Step::Item(index), item)).collect(),
        _ => return,
    };
    for (step, value) in held {
        here.push(step);
        outermost(value, found, here, kept);
        here.pop();
    }
}

/// Redact every non-reference string of each secret [`visit_secrets_in`] finds in `root`.
pub fn redact_value_in(
    root: &mut Value,
    schema: &Value,
    overlay_pointer: Option<&str>,
    normalize_part: impl Fn(&str) -> &str,
) {
    visit_secrets_in(root, schema, overlay_pointer, normalize_part, &mut |_, node| hide(node));
}

/// Every text a secret holds in `root`, as [`visit_secrets_in`] finds them: each non-empty string at or under one,
/// except one that is only a reference ([`is_reference`]) or already [`REDACTED`]. A caller hides each wherever else
/// it is echoed too.
pub fn secret_texts_in(
    root: &Value,
    schema: &Value,
    overlay_pointer: Option<&str>,
    normalize_part: impl Fn(&str) -> &str,
) -> Vec<String> {
    let mut found = Vec::new();
    visit_secrets_in(&mut root.clone(), schema, overlay_pointer, normalize_part, &mut |_, node| {
        texts(node, &mut found);
    });
    found
}

/// A schema walked together with a value ([`visit_secrets_in`]).
struct Joint<'s, 'n> {
    schema: &'s Value,
    overlay: Option<&'s Value>,
    normalize_part: &'n dyn Fn(&str) -> &str,
}

impl<'s> Joint<'s, '_> {
    /// [`visit_secrets_in`] below `node`, which the schemas in `reach` describe, at `path`.
    fn visit(&self, node: &mut Value, reach: Vec<&'s Value>, path: &mut Vec<String>, at: &mut dyn FnMut(&str, &mut Value)) {
        let Some(schemas) = self.describing(reach) else {
            return at(&path.join("."), node);
        };
        if schemas.iter().any(|schema| marked(schema)) {
            return at(&path.join("."), node);
        }
        match node {
            Value::Object(map) => {
                for (key, value) in map.iter_mut() {
                    let written: Vec<&str> = key.split('.').map(self.normalize_part).collect();
                    self.enter(value, &schemas, &written, path, &mut Vec::new(), at);
                }
            }
            Value::Array(items) => {
                let under: Vec<&'s Value> = schemas.iter().filter_map(|s| s.get("items")).filter(|s| s.is_object()).collect();
                if under.is_empty() {
                    return;
                }
                path.push("*".to_owned());
                for item in items {
                    self.visit(item, under.clone(), path, at);
                }
                path.pop();
            }
            _ => {}
        }
    }

    /// [`Joint::visit`] into `value`, the value of a key whose dotted parts `written` are read below the map `schemas`
    /// describe: the first one part or more as one key, then the rest below what describes it, each way walked. Each
    /// step that leaves the same parts below the same schemas is walked once (`seen`), so a long key ends.
    fn enter(
        &self,
        value: &mut Value,
        schemas: &[&'s Value],
        written: &[&str],
        path: &mut Vec<String>,
        seen: &mut Vec<(usize, Vec<*const Value>)>,
        at: &mut dyn FnMut(&str, &mut Value),
    ) {
        for taken in 1..=written.len() {
            let name = written[..taken].join(".");
            let (under, named) = below(schemas, &name);
            if under.is_empty() {
                continue;
            }
            let rest = &written[taken..];
            let mut step: Vec<*const Value> = under.iter().map(|schema| std::ptr::from_ref(*schema)).collect();
            step.sort_unstable();
            if seen.iter().any(|(left, saw)| *left == rest.len() && *saw == step) {
                continue;
            }
            seen.push((rest.len(), step));
            path.push(if named { name } else { "*".to_owned() });
            if rest.is_empty() {
                self.visit(value, under, path, at);
            } else {
                match self.describing(under) {
                    Some(schemas) if !schemas.iter().any(|schema| marked(schema)) => {
                        self.enter(value, &schemas, rest, path, seen, at);
                    }
                    _ => at(&path.join("."), value),
                }
            }
            path.pop();
        }
    }

    /// The schemas that describe one value, from the ones that reach it: each `$ref` followed, each branch of a
    /// `oneOf`, `anyOf` or `allOf` taken, and the whole schema beside the overlay's, each schema once, so a loop of
    /// references ends. `None` when a `$ref` names no definition of the schema's.
    fn describing(&self, reach: Vec<&'s Value>) -> Option<Vec<&'s Value>> {
        let defs = self.schema.get("$defs");
        let mut found: Vec<&'s Value> = Vec::new();
        let mut todo = reach;
        while let Some(next) = todo.pop() {
            if found.iter().any(|seen| std::ptr::eq(*seen, next)) {
                continue;
            }
            found.push(next);
            if self.overlay.is_some_and(|overlay| std::ptr::eq(next, overlay)) {
                todo.push(self.schema);
            }
            if let Some(reference) = next.get("$ref") {
                let name = reference.as_str().and_then(|r| r.strip_prefix("#/$defs/"))?;
                todo.push(defs.and_then(|defs| defs.get(name))?);
            }
            for word in ["oneOf", "anyOf", "allOf"] {
                todo.extend(next.get(word).and_then(Value::as_array).into_iter().flatten());
            }
        }
        Some(found)
    }
}

/// Whether `schema` marks its value `x-secret`.
fn marked(schema: &Value) -> bool {
    schema.get("x-secret").and_then(Value::as_bool) == Some(true)
}

/// The schemas that describe the key `name` of a map `schemas` describe, and whether one names it: a key a schema
/// names takes its property, any other its `additionalProperties`. A pattern isn't matched here, so each
/// `patternProperties` schema is taken to describe every key.
fn below<'s>(schemas: &[&'s Value], name: &str) -> (Vec<&'s Value>, bool) {
    let (mut under, mut named) = (Vec::new(), false);
    for schema in schemas {
        match schema.get("properties").and_then(|properties| properties.get(name)) {
            Some(property) => {
                named = true;
                under.push(property);
            }
            None => under.extend(schema.get("additionalProperties").filter(|s| s.is_object())),
        }
        under.extend(schema.get("patternProperties").and_then(Value::as_object).into_iter().flat_map(Map::values));
    }
    (under, named)
}
/// One step from a value to one it holds.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Key(String),
    Item(usize),
}

impl Step {
    fn get<'v>(&self, node: &'v Value) -> Option<&'v Value> {
        match self {
            Step::Key(key) => node.get(key.as_str()),
            Step::Item(index) => node.get(*index),
        }
    }

    fn get_mut<'v>(&self, node: &'v mut Value) -> Option<&'v mut Value> {
        match self {
            Step::Key(key) => node.get_mut(key.as_str()),
            Step::Item(index) => node.get_mut(*index),
        }
    }
}

/// Where in `root` each path of `paths` names a value, with the index of the first path naming it, in document
/// order; a value under another one found is left out, since the one above holds it whole. The empty path names
/// `root` itself.
fn locations(root: &Value, paths: &[String], normalize_part: &impl Fn(&str) -> &str) -> Vec<(Vec<Step>, usize)> {
    let mut found: BTreeMap<Vec<Step>, usize> = BTreeMap::new();
    for (index, path) in paths.iter().enumerate() {
        let parts: Vec<&str> = if path.is_empty() {
            Vec::new()
        } else {
            path.split('.').collect()
        };
        let mut hits = Vec::new();
        locate(root, &parts, normalize_part, &mut Vec::new(), &mut hits);
        for hit in hits {
            found.entry(hit).or_insert(index);
        }
    }
    // A location's descendants sort right after it, so the last one kept is the only one that can hold the next.
    let mut kept: Vec<(Vec<Step>, usize)> = Vec::new();
    for (location, index) in found {
        if kept.last().is_some_and(|(above, _)| location.starts_with(above)) {
            continue;
        }
        kept.push((location, index));
    }
    kept
}

/// Every location below `node`, at `here`, that `parts` names.
fn locate(
    node: &Value,
    parts: &[&str],
    normalize_part: &impl Fn(&str) -> &str,
    here: &mut Vec<Step>,
    hits: &mut Vec<Vec<Step>>,
) {
    let Some((part, rest)) = parts.split_first() else {
        hits.push(here.clone());
        return;
    };
    match node {
        Value::Object(map) => {
            for (key, value) in map {
                let written: Vec<&str> = key.split('.').map(normalize_part).collect();
                let mut left = BTreeSet::new();
                read(&written, parts, (0, 0), &mut BTreeSet::new(), &mut left);
                here.push(Step::Key(key.clone()));
                for taken in left {
                    locate(value, &parts[taken..], normalize_part, here, hits);
                }
                here.pop();
            }
        }
        Value::Array(items) => {
            let next = if *part == "*" { rest } else { parts };
            for (index, item) in items.iter().enumerate() {
                here.push(Step::Item(index));
                locate(item, next, normalize_part, here, hits);
                here.pop();
            }
        }
        _ => {}
    }
}

fn read(
    written: &[&str],
    parts: &[&str],
    at: (usize, usize),
    seen: &mut BTreeSet<(usize, usize)>,
    left: &mut BTreeSet<usize>,
) {
    let (piece, part) = at;
    if !seen.insert(at) {
        return;
    }
    if piece == written.len() || part == parts.len() {
        left.insert(part);
        return;
    }
    if parts[part] == "*" {
        for next in piece + 1..=written.len() {
            read(written, parts, (next, part + 1), seen, left);
        }
    } else if parts[part] == written[piece] {
        read(written, parts, (piece + 1, part + 1), seen, left);
    }
}

#[cfg(test)]mod tests {
    use super::*;
    use serde_json::json;

    /// `key` with a config file's `!replace` mark taken off, as the config store reads it.
    fn unmarked(key: &str) -> &str {
        match key.strip_suffix("!replace") {
            Some(name) if !name.ends_with("!replace") => name,
            _ => key,
        }
    }

    /// A schema shaped as the config's: definitions, a list, a profile overlay. Its variant is a definition of its own,
    /// since a path list names no secret below a definition that holds itself ([`secret_paths`]).
    fn config_schema() -> Value {
        json!({
            "$defs": {
                "headers": {"type": "object", "additionalProperties": {"type": "string"}, "x-secret": true},
                "model": {"type": "object", "properties": {
                    "name": {"type": "string"},
                    "headers": {"$ref": "#/$defs/headers"},
                    "variants": {"type": "object", "additionalProperties": {"$ref": "#/$defs/variant"}}
                }},
                "variant": {"type": "object", "properties": {"name": {"type": "string"}, "headers": {"$ref": "#/$defs/headers"}}}
            },
            "properties": {
                "otel": {"properties": {"headers": {"$ref": "#/$defs/headers"}, "logs_endpoint": {"type": "string"}}},
                "providers": {"additionalProperties": {"properties": {
                    "base_url": {"type": "string"},
                    "headers": {"$ref": "#/$defs/headers"},
                    "models": {"additionalProperties": {"$ref": "#/$defs/model"}}
                }}},
                "mcp": {"properties": {"definitions": {"additionalProperties": {"properties": {
                    "command": {"type": "string"}, "env": {"type": "object", "x-secret": true}
                }}}}},
                "hooks": {"type": "array", "items": {"properties": {"url": {"type": "string"}, "headers": {"$ref": "#/$defs/headers"}}}},
                "profiles": {"additionalProperties": {"properties": {"description": {"type": "string"}}, "additionalProperties": true}}
            }
        })
    }

    const OVERLAY: &str = "/properties/profiles/additionalProperties";

    fn config() -> Value {
        json!({
            "otel": {"headers!replace": {"Authorization": "Bearer top", "Masked": REDACTED, "Empty": "", "Ref": "${env:T}"},
                "logs_endpoint": "https://otel.example"},
            "otel.headers.x-dotted": "dotted-top",
            "providers.acme.example": {"models.m.headers!replace": {"X-Key": "dotted-model"}, "base_url": "https://acme.example"},
            "hooks": [{"url": "https://hook.example", "headers": {"A": "hook-secret"}}],
            "profiles": {"work": {
                "description": "work",
                "otel.headers": {"authorization": "Bearer prof"},
                "providers": {"p": {"models": {"m": {"variants": {"v": {"name": "V", "headers": {"B": "variant"}}}}}}}
            }}
        })
    }

    #[test]
    fn walks_schema_and_redacts_secrets_keeping_references() {
        let schema = json!({"type": "object", "properties": {"api_key": {"type": "string", "x-secret": true},
            "headers": {"type": "object", "additionalProperties": {"type": "string", "x-secret": true}}}});
        let paths = secret_paths(&schema, None);
        assert_eq!(paths, vec!["api_key", "headers.*"]);
        let raw = json!({"api_key": "sk-live-secret", "headers": {"authorization": "${env:TOKEN}", "x-api-key": "raw-secret"}});
        let mut map = raw.as_object().unwrap().clone();
        redact_map(&mut map, &paths, |p| p);
        assert_eq!(map["api_key"], REDACTED);
        assert_eq!(map["headers"]["authorization"], "${env:TOKEN}");
        assert_eq!(map["headers"]["x-api-key"], REDACTED);
    }

    /// A literal between two references, or one reference opened inside another, read as a reference and showed whole.
    #[test]
    fn a_reference_is_one_reference_alone_and_a_literal_around_one_is_none() {
        for literal in ["${env:A}hunter2${env:B}", "${env:A${env:B}", "${file:/a}secret${env:B}", "${env:A}-x", "x${env:A}", "${other:A}"] {
            assert!(!is_reference(literal), "{literal} is a literal");
        }
        for reference in ["${env:FOO}", "${file:/path}", "keychain:toshi/gh", "vault://kv/gh"] {
            assert!(is_reference(reference), "{reference} is a reference");
        }
        let mut value = json!({"h": {"BOTH": "${env:A}hunter2${env:B}", "ONE": "${env:A}"}});
        redact_value(&mut value, &["h".to_owned()], |p| p);
        assert_eq!(value, json!({"h": {"BOTH": REDACTED, "ONE": "${env:A}"}}));
    }

    #[test]
    fn is_reference_with_supports_custom_schemes_and_rejects_compound_literals() {
        let brace = &["secret:", "kms:"];
        let literal = &["op://", "aws-sm:"];
        for reference in ["${secret:db/pass}", "${kms:key-1}", "op://vault/item", "aws-sm:prod/api"] {
            assert!(is_reference_with(reference, brace, literal), "{reference} should match");
        }
        for not_ref in [
            "${env:FOO}",
            "vault://kv/gh",
            "${secret:A}literal${secret:B}",
            "${secret:A${secret:B}",
            "plain-secret",
        ] {
            assert!(!is_reference_with(not_ref, brace, literal), "{not_ref} should not match");
        }
        assert!(!is_reference_with("${env:FOO}", &[], &[]));
        assert!(is_reference_with("${env:FOO}", DEFAULT_BRACE_PREFIXES, DEFAULT_LITERAL_PREFIXES));
    }

    #[test]
    fn a_pattern_properties_secret_is_found_and_a_plain_pattern_is_not() {
        let schema = json!({"properties": {
            "env": {"patternProperties": {"^[A-Z_]+$": {"type": "string", "x-secret": true}}},
            "labels": {"patternProperties": {"^[a-z]+$": {"type": "string"}}}
        }});
        assert_eq!(secret_paths(&schema, None), ["env.*"]);
        let mut value = json!({"env": {"TOKEN": "t", "REF": "${env:T}"}, "labels": {"team": "core"}});
        redact_value(&mut value, &secret_paths(&schema, None), |p| p);
        assert_eq!(value, json!({"env": {"TOKEN": REDACTED, "REF": "${env:T}"}, "labels": {"team": "core"}}));
    }

    /// A `$ref` the walk couldn't resolve left its value's secrets unread; it is a secret whole now.
    #[test]
    fn an_unresolvable_ref_is_a_secret_whole_and_a_resolvable_one_and_a_loop_are_walked() {
        let schema = json!({
            "$defs": {"ok": {"type": "string"}, "loop": {"properties": {"next": {"$ref": "#/$defs/loop"}, "key": {"x-secret": true}}}},
            "properties": {
                "missing": {"$ref": "#/$defs/missing"},
                "remote": {"$ref": "https://example.com/schema"},
                "root": {"$ref": "#"},
                "number": {"$ref": 5},
                "fine": {"$ref": "#/$defs/ok"},
                "chain": {"$ref": "#/$defs/loop"}
            }
        });
        assert_eq!(secret_paths(&schema, None), ["chain.key", "missing", "number", "remote", "root"]);
        let mut value = json!({"missing": {"deep": ["hunter2"]}, "fine": "plain"});
        redact_value(&mut value, &secret_paths(&schema, None), |p| p);
        assert_eq!(value, json!({"missing": {"deep": [REDACTED]}, "fine": "plain"}));

        let whole = json!({"$ref": "#/$defs/nowhere"});
        assert_eq!(secret_paths(&whole, None), [""]);
        let mut value = json!({"a": "s1", "b": ["s2", "${env:B}"]});
        redact_value(&mut value, &secret_paths(&whole, None), |p| p);
        assert_eq!(value, json!({"a": REDACTED, "b": [REDACTED, "${env:B}"]}), "a root that can't be read is all secret");
    }

    #[test]
    fn the_overlay_and_the_top_name_the_same_secrets() {
        let paths = secret_paths(&config_schema(), Some(OVERLAY));
        let top = ["hooks.*.headers", "mcp.definitions.*.env", "otel.headers", "providers.*.headers",
            "providers.*.models.*.headers", "providers.*.models.*.variants.*.headers"];
        let mut expected: Vec<String> = top.iter().map(|p| (*p).to_owned()).collect();
        expected.extend(top.iter().map(|p| format!("profiles.*.{p}")));
        expected.sort();
        assert_eq!(paths, expected);
    }

    /// Each secret is handed over once with the path that names it, in the schema's words, through dotted keys,
    /// `!replace` marks, lists and a profile's overlay.
    #[test]
    fn visit_secrets_hands_each_secret_over_once_with_its_path() {
        let paths = secret_paths(&config_schema(), Some(OVERLAY));
        let mut value = config();
        let mut seen = Vec::new();
        visit_secrets(&mut value, &paths, unmarked, &mut |path, node| seen.push((path.to_owned(), node.clone())));
        seen.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.to_string().cmp(&b.1.to_string())));
        let expected = vec![("hooks.*.headers".to_owned(), json!({"A": "hook-secret"})), ("otel.headers".to_owned(), json!("dotted-top")),
            ("otel.headers".to_owned(), config()["otel"]["headers!replace"].clone()),
            ("profiles.*.otel.headers".to_owned(), json!({"authorization": "Bearer prof"})),
            ("profiles.*.providers.*.models.*.variants.*.headers".to_owned(), json!({"B": "variant"})),
            ("providers.*.models.*.headers".to_owned(), json!({"X-Key": "dotted-model"}))];
        assert_eq!(seen, expected);

        let mut nested = json!({"a": {"b": {"c": "s"}}});
        let mut calls = Vec::new();
        let overlapping = ["a.b".to_owned(), "a".to_owned(), "a.b.c".to_owned()];
        visit_secrets(&mut nested, &overlapping, |p| p, &mut |path, _| calls.push(path.to_owned()));
        assert_eq!(calls, ["a"], "a value under one already handed over isn't handed over again");
    }

    #[test]
    fn redact_value_hides_the_secrets_and_leaves_the_plain_keys_and_references() {
        let paths = secret_paths(&config_schema(), Some(OVERLAY));
        let mut value = config();
        redact_value(&mut value, &paths, unmarked);
        let otel = json!({"Authorization": REDACTED, "Masked": REDACTED, "Empty": REDACTED, "Ref": "${env:T}"});
        assert_eq!(value["otel"]["headers!replace"], otel);
        assert_eq!(value["otel.headers.x-dotted"], REDACTED);
        assert_eq!(value["providers.acme.example"]["models.m.headers!replace"]["X-Key"], REDACTED);
        assert_eq!(value["hooks"][0]["headers"]["A"], REDACTED);
        let work = &value["profiles"]["work"];
        assert_eq!(work["otel.headers"]["authorization"], REDACTED);
        assert_eq!(work["providers"]["p"]["models"]["m"]["variants"]["v"]["headers"]["B"], REDACTED);
        // The twin: every plain key shows as written.
        assert_eq!(value["otel"]["logs_endpoint"], "https://otel.example");
        assert_eq!(value["providers.acme.example"]["base_url"], "https://acme.example");
        assert_eq!(value["hooks"][0]["url"], "https://hook.example");
        assert_eq!(work["description"], "work");
        assert_eq!(work["providers"]["p"]["models"]["m"]["variants"]["v"]["name"], "V");
        for literal in ["Bearer", "dotted-", "hook-secret", "variant\""] {
            assert!(!value.to_string().contains(literal), "{literal}: {value}");
        }
    }

    #[test]
    fn secret_texts_are_the_literals_a_secret_holds_and_no_reference_mask_or_empty_text() {
        let paths = secret_paths(&config_schema(), Some(OVERLAY));
        let value = config();
        let mut texts = secret_texts(&value, &paths, unmarked);
        texts.sort();
        assert_eq!(texts, ["Bearer prof", "Bearer top", "dotted-model", "dotted-top", "hook-secret", "variant"]);
        assert_eq!(value, config(), "reading the texts leaves the value as it was");
    }
    /// [`config_schema`] with a model's variant a model itself, as the config's is.
    fn recursive_schema() -> Value {
        let mut schema = config_schema();
        schema["$defs"]["model"]["properties"]["variants"]["additionalProperties"] = json!({"$ref": "#/$defs/model"});
        schema
    }

    /// The joint walk hands over what the path list does, through dotted keys, `!replace` marks, lists and a profile.
    #[test]
    fn visit_secrets_in_hands_over_what_the_path_list_does_and_a_profile_only_with_the_overlay() {
        let (schema, mut walked, mut listed) = (recursive_schema(), config(), config());
        let (mut by_walk, mut by_list) = (Vec::new(), Vec::new());
        visit_secrets_in(&mut walked, &schema, Some(OVERLAY), unmarked, &mut |path, node| by_walk.push((path.to_owned(), node.to_string())));
        let paths = secret_paths(&config_schema(), Some(OVERLAY));
        visit_secrets(&mut listed, &paths, unmarked, &mut |path, node| by_list.push((path.to_owned(), node.to_string())));
        by_walk.sort();
        by_list.sort();
        assert_eq!(by_walk, by_list);
        let mut texts = secret_texts_in(&config(), &schema, Some(OVERLAY), unmarked);
        texts.sort();
        assert_eq!(texts, ["Bearer prof", "Bearer top", "dotted-model", "dotted-top", "hook-secret", "variant"]);
        let mut top = secret_texts_in(&config(), &schema, None, unmarked);
        top.sort();
        assert_eq!(top, ["Bearer top", "dotted-model", "dotted-top", "hook-secret"], "no overlay, no profile secret");
    }

    /// A model's variants hold models, so a secret is found at any depth and the plain keys beside it stay.
    #[test]
    fn a_secret_in_a_variant_of_a_variant_is_found_at_any_depth_and_its_plain_keys_stay() {
        let deep = json!({"name": "d3", "headers": {"A": "s3", "R": "${env:R}"}});
        let mid = json!({"name": "d2", "headers": {"A": "s2"}, "variants": {"c": deep}});
        let model = json!({"name": "d0", "variants": {"a": {"name": "d1", "headers!replace": {"A": "s1"}, "variants.b": mid}}});
        let (schema, mut value) = (recursive_schema(), json!({"providers": {"p": {"models": {"m": model}}}}));
        let mut paths = Vec::new();
        visit_secrets_in(&mut value.clone(), &schema, None, unmarked, &mut |path, _| paths.push(path.to_owned()));
        let v = "providers.*.models.*.variants.*";
        assert_eq!(paths, [format!("{v}.headers"), format!("{v}.variants.*.headers"), format!("{v}.variants.*.variants.*.headers")]);
        assert_eq!(secret_texts_in(&value, &schema, None, unmarked), ["s1", "s2", "s3"]);
        redact_value_in(&mut value, &schema, None, unmarked);
        let a = &value["providers"]["p"]["models"]["m"]["variants"]["a"];
        assert_eq!(a["headers!replace"]["A"], REDACTED, "{value}");
        assert_eq!(a["variants.b"]["headers"]["A"], REDACTED, "{value}");
        assert_eq!(a["variants.b"]["variants"]["c"]["headers"], json!({"A": REDACTED, "R": "${env:R}"}), "{value}");
        for (name, at) in [("d0", &value["providers"]["p"]["models"]["m"]), ("d1", a), ("d2", &a["variants.b"])] {
            assert_eq!(at["name"], name, "a plain key stays: {value}");
        }
        assert_eq!(a["variants.b"]["variants"]["c"]["name"], "d3", "a plain key stays: {value}");
    }

    /// A `$ref` naming no definition is a secret whole; a secret pattern or `oneOf` branch is found, a plain one stays.
    #[test]
    fn the_joint_walk_fails_closed_on_an_unresolvable_ref_and_reads_patterns_and_branches() {
        let schema = json!({"$defs": {"ok": {"type": "string"}}, "properties": {
            "missing": {"$ref": "#/$defs/missing"}, "remote": {"$ref": "https://example.com/s"}, "fine": {"$ref": "#/$defs/ok"},
            "env": {"patternProperties": {"^[A-Z_]+$": {"type": "string", "x-secret": true}}},
            "labels": {"patternProperties": {"^[a-z]+$": {"type": "string"}}},
            "auth": {"oneOf": [{"type": "string"}, {"properties": {"token": {"x-secret": true}, "user": {"type": "string"}}}]}
        }});
        let mut value = json!({"missing": {"deep": ["s1"]}, "remote": "s2", "fine": "plain", "env": {"TOKEN": "s3", "REF": "${env:T}"},
            "labels": {"team": "core"}, "auth": {"token": "s4", "user": "me"}});
        let mut paths = Vec::new();
        visit_secrets_in(&mut value, &schema, None, |p| p, &mut |path, node| {
            paths.push(path.to_owned());
            hide(node);
        });
        paths.sort();
        assert_eq!(paths, ["auth.token", "env.*", "env.*", "missing", "remote"]);
        let expected = json!({"missing": {"deep": [REDACTED]}, "remote": REDACTED, "fine": "plain",
            "env": {"TOKEN": REDACTED, "REF": "${env:T}"}, "labels": {"team": "core"}, "auth": {"token": REDACTED, "user": "me"}});
        assert_eq!(value, expected);
        let mut whole = json!({"a": "s1", "b": ["s2", "${env:B}"]});
        redact_value_in(&mut whole, &json!({"$ref": "#/$defs/nowhere"}), None, |p| p);
        assert_eq!(whole, json!({"a": REDACTED, "b": [REDACTED, "${env:B}"]}), "a root that can't be read is all secret");
    }

    /// An overlay pointer naming nothing would pass every profile's secrets by; the root is a secret whole instead.
    #[test]
    fn an_overlay_pointer_naming_nothing_fails_closed_and_redacts_the_root() {
        let (mut value, mut paths) = (json!({"plain": "p1", "deep": ["p2", "${env:R}"]}), Vec::new());
        visit_secrets_in(&mut value, &config_schema(), Some("/nonexistent/overlay"), unmarked, &mut |path, _| paths.push(path.to_owned()));
        assert_eq!(paths, [""]);
        redact_value_in(&mut value, &config_schema(), Some("/nonexistent/overlay"), unmarked);
        assert_eq!(value, json!({"plain": REDACTED, "deep": [REDACTED, "${env:R}"]}));
    }

    /// A dotted key a literal secret property and a nested one both read is one secret, visited and listed once.
    #[test]
    fn a_dotted_key_two_secret_readings_reach_is_visited_once() {
        let schema = json!({"properties": {"a.b": {"type": "string", "x-secret": true},
            "a": {"type": "object", "properties": {"b": {"type": "string", "x-secret": true}}}}});
        let (mut value, mut calls) = (json!({"a.b": "example"}), 0);
        visit_secrets_in(&mut value, &schema, None, |p| p, &mut |_, _| calls += 1);
        assert_eq!(calls, 1);
        assert_eq!(secret_texts_in(&value, &schema, None, |p| p), vec!["example"]);
    }

    /// A secret one reading of a dotted key finds inside one another reading finds is handed over only with the outer
    /// one, whichever reading comes first: `p.headers` as a provider's headers, or as a provider holding headers.
    #[test]
    fn a_secret_inside_one_another_reading_of_a_dotted_key_finds_is_not_handed_over_again() {
        let mut value = json!({"providers": {"p.headers": {"headers": {"X": "example"}}}});
        let mut calls = Vec::new();
        visit_secrets_in(&mut value, &config_schema(), None, unmarked, &mut |path, node| calls.push((path.to_owned(), node.clone())));
        assert_eq!(calls, [("providers.*.headers".to_owned(), json!({"headers": {"X": "example"}}))]);
        assert_eq!(secret_texts_in(&value, &config_schema(), None, unmarked), vec!["example"]);
        let inner_first = json!({"properties": {"a.b": {"x-secret": true}, "a": {"properties": {"b": {"properties": {"c": {"x-secret": true}}}}}}});
        assert_eq!(secret_texts_in(&json!({"a.b": {"c": "x"}}), &inner_first, None, |p| p), vec!["x"]);
    }
}