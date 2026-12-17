//! 4-pass progressive JSON Schema compaction keeping tool input schemas within a byte budget
//! while preserving valid JSON Schema structure and required parameter names and types.

use serde_json::{Map, Value, json};

/// Default serialized JSON byte ceiling for compacted tool schemas (5 KiB).
pub const MAX_SCHEMA_BYTES: usize = 5_120;

/// Metadata keys stripped in Pass 1 (only at schema-object level, never inside property name maps).
const PASS1_STRIP_KEYS: &[&str] = &[
    "description",
    "title",
    "examples",
    "example",
    "default",
    "$comment",
    "$id",
    "$schema",
    "deprecated",
    "readOnly",
    "writeOnly",
    "externalDocs",
];

/// Non-structural validation keywords stripped in Pass 2.
const PASS2_STRIP_KEYS: &[&str] = &[
    "format",
    "pattern",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minProperties",
    "maxProperties",
    "contentMediaType",
    "contentEncoding",
    "propertyNames",
];

/// Maximum enum entries kept when Pass 4 compacts oversized enums.
const PASS4_MAX_ENUM: usize = 8;

/// Progressively compacts `schema` in up to 4 passes until its JSON encoding is at most
/// `max_bytes` bytes. Schemas already within `max_bytes` are returned unchanged.
pub fn compact_schema(schema: Value, max_bytes: usize) -> Value {
    if json_len(&schema) <= max_bytes {
        return schema;
    }
    let mut current = schema;

    // Pass 1: strip verbose documentation/example metadata.
    pass1_strip_docs(&mut current);
    if json_len(&current) <= max_bytes {
        return current;
    }

    // Pass 2: resolve $ref stubs, drop $defs/definitions, and strip non-structural constraints.
    let defs = collect_defs(&current);
    pass2_drop_defs_and_constraints(&mut current, &defs);
    if json_len(&current) <= max_bytes {
        return current;
    }

    // Pass 3: collapse nested sub-schemas at depth >= 3 to minimal valid type stubs.
    pass3_collapse_depth(&mut current, 0);
    if json_len(&current) <= max_bytes {
        return current;
    }

    // Pass 4: simplify combinators (anyOf/oneOf/allOf), cap oversized enums, and drop optional
    // properties if still over budget while keeping required parameter names and types intact.
    pass4_prune_combinators(&mut current);
    if json_len(&current) <= max_bytes {
        return current;
    }

    pass4_trim_optional_properties(&mut current, max_bytes);
    current
}

fn json_len(value: &Value) -> usize {
    serde_json::to_string(value).map_or(usize::MAX, |s| s.len())
}

fn pass1_strip_docs(node: &mut Value) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    for key in PASS1_STRIP_KEYS {
        obj.remove(*key);
    }
    recurse_schema_children(obj, pass1_strip_docs);
}

fn collect_defs(root: &Value) -> Map<String, Value> {
    let mut defs = Map::new();
    if let Some(obj) = root.as_object() {
        for key in ["$defs", "definitions"] {
            if let Some(map) = obj.get(key).and_then(Value::as_object) {
                for (name, def) in map {
                    defs.entry(name.clone()).or_insert_with(|| def.clone());
                }
            }
        }
    }
    defs
}

fn resolve_ref_stub(reference: &str, defs: &Map<String, Value>) -> Value {
    let target = reference
        .strip_prefix("#/$defs/")
        .or_else(|| reference.strip_prefix("#/definitions/"));
    if let Some(name) = target
        && let Some(def) = defs.get(name)
    {
        return minimal_stub(def);
    }
    json!({ "type": "object" })
}

fn pass2_drop_defs_and_constraints(node: &mut Value, defs: &Map<String, Value>) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    if let Some(reference) = obj.get("$ref").and_then(Value::as_str).map(str::to_owned) {
        *node = resolve_ref_stub(&reference, defs);
        return;
    }
    obj.remove("$defs");
    obj.remove("definitions");
    for key in PASS2_STRIP_KEYS {
        obj.remove(*key);
    }
    if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
        for prop in props.values_mut() {
            pass2_drop_defs_and_constraints(prop, defs);
        }
    }
    if let Some(items) = obj.get_mut("items") {
        match items {
            Value::Array(arr) => {
                for item in arr {
                    pass2_drop_defs_and_constraints(item, defs);
                }
            }
            other => pass2_drop_defs_and_constraints(other, defs),
        }
    }
    if let Some(additional) = obj.get_mut("additionalProperties")
        && additional.is_object()
    {
        pass2_drop_defs_and_constraints(additional, defs);
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(arr) = obj.get_mut(key).and_then(Value::as_array_mut) {
            for branch in arr {
                pass2_drop_defs_and_constraints(branch, defs);
            }
        }
    }
}

fn minimal_stub(schema: &Value) -> Value {
    let Some(obj) = schema.as_object() else {
        return json!({});
    };
    if let Some(ty) = obj.get("type") {
        let mut out = Map::new();
        out.insert("type".to_string(), ty.clone());
        if let Some(Value::Array(vals)) = obj.get("enum")
            && !vals.is_empty()
            && vals.len() <= PASS4_MAX_ENUM
        {
            out.insert("enum".to_string(), Value::Array(vals.clone()));
        }
        return Value::Object(out);
    }
    if obj.contains_key("properties") {
        return json!({ "type": "object" });
    }
    if obj.contains_key("items") {
        return json!({ "type": "array" });
    }
    json!({})
}

fn pass3_collapse_depth(node: &mut Value, depth: usize) {
    if depth >= 3 {
        *node = minimal_stub(node);
        return;
    }
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
        for prop in props.values_mut() {
            pass3_collapse_depth(prop, depth + 1);
        }
    }
    if let Some(items) = obj.get_mut("items") {
        match items {
            Value::Array(arr) => {
                for item in arr {
                    pass3_collapse_depth(item, depth + 1);
                }
            }
            other => pass3_collapse_depth(other, depth + 1),
        }
    }
    if let Some(additional) = obj.get_mut("additionalProperties")
        && additional.is_object()
    {
        pass3_collapse_depth(additional, depth + 1);
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(arr) = obj.get_mut(key).and_then(Value::as_array_mut) {
            for branch in arr {
                pass3_collapse_depth(branch, depth + 1);
            }
        }
    }
}

fn pass4_prune_combinators(node: &mut Value) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    if let Some(Value::Array(vals)) = obj.get_mut("enum")
        && vals.len() > PASS4_MAX_ENUM
    {
        vals.truncate(PASS4_MAX_ENUM);
    }
    for key in ["anyOf", "oneOf"] {
        if let Some(Value::Array(branches)) = obj.remove(key) {
            let chosen = branches
                .into_iter()
                .find(|b| b.get("type").and_then(Value::as_str) != Some("null"))
                .unwrap_or_else(|| json!({}));
            let stub = minimal_stub(&chosen);
            if let Some(stub_obj) = stub.as_object() {
                for (k, v) in stub_obj {
                    obj.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }
        }
    }
    if let Some(Value::Array(branches)) = obj.remove("allOf") {
        let mut merged_props = Map::new();
        let mut merged_req = Vec::new();
        for branch in branches {
            if let Some(b_obj) = branch.as_object() {
                if let Some(ty) = b_obj.get("type") {
                    obj.entry("type".to_string()).or_insert_with(|| ty.clone());
                }
                if let Some(props) = b_obj.get("properties").and_then(Value::as_object) {
                    for (k, v) in props {
                        merged_props
                            .entry(k.clone())
                            .or_insert_with(|| minimal_stub(v));
                    }
                }
                if let Some(req) = b_obj.get("required").and_then(Value::as_array) {
                    for r in req {
                        if let Some(s) = r.as_str()
                            && !merged_req
                                .iter()
                                .any(|existing: &Value| existing.as_str() == Some(s))
                        {
                            merged_req.push(Value::String(s.to_string()));
                        }
                    }
                }
            }
        }
        if !merged_props.is_empty() {
            let entry = obj
                .entry("properties".to_string())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Some(props) = entry.as_object_mut() {
                for (k, v) in merged_props {
                    props.entry(k).or_insert(v);
                }
            }
        }
        if !merged_req.is_empty() {
            let entry = obj
                .entry("required".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(req) = entry.as_array_mut() {
                for r in merged_req {
                    if !req.contains(&r) {
                        req.push(r);
                    }
                }
            }
        }
    }
    recurse_schema_children(obj, pass4_prune_combinators);
}

fn pass4_trim_optional_properties(node: &mut Value, max_bytes: usize) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    let required: Vec<String> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    // First, replace every top-level property schema with its minimal stub.
    if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
        for val in props.values_mut() {
            *val = minimal_stub(val);
        }
    }
    if json_len(node) <= max_bytes {
        return;
    }

    // Still over budget: drop optional properties while keeping all required properties intact,
    // and relax additionalProperties so omitted optional fields remain valid at call time.
    let mut dropped_any = false;
    if let Some(obj) = node.as_object_mut()
        && let Some(props) = obj.get("properties").and_then(Value::as_object)
    {
        let optional_keys: Vec<String> = props
            .keys()
            .filter(|k| !required.contains(*k))
            .cloned()
            .collect();
        for key in optional_keys.into_iter().rev() {
            if json_len(node) <= max_bytes {
                break;
            }
            if let Some(props) = node
                .as_object_mut()
                .and_then(|o| o.get_mut("properties"))
                .and_then(Value::as_object_mut)
            {
                props.remove(&key);
                dropped_any = true;
            }
        }
    }
    if dropped_any
        && let Some(obj) = node.as_object_mut()
        && obj.get("additionalProperties") == Some(&Value::Bool(false))
    {
        obj.insert("additionalProperties".to_string(), Value::Bool(true));
    }
}

fn recurse_schema_children(obj: &mut Map<String, Value>, f: fn(&mut Value)) {
    for map_key in ["properties", "$defs", "definitions"] {
        if let Some(map) = obj.get_mut(map_key).and_then(Value::as_object_mut) {
            for child in map.values_mut() {
                f(child);
            }
        }
    }
    if let Some(items) = obj.get_mut("items") {
        match items {
            Value::Array(arr) => {
                for item in arr {
                    f(item);
                }
            }
            other => f(other),
        }
    }
    if let Some(additional) = obj.get_mut("additionalProperties")
        && additional.is_object()
    {
        f(additional);
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(arr) = obj.get_mut(key).and_then(Value::as_array_mut) {
            for branch in arr {
                f(branch);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_oversized_schema_preserving_required_fields() {
        let mut props = Map::new();
        props.insert(
            "req".into(),
            json!({ "type": "string", "description": "x".repeat(4000) }),
        );
        for i in 0..40 {
            props.insert(
                format!("opt_{i}"),
                json!({ "type": "string", "description": "y".repeat(200) }),
            );
        }
        let schema = json!({
            "type": "object",
            "properties": props,
            "required": ["req"],
            "additionalProperties": false,
        });
        let compacted = compact_schema(schema, 512);
        assert!(serde_json::to_string(&compacted).unwrap().len() <= 512);
        assert!(compacted["properties"].get("req").is_some());
        assert_eq!(compacted["required"], json!(["req"]));
    }
}
