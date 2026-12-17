# toshi-json-schema

Pure-Rust, `#![forbid(unsafe_code)]`, `serde_json`-only crate providing:

- **Bounded JSON Schema 2020-12 validation (`validate`)**: fail-closed keyword checking, internal `$ref` resolution, recursion-depth cap (`64`), and proportional cost budget so cyclic or adversarial schemas terminate predictably.
- **4-pass LLM tool-schema compaction (`compact`)**: progressively shrinks oversized JSON Schemas to fit a serialized byte budget while preserving valid JSON Schema structure and required parameter names and types.
- **Schema-aware `x-secret` walking and redaction (`x_secret`)**: walks schemas (including `$defs`/`$ref`, `oneOf`/`anyOf`/`allOf`, `patternProperties`, dotted config keys, and recursive definitions) to extract or redact literal secret values while keeping keys and secret references (`${env:...}`, `${file:...}`, `keychain:`, `vault://`) intact.

## Installation

```toml
[dependencies]
toshi-json-schema = "0.1"
serde_json = "1"
```

## Usage

### 1. Bounded JSON Schema 2020-12 validation

```rust
use serde_json::json;
use toshi_json_schema::validate;

let schema = json!({
    "type": "object",
    "required": ["name", "count"],
    "additionalProperties": false,
    "properties": {
        "name": { "type": "string", "minLength": 1 },
        "count": { "$ref": "#/$defs/positive" }
    },
    "$defs": {
        "positive": { "type": "integer", "minimum": 1 }
    }
});

assert!(validate(&schema, &json!({ "name": "widget", "count": 3 })).is_ok());

let err = validate(&schema, &json!({ "name": "widget", "count": 0 })).unwrap_err();
assert_eq!(err.at, "/count");
assert_eq!(err.keyword, "minimum");
```

### 2. Progressive LLM tool-schema compaction

```rust
use serde_json::json;
use toshi_json_schema::compact::{MAX_SCHEMA_BYTES, compact_schema};

let schema = json!({
    "type": "object",
    "description": "Verbose tool description...",
    "properties": {
        "query": { "type": "string", "description": "Search query" },
        "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
    },
    "required": ["query"]
});

let compacted = compact_schema(schema, MAX_SCHEMA_BYTES);
assert!(serde_json::to_string(&compacted).unwrap().len() <= MAX_SCHEMA_BYTES);
assert_eq!(compacted["required"], json!(["query"]));
```

### 3. Schema-aware `x-secret` redaction

```rust
use serde_json::json;
use toshi_json_schema::x_secret::{REDACTED, is_reference_with, redact_value_in};

let schema = json!({
    "type": "object",
    "properties": {
        "api_key": { "type": "string", "x-secret": true },
        "headers": {
            "type": "object",
            "additionalProperties": { "type": "string", "x-secret": true }
        }
    }
});

let mut config = json!({
    "api_key": "sk-live-secret",
    "headers": {
        "authorization": "${env:API_TOKEN}",
        "x-api-key": "raw-secret"
    }
});

redact_value_in(&mut config, &schema, None, |part| part);
assert_eq!(config["api_key"], REDACTED);
assert_eq!(config["headers"]["authorization"], "${env:API_TOKEN}");
assert_eq!(config["headers"]["x-api-key"], REDACTED);

// Custom secret-reference schemes are also supported:
assert!(is_reference_with("op://vault/item", &["secret:"], &["op://"]));
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
