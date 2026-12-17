//! Pure-Rust bounded JSON Schema 2020-12 validation, LLM tool-schema compaction,
//! and `x-secret` schema-aware redaction.
//!
//! # Examples
//!
//! ## Validate a value against a JSON Schema
//!
//! ```
//! use serde_json::json;
//! use toshi_json_schema::validate;
//!
//! let schema = json!({
//!     "type": "object",
//!     "required": ["name", "count"],
//!     "additionalProperties": false,
//!     "properties": {
//!         "name": { "type": "string", "minLength": 1 },
//!         "count": { "$ref": "#/$defs/positive" }
//!     },
//!     "$defs": {
//!         "positive": { "type": "integer", "minimum": 1 }
//!     }
//! });
//!
//! assert!(validate(&schema, &json!({ "name": "widget", "count": 3 })).is_ok());
//!
//! let err = validate(&schema, &json!({ "name": "widget", "count": 0 })).unwrap_err();
//! assert_eq!(err.at, "/count");
//! assert_eq!(err.keyword, "minimum");
//! ```
//!
//! ## Compact a tool input schema to fit a byte budget
//!
//! ```
//! use serde_json::json;
//! use toshi_json_schema::compact::{MAX_SCHEMA_BYTES, compact_schema};
//!
//! let schema = json!({
//!     "type": "object",
//!     "description": "Verbose tool description...",
//!     "properties": {
//!         "query": { "type": "string", "description": "Search query" },
//!         "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
//!     },
//!     "required": ["query"]
//! });
//!
//! let compacted = compact_schema(schema, MAX_SCHEMA_BYTES);
//! assert!(serde_json::to_string(&compacted).unwrap().len() <= MAX_SCHEMA_BYTES);
//! assert_eq!(compacted["required"], json!(["query"]));
//! ```
//!
//! ## Redact `x-secret` values while keeping secret references
//!
//! ```
//! use serde_json::json;
//! use toshi_json_schema::x_secret::{REDACTED, is_reference_with, redact_value_in};
//!
//! let schema = json!({
//!     "type": "object",
//!     "properties": {
//!         "api_key": { "type": "string", "x-secret": true },
//!         "headers": {
//!             "type": "object",
//!             "additionalProperties": { "type": "string", "x-secret": true }
//!         }
//!     }
//! });
//!
//! let mut config = json!({
//!     "api_key": "sk-live-secret",
//!     "headers": {
//!         "authorization": "${env:API_TOKEN}",
//!         "x-api-key": "raw-secret"
//!     }
//! });
//!
//! redact_value_in(&mut config, &schema, None, |part| part);
//! assert_eq!(config["api_key"], REDACTED);
//! assert_eq!(config["headers"]["authorization"], "${env:API_TOKEN}");
//! assert_eq!(config["headers"]["x-api-key"], REDACTED);
//!
//! assert!(is_reference_with("op://vault/item", &["secret:"], &["op://"]));
//! ```

#![forbid(unsafe_code)]

pub mod compact;
pub mod validate;
pub mod x_secret;

pub use validate::{Invalid, comparable_value, escape_pointer, supported, validate};
