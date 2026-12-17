//! Strict JSON Schema 2020-12 validator with bounded cost and recursion depth.

use std::cell::{Cell, RefCell};
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::hash::{BuildHasher, Hash, Hasher};
use std::ptr;

use serde_json::{Map, Value};

const DEPTH_MAX: usize = 64;
const COST_MIN: usize = 10_000;
const COST_MAX: usize = 1_000_000;
const COST_PER_PAIR: usize = 4;
const COST_BYTES: usize = 64;

const ANNOTATIONS: &[&str] = &[
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "$comment",
    "$schema",
    "$id",
    "$anchor",
    "format",
];

const TYPES: &[&str] = &[
    "null", "boolean", "object", "array", "number", "integer", "string",
];

/// Why a value fails a schema: where in the value, which keyword, and what it found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invalid {
    /// The JSON pointer of the failing part of the value, `""` for the root.
    pub at: String,
    /// The schema keyword that failed it.
    pub keyword: String,
    /// Human-readable reason.
    pub message: String,
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let at = if self.at.is_empty() { "/" } else { &self.at };
        write!(f, "at {at}: {}: {}", self.keyword, self.message)
    }
}

impl std::error::Error for Invalid {}

/// Check `value` against `schema`, whose `$ref`s resolve against itself.
pub fn validate(schema: &Value, value: &Value) -> Result<(), Invalid> {
    supported(schema)?;
    Check::new(schema, value).run(value)
}

/// Whether `schema` uses only supported keywords, valid argument types, and valid internal `$ref`s.
pub fn supported(schema: &Value) -> Result<(), Invalid> {
    let mut walk = Walk {
        schemas: HashSet::new(),
        refs: Vec::new(),
    };
    walk.schema(schema, &mut String::from("#"))?;
    for (target, at) in &walk.refs {
        if !resolve(schema, target)
            .is_some_and(|resolved| walk.schemas.contains(&ptr::from_ref(resolved)))
        {
            return Err(unsupported(
                at,
                "$ref",
                "its argument isn't a pointer to a subschema of this schema",
            ));
        }
    }
    Ok(())
}

/// Escape `token` as a JSON Pointer token (`~` -> `~0`, `/` -> `~1`).
pub fn escape_pointer(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

/// Normalize a JSON value for JSON Schema equality (whole-number floats become integers).
pub fn comparable_value(value: &Value) -> Value {
    match value.as_f64() {
        Some(n) if value.is_number() && n.fract() == 0.0 => Value::from(n as i64),
        _ => value.clone(),
    }
}

struct Walk<'s> {
    schemas: HashSet<*const Value>,
    refs: Vec<(&'s str, String)>,
}

impl<'s> Walk<'s> {
    fn nested(&mut self, at: &mut String, token: &str, sub: &'s Value) -> Result<(), Invalid> {
        let len = at.len();
        at.push('/');
        at.push_str(&escape_pointer(token));
        let checked = self.schema(sub, at);
        at.truncate(len);
        checked
    }

    fn schema(&mut self, schema: &'s Value, at: &mut String) -> Result<(), Invalid> {
        let map = match schema {
            Value::Bool(_) => {
                self.schemas.insert(ptr::from_ref(schema));
                return Ok(());
            }
            Value::Object(map) => map,
            _ => return Err(unsupported(at, "schema", "a schema is an object or a boolean")),
        };
        self.schemas.insert(ptr::from_ref(schema));
        for (keyword, argument) in map {
            let keyword = keyword.as_str();
            let takes = match keyword {
                keyword if ANNOTATIONS.contains(&keyword) => None,
                "type" => {
                    let names = match argument {
                        Value::Array(names) => names.iter().collect(),
                        name => vec![name],
                    };
                    (names.is_empty()
                        || !names
                            .iter()
                            .all(|name| name.as_str().is_some_and(|name| TYPES.contains(&name))))
                    .then_some("a type name or an array of them")
                }
                "enum" => (!argument.is_array()).then_some("an array"),
                "const" => None,
                "required" => (!argument
                    .as_array()
                    .is_some_and(|names| names.iter().all(Value::is_string)))
                .then_some("an array of names"),
                "uniqueItems" => (!argument.is_boolean()).then_some("a boolean"),
                "minProperties" | "maxProperties" | "minItems" | "maxItems" | "minLength"
                | "maxLength" => count(argument).is_none().then_some("a non-negative integer"),
                "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum" => {
                    (!argument.is_number()).then_some("a number")
                }
                "multipleOf" => {
                    (!argument.as_f64().is_some_and(|m| m > 0.0)).then_some("a number above 0")
                }
                "properties" | "$defs" | "definitions" => match argument.as_object() {
                    Some(subs) => {
                        for (name, sub) in subs {
                            let len = at.len();
                            at.push('/');
                            at.push_str(keyword);
                            self.nested(at, name, sub)?;
                            at.truncate(len);
                        }
                        None
                    }
                    None => Some("an object of schemas"),
                },
                "allOf" | "anyOf" | "oneOf" | "prefixItems" => match argument
                    .as_array()
                    .filter(|subs| keyword == "prefixItems" || !subs.is_empty())
                {
                    Some(subs) => {
                        for (index, sub) in subs.iter().enumerate() {
                            let len = at.len();
                            at.push('/');
                            at.push_str(keyword);
                            self.nested(at, &index.to_string(), sub)?;
                            at.truncate(len);
                        }
                        None
                    }
                    None => Some(if keyword == "prefixItems" {
                        "an array of schemas"
                    } else {
                        "a non-empty array of schemas"
                    }),
                },
                "items" if argument.is_array() => {
                    Some("a schema (the older array form is prefixItems)")
                }
                "additionalProperties" | "propertyNames" | "items" | "not" | "if" | "then"
                | "else" => {
                    self.nested(at, keyword, argument)?;
                    None
                }
                "$ref" => match argument.as_str() {
                    Some(target) => {
                        self.refs.push((target, at.clone()));
                        None
                    }
                    None => Some("a pointer into this schema"),
                },
                other => {
                    return Err(unsupported(
                        at,
                        other,
                        "this validator doesn't support this keyword",
                    ));
                }
            };
            if let Some(takes) = takes {
                return Err(unsupported(
                    at,
                    keyword,
                    &format!("its argument isn't {takes}"),
                ));
            }
        }
        Ok(())
    }
}

struct Check<'s> {
    root: &'s Value,
    budget: usize,
    spent: Cell<usize>,
    stopped: RefCell<Option<Invalid>>,
}

impl<'s> Check<'s> {
    fn new(root: &'s Value, value: &Value) -> Self {
        let budget = COST_PER_PAIR
            .saturating_mul(nodes(root))
            .saturating_mul(nodes(value))
            .clamp(COST_MIN, COST_MAX);
        Check {
            root,
            budget,
            spent: Cell::new(0),
            stopped: RefCell::new(None),
        }
    }

    fn run(&self, value: &Value) -> Result<(), Invalid> {
        let checked = self.value(self.root, value, &mut String::new(), 0);
        match self.stopped.borrow_mut().take() {
            Some(stopped) => Err(stopped),
            None => checked,
        }
    }

    fn spend(&self, cost: usize, depth: usize, at: &str) -> Result<(), Invalid> {
        if let Some(stopped) = &*self.stopped.borrow() {
            return Err(stopped.clone());
        }
        let spent = self.spent.get().saturating_add(cost);
        self.spent.set(spent);
        let why = if spent > self.budget {
            format!(
                "the check costs more than its budget of {}, so it fails closed: a $ref branches back on itself",
                self.budget
            )
        } else if depth > DEPTH_MAX {
            format!(
                "the check goes deeper than {DEPTH_MAX} subschemas, so it fails closed: a $ref loops"
            )
        } else {
            return Ok(());
        };
        self.stop(fail(at, "$ref", why))
    }

    fn charge(&self, keyword: &str, cost: usize, at: &str) -> Result<(), Invalid> {
        if let Some(stopped) = &*self.stopped.borrow() {
            return Err(stopped.clone());
        }
        let spent = self.spent.get().saturating_add(cost);
        self.spent.set(spent);
        if spent <= self.budget {
            return Ok(());
        }
        let why = format!(
            "the check costs more than its budget of {}, so it fails closed: {keyword} does more work on the value than that",
            self.budget
        );
        self.stop(fail(at, keyword, why))
    }

    fn stop(&self, stopped: Invalid) -> Result<(), Invalid> {
        *self.stopped.borrow_mut() = Some(stopped.clone());
        Err(stopped)
    }

    fn same(&self, keyword: &str, a: &Value, b: &Value, at: &str) -> Result<bool, Invalid> {
        self.charge(keyword, 1 + bytes(a).min(bytes(b)) / COST_BYTES, at)?;
        Ok(match (a, b) {
            (Value::Number(x), Value::Number(y)) => {
                match (x.as_i64(), y.as_i64(), x.as_u64(), y.as_u64()) {
                    (Some(x), Some(y), _, _) => x == y,
                    (_, _, Some(x), Some(y)) => x == y,
                    _ => x.as_f64() == y.as_f64(),
                }
            }
            (Value::Array(x), Value::Array(y)) => {
                if x.len() != y.len() {
                    return Ok(false);
                }
                for (x, y) in x.iter().zip(y) {
                    if !self.same(keyword, x, y, at)? {
                        return Ok(false);
                    }
                }
                true
            }
            (Value::Object(x), Value::Object(y)) => {
                if x.len() != y.len() {
                    return Ok(false);
                }
                for (key, x) in x {
                    self.charge(keyword, key.len() / COST_BYTES, at)?;
                    match y.get(key) {
                        Some(y) if self.same(keyword, x, y, at)? => {}
                        _ => return Ok(false),
                    }
                }
                true
            }
            _ => a == b,
        })
    }

    fn digest(&self, state: &RandomState, value: &Value, at: &str) -> Result<u64, Invalid> {
        self.charge("uniqueItems", 1 + bytes(value) / COST_BYTES, at)?;
        let mut hasher = state.build_hasher();
        match value {
            Value::Null => 0u8.hash(&mut hasher),
            Value::Bool(b) => (1u8, b).hash(&mut hasher),
            Value::Number(n) => {
                (2u8, n.as_f64().map(|f| if f == 0.0 { 0 } else { f.to_bits() }))
                    .hash(&mut hasher);
            }
            Value::String(text) => (3u8, text).hash(&mut hasher),
            Value::Array(items) => {
                (4u8, items.len()).hash(&mut hasher);
                for item in items {
                    self.digest(state, item, at)?.hash(&mut hasher);
                }
            }
            Value::Object(map) => {
                let mut entries = 0u64;
                for (key, item) in map {
                    self.charge("uniqueItems", key.len() / COST_BYTES, at)?;
                    entries =
                        entries.wrapping_add(state.hash_one((key, self.digest(state, item, at)?)));
                }
                (5u8, map.len(), entries).hash(&mut hasher);
            }
        }
        Ok(hasher.finish())
    }

    fn value(
        &self,
        schema: &'s Value,
        value: &Value,
        at: &mut String,
        depth: usize,
    ) -> Result<(), Invalid> {
        let cost = schema
            .as_object()
            .map_or(0, |schema| schema.values().map(size).sum());
        self.spend(1 + cost + at.len() / COST_BYTES, depth, at)?;
        let schema = match schema {
            Value::Object(schema) => schema,
            Value::Bool(true) => return Ok(()),
            Value::Bool(false) => {
                return Err(fail(at, "false", "the schema admits no value".to_owned()));
            }
            _ => {
                return Err(fail(
                    at,
                    "schema",
                    "the schema is neither an object nor a boolean, so it fails closed".to_owned(),
                ));
            }
        };
        for (keyword, argument) in schema {
            match keyword.as_str() {
                "type" => kind(argument, value, at)?,
                "enum" => {
                    let mut found = false;
                    for option in argument.as_array().into_iter().flatten() {
                        if self.same("enum", option, value, at)? {
                            found = true;
                            break;
                        }
                    }
                    if !found {
                        return Err(fail(
                            at,
                            "enum",
                            "the value is none of the schema's".to_owned(),
                        ));
                    }
                }
                "const" => {
                    if !self.same("const", argument, value, at)? {
                        return Err(fail(
                            at,
                            "const",
                            "the value isn't the schema's".to_owned(),
                        ));
                    }
                }
                "not" => {
                    if self.value(argument, value, at, depth + 1).is_ok() {
                        return Err(fail(
                            at,
                            "not",
                            "the value matches the schema it must not".to_owned(),
                        ));
                    }
                }
                "if" => {
                    let branch = if self.value(argument, value, at, depth + 1).is_ok() {
                        "then"
                    } else {
                        "else"
                    };
                    if let Some(branch) = schema.get(branch) {
                        self.value(branch, value, at, depth + 1)?;
                    }
                }
                "allOf" | "anyOf" | "oneOf" => {
                    self.combined(keyword, argument, value, at, depth)?
                }
                "$ref" => {
                    if let Some(target) = argument.as_str() {
                        self.charge(keyword, target.len() / COST_BYTES, at)?;
                        if let Some(resolved) = resolve(self.root, target) {
                            self.value(resolved, value, at, depth + 1)?;
                        }
                    }
                }
                keyword => match value {
                    Value::Object(object) => {
                        self.object(keyword, argument, schema, object, at, depth)?
                    }
                    Value::Array(items) => {
                        self.array(keyword, argument, schema, items, at, depth)?
                    }
                    Value::String(text) => {
                        if matches!(keyword, "minLength" | "maxLength") {
                            self.charge(keyword, text.len() / COST_BYTES, at)?;
                        }
                        length(keyword, argument, text, at)?;
                    }
                    Value::Number(_) => number(keyword, argument, value, at)?,
                    _ => {}
                },
            }
        }
        Ok(())
    }

    fn object(
        &self,
        keyword: &str,
        argument: &'s Value,
        schema: &'s Map<String, Value>,
        object: &Map<String, Value>,
        at: &mut String,
        depth: usize,
    ) -> Result<(), Invalid> {
        let named = |name: &str| {
            schema
                .get("properties")
                .and_then(Value::as_object)
                .is_some_and(|properties| properties.contains_key(name))
        };
        match keyword {
            "properties" => {
                for (name, sub) in argument.as_object().into_iter().flatten() {
                    self.charge(keyword, name.len() / COST_BYTES, at)?;
                    if let Some(item) = object.get(name) {
                        self.within(keyword, at, name, |at| self.value(sub, item, at, depth + 1))?;
                    }
                }
            }
            "required" => {
                for name in argument
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    self.charge(keyword, name.len() / COST_BYTES, at)?;
                    if !object.contains_key(name) {
                        return Err(fail(at, "required", format!("{name:?} is missing")));
                    }
                }
            }
            "additionalProperties" => {
                for (name, item) in object {
                    self.charge(keyword, name.len() / COST_BYTES, at)?;
                    if named(name) {
                        continue;
                    }
                    if argument == &Value::Bool(false) {
                        return Err(fail(
                            at,
                            "additionalProperties",
                            format!("{name:?} isn't a property the schema names"),
                        ));
                    }
                    self.within(keyword, at, name, |at| {
                        self.value(argument, item, at, depth + 1)
                    })?;
                }
            }
            "propertyNames" => {
                for name in object.keys() {
                    self.charge(keyword, name.len() / COST_BYTES, at)?;
                    self.value(argument, &Value::String(name.clone()), at, depth + 1)?;
                }
            }
            "minProperties" | "maxProperties" => {
                bounded(keyword, argument, object.len(), "properties", at)?
            }
            _ => {}
        }
        Ok(())
    }

    fn array(
        &self,
        keyword: &str,
        argument: &'s Value,
        schema: &'s Map<String, Value>,
        items: &[Value],
        at: &mut String,
        depth: usize,
    ) -> Result<(), Invalid> {
        match keyword {
            "prefixItems" => {
                for (index, (sub, item)) in
                    argument.as_array().into_iter().flatten().zip(items).enumerate()
                {
                    self.within(keyword, at, &index.to_string(), |at| {
                        self.value(sub, item, at, depth + 1)
                    })?;
                }
            }
            "items" => {
                let skipped = schema
                    .get("prefixItems")
                    .and_then(Value::as_array)
                    .map_or(0, Vec::len);
                for (index, item) in items.iter().enumerate().skip(skipped) {
                    self.within(keyword, at, &index.to_string(), |at| {
                        self.value(argument, item, at, depth + 1)
                    })?;
                }
            }
            "uniqueItems" if argument == &Value::Bool(true) => {
                let state = RandomState::new();
                let mut earlier: HashMap<u64, Vec<&Value>> = HashMap::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    let alike = earlier.entry(self.digest(&state, item, at)?).or_default();
                    for before in alike.iter() {
                        if self.same("uniqueItems", before, item, at)? {
                            return Err(fail(
                                at,
                                "uniqueItems",
                                format!("item {index} repeats an earlier one"),
                            ));
                        }
                    }
                    alike.push(item);
                }
            }
            "minItems" | "maxItems" => bounded(keyword, argument, items.len(), "items", at)?,
            _ => {}
        }
        Ok(())
    }

    fn within(
        &self,
        keyword: &str,
        at: &mut String,
        token: &str,
        check: impl FnOnce(&mut String) -> Result<(), Invalid>,
    ) -> Result<(), Invalid> {
        self.charge(keyword, token.len() / COST_BYTES, at)?;
        let len = at.len();
        at.push('/');
        at.push_str(&escape_pointer(token));
        let checked = check(at);
        at.truncate(len);
        checked
    }

    fn combined(
        &self,
        keyword: &str,
        argument: &'s Value,
        value: &Value,
        at: &mut String,
        depth: usize,
    ) -> Result<(), Invalid> {
        let mut matched = 0;
        for sub in argument.as_array().into_iter().flatten() {
            match self.value(sub, value, at, depth + 1) {
                Ok(()) => matched += 1,
                Err(invalid) if keyword == "allOf" => return Err(invalid),
                Err(_) => {}
            }
        }
        match keyword {
            "anyOf" if matched == 0 => Err(fail(
                at,
                keyword,
                "the value matches none of the schemas".to_owned(),
            )),
            "oneOf" if matched != 1 => Err(fail(
                at,
                keyword,
                format!("the value matches {matched} of the schemas, not exactly one"),
            )),
            _ => Ok(()),
        }
    }
}

fn kind(argument: &Value, value: &Value, at: &str) -> Result<(), Invalid> {
    let names: Vec<&str> = match argument {
        Value::Array(names) => names.iter().filter_map(Value::as_str).collect(),
        name => name.as_str().into_iter().collect(),
    };
    let matches = |name: &&str| match *name {
        "null" => value.is_null(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "number" => value.is_number(),
        "integer" => value
            .as_number()
            .is_some_and(|n| n.is_i64() || n.is_u64() || n.as_f64().is_some_and(|f| f.fract() == 0.0)),
        "string" => value.is_string(),
        _ => false,
    };
    if names.iter().any(matches) {
        return Ok(());
    }
    Err(fail(
        at,
        "type",
        format!("expected {}, got {}", names.join(" or "), type_of(value)),
    ))
}

fn length(keyword: &str, argument: &Value, text: &str, at: &str) -> Result<(), Invalid> {
    match keyword {
        "minLength" | "maxLength" => {
            bounded(keyword, argument, text.chars().count(), "characters", at)
        }
        _ => Ok(()),
    }
}

fn bounded(
    keyword: &str,
    argument: &Value,
    size: usize,
    units: &str,
    at: &str,
) -> Result<(), Invalid> {
    let (Some(bound), size) = (count(argument), size as u64) else {
        return Ok(());
    };
    let holds = if keyword.starts_with("min") {
        size >= bound
    } else {
        size <= bound
    };
    if holds {
        return Ok(());
    }
    Err(fail(
        at,
        keyword,
        format!(
            "{size} {units}, where the schema allows {bound} at {}",
            if keyword.starts_with("min") {
                "least"
            } else {
                "most"
            }
        ),
    ))
}

fn number(keyword: &str, argument: &Value, value: &Value, at: &str) -> Result<(), Invalid> {
    let (Some(bound), Some(number)) = (argument.as_f64(), value.as_f64()) else {
        return Ok(());
    };
    let holds = match keyword {
        "minimum" => number >= bound,
        "maximum" => number <= bound,
        "exclusiveMinimum" => number > bound,
        "exclusiveMaximum" => number < bound,
        "multipleOf" => multiple(argument, value, number / bound),
        _ => true,
    };
    if holds {
        return Ok(());
    }
    Err(fail(
        at,
        keyword,
        format!("{value} is out of the schema's bound {argument}"),
    ))
}

fn multiple(argument: &Value, value: &Value, quotient: f64) -> bool {
    if let (Some(value), Some(argument)) = (value.as_i64(), argument.as_i64()) {
        return value % argument == 0;
    }
    if let (Some(value), Some(argument)) = (value.as_u64(), argument.as_u64()) {
        return value % argument == 0;
    }
    const EXACT: f64 = 9_007_199_254_740_992.0;
    quotient.is_finite()
        && quotient.abs() < EXACT
        && (quotient - quotient.round()).abs() <= quotient.abs().max(1.0) * 4.0 * f64::EPSILON
}

fn resolve<'s>(root: &'s Value, target: &str) -> Option<&'s Value> {
    let pointer = target.strip_prefix('#')?;
    if pointer.is_empty() {
        return Some(root);
    }
    let mut at = root;
    for token in pointer.strip_prefix('/')?.split('/') {
        let token = token.replace("~1", "/").replace("~0", "~");
        at = match at {
            Value::Object(map) => map.get(&token)?,
            Value::Array(items) => items.get(token.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(at)
}

fn fail(at: &str, keyword: &str, message: String) -> Invalid {
    Invalid {
        at: at.to_owned(),
        keyword: keyword.to_owned(),
        message,
    }
}

fn unsupported(at: &str, keyword: &str, why: &str) -> Invalid {
    Invalid {
        at: String::new(),
        keyword: keyword.to_owned(),
        message: format!("the schema at {at} is unsupported, so it fails closed: {why}"),
    }
}

fn nodes(value: &Value) -> usize {
    1 + match value {
        Value::Array(items) => items.iter().map(nodes).sum(),
        Value::Object(map) => map
            .iter()
            .map(|(key, item)| key.len() / COST_BYTES + nodes(item))
            .sum(),
        _ => bytes(value) / COST_BYTES,
    }
}

fn size(argument: &Value) -> usize {
    match argument {
        Value::Array(items) => items.len(),
        Value::Object(map) => map.len(),
        _ => 1,
    }
}

fn count(argument: &Value) -> Option<u64> {
    argument.as_u64().or_else(|| {
        argument
            .as_f64()
            .filter(|f| *f >= 0.0 && f.fract() == 0.0 && *f < u64::MAX as f64)
            .map(|f| f as u64)
    })
}

fn bytes(value: &Value) -> usize {
    value.as_str().map_or(0, str::len)
}

fn type_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(n) if n.is_i64() || n.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_objects_refs_and_bounds() {
        let schema = json!({
            "type": "object",
            "required": ["name", "count"],
            "additionalProperties": false,
            "properties": {
                "name": { "type": "string", "minLength": 1 },
                "count": { "$ref": "#/$defs/pos" }
            },
            "$defs": {
                "pos": { "type": "integer", "minimum": 1 }
            }
        });
        assert!(validate(&schema, &json!({"name": "a", "count": 2})).is_ok());
        assert!(validate(&schema, &json!({"name": "a", "count": 0})).is_err());
        assert!(validate(&schema, &json!({"name": "a", "count": 1, "extra": true})).is_err());
    }

    #[test]
    fn recursive_ref_cycle_fails_closed() {
        let schema = json!({
            "$defs": { "loop": { "anyOf": [{ "$ref": "#/$defs/loop" }] } },
            "$ref": "#/$defs/loop"
        });
        let err = validate(&schema, &json!(1)).unwrap_err();
        assert_eq!(err.keyword, "$ref");
    }
}
