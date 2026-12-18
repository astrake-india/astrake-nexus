use serde_json::{Map, Value};
use std::collections::BTreeMap;

/// Recursively sorts all object keys lexicographically so JSON serialization
/// matches `@astrake/licensing::canonicalizeJson` byte-for-byte.
pub fn canonical_sort_value(value: &Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.iter().map(canonical_sort_value).collect()),
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonical_sort_value(v));
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub fn canonicalize_json(value: &Value) -> Result<String, String> {
    let sorted = canonical_sort_value(value);
    serde_json::to_string(&sorted).map_err(|e| format!("Failed canonicalizing JSON: {e}"))
}
