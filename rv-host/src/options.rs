use serde_json::Value;

pub fn text<'a>(o: &'a Value, k: &str) -> &'a str {
    o.get(k).and_then(Value::as_str).unwrap_or_default()
}

pub fn flag(o: &Value, k: &str) -> bool {
    o.get(k).and_then(Value::as_bool).unwrap_or(false)
}

pub fn texts(o: &Value, k: &str) -> Vec<String> {
    o.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default()
}

pub fn server_dns(o: &Value) -> Result<(), String> {
    rv_net::bootstrap::configure(o.get("serverDns").and_then(Value::as_str).unwrap_or("auto")).map_err(|e| e.to_string())
}
