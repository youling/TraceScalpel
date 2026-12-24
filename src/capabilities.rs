//! Discovery must not start a provider, install a service, or open a log.
use crate::{etw::live_survey::target, startup};
use serde_json::{Value, json};

fn modules(permission: &str) -> Vec<Value> {
    target::module_catalog()
        .into_iter()
        .map(|mut m| {
            m["availability"] = json!({"implementation":"built_in","current_token":permission,
            "provider_ready":null,"instance_verified":null,"requires":"elevated_windows_host"});
            m["filters"] = json!(["pid_and_creation_filetime", "half_open_qpc"]);
            if !m["configuration"]["path_prefixes"].is_null() {
                m["filters"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!("path_prefixes"));
            }
            m["lifecycle"] = json!(["start", "mark", "pause", "resume", "stop"]);
            m["outside_scope"] = json!(["application_content", "input", "unselected_instances"]);
            m
        })
        .collect()
}
pub(crate) fn annotate(plan: &mut Value) {
    let permission = plan["capture_permission"].as_str().unwrap_or("unknown");
    let mut sensors = modules(permission);
    sensors.retain(|m| {
        plan["modules"]
            .as_array()
            .is_some_and(|v| v.iter().any(|p| p["id"] == m["id"]))
    });
    plan["sensors"] = json!(sensors);
}
pub(crate) fn contract() -> Value {
    let token = match startup::token_elevated() {
        Ok(true) => "elevated",
        Ok(false) => "needs_elevation",
        Err(_) => "unknown",
    };
    json!({
       "schema":"trace_scalpel.observation_contract.v1",
       "sensors":modules(token),
       "budgets":{"max_segments":crate::observation::MAX_SEGMENTS,"max_seconds_per_segment":60,"per_segment":target::buffering_catalog(),"max_page_rows":128},
       "service":{"name":"TraceScalpelOneShot","optional":true,"transport":"local_scm","installed":null,"authorized":null,"profile":"admin_fixed_once","auto_start":false},
       "receipts":{"method":"camera.observation_receipt","schema":"trace_scalpel.observation_receipt.v1",
         "ids":["capture_id","timeline_id","source_seal_id"],"coverage":["complete","partial","unknown"]},
       "clock":{"method":"camera.align_clocks","modes":["native","calibrated","estimated","unattested"],"max_samples":128},
       "event_log":{"access":"per_channel","preflight":"camera.probe_event_log","lifecycle":["query","recheck"],"ready":null,"clock":"utc"},
       "saved_sources":{"access":"evidence_directory","requires_elevation":false,"lifecycle":["seal","verify","query"],"clock":"source_clock"}
    })
}
