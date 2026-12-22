//! Registered sources that share the real-time Windows system ETW session.

mod file;
mod image;
mod network;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};
use windows_sys::Win32::System::Diagnostics::Etw::{
    EVENT_HEADER_FLAG_CLASSIC_HEADER, EVENT_RECORD,
};
use windows_sys::core::GUID;

use super::{MAX_PREFIX_BYTES, MAX_PREFIXES, Observer, Request};
use crate::etw::equal_guid;

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum EventKind {
    FileOpen,
    ModuleLoad,
    Tcp,
    Udp,
}

pub(super) const ADAPTER: &str = "windows.etw.system_logger";

#[derive(Clone, Copy)]
pub(super) enum PathSelector {
    File,
    Module,
}

impl PathSelector {
    pub(super) fn prefixes(self, request: &Request) -> &[String] {
        match self {
            Self::File => &request.file_path_prefixes,
            Self::Module => &request.module_path_prefixes,
        }
    }

    fn configure(self, request: &mut Request, paths: Vec<String>) {
        match self {
            Self::File => request.file_path_prefixes = paths,
            Self::Module => request.module_path_prefixes = paths,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathOptions {
    path_prefixes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoOptions {}

pub(super) struct Module {
    pub(super) id: &'static str,
    pub(super) kind: EventKind,
    pub(super) event_name: &'static str,
    pub(super) flags: u32,
    provider: GUID,
    opcode: fn(u8) -> bool,
    pub(super) versions: &'static [u8],
    pub(super) path_selector: Option<PathSelector>,
    pub(super) pin_initial_threads: bool,
    pub(super) scope: &'static str,
    pub(super) observe: fn(&mut Observer, &EVENT_RECORD, EventKind),
}

pub(super) static REGISTRY: &[Module] = &[file::OPEN, network::TCP, network::UDP, image::LOAD];

impl Module {
    pub(super) fn configure(
        &self,
        request: &mut Request,
        options: Option<&RawValue>,
    ) -> Result<(), &'static str> {
        let options = options.map_or("{}", RawValue::get);
        if !options.trim_start().starts_with('{') {
            return Err("module options must be a JSON object");
        }
        if let Some(selector) = self.path_selector {
            let paths: PathOptions = serde_json::from_str(options)
                .map_err(|_| "expected module options with path_prefixes")?;
            selector.configure(request, paths.path_prefixes);
        } else {
            let _: NoOptions =
                serde_json::from_str(options).map_err(|_| "module accepts no options")?;
        }
        Ok(())
    }

    pub(super) fn for_event(
        selected: &[&'static Self],
        event: &EVENT_RECORD,
    ) -> Option<&'static Self> {
        let header = &event.EventHeader;
        if u32::from(header.Flags) & EVENT_HEADER_FLAG_CLASSIC_HEADER == 0 {
            return None;
        }
        selected.iter().copied().find(|module| {
            equal_guid(&header.ProviderId, &module.provider)
                && (module.opcode)(header.EventDescriptor.Opcode)
        })
    }

    pub(super) fn contract(&self) -> Value {
        json!({
            "id": self.id,
            "version": 1,
            "legacy_event_kind": self.event_name,
            "adapter": ADAPTER,
            "requires_elevation": true,
            "target": "process_instance",
            "clock": "qpc",
            "configuration": if self.path_selector.is_some() {
                json!({
                    "required": ["path_prefixes"],
                    "path_prefixes": {
                        "kind": "literal_nt_directories",
                        "min_items": 1,
                        "max_items": MAX_PREFIXES,
                        "max_utf8_bytes_per_item": MAX_PREFIX_BYTES,
                    }
                })
            } else {
                json!({"required": []})
            },
            "scope": self.scope,
        })
    }

    pub(super) fn configured(&self, request: &Request) -> Value {
        let options = self.path_selector.map_or_else(
            || json!({}),
            |selector| json!({"path_prefixes": selector.prefixes(request)}),
        );
        json!({"id": self.id, "version": 1, "options": options})
    }
}

impl EventKind {
    pub(super) fn as_str(self) -> &'static str {
        self.module().event_name
    }

    pub(super) fn module(self) -> &'static Module {
        REGISTRY
            .iter()
            .find(|module| module.kind == self)
            .expect("every legacy event kind has one registered module")
    }
}
