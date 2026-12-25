use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rhai::{Dynamic, Engine, Map};

use crate::common::{BranchAction, HookRequest, HookResponse};

#[derive(Debug, Clone)]
pub(super) struct RequestState {
    pub(super) request: HookRequest,
    pub(super) branch: BranchAction,
}

#[derive(Debug, Clone)]
pub(super) struct RequestHandle(pub(super) Arc<Mutex<RequestState>>);

#[derive(Debug, Clone)]
pub(super) struct ResponseState {
    pub(super) response: HookResponse,
    pub(super) branch: BranchAction,
}

#[derive(Debug, Clone)]
pub(super) struct ResponseHandle(pub(super) Arc<Mutex<ResponseState>>);

impl RequestHandle {
    fn get_method(&mut self) -> String {
        self.0.lock().expect("request lock").request.method.clone()
    }

    fn set_method(&mut self, method: String) {
        self.0.lock().expect("request lock").request.method = method;
    }

    fn get_path(&mut self) -> String {
        self.0.lock().expect("request lock").request.path.clone()
    }

    fn set_path(&mut self, path: String) {
        self.0.lock().expect("request lock").request.path = path;
    }

    fn get_body(&mut self) -> String {
        self.0.lock().expect("request lock").request.body.clone()
    }

    fn set_body(&mut self, body: String) {
        self.0.lock().expect("request lock").request.body = body;
    }

    fn get_headers(&mut self) -> Map {
        let guard = self.0.lock().expect("request lock");
        headers_to_rhai_map(&guard.request.headers)
    }

    fn get_vars(&mut self) -> Map {
        let guard = self.0.lock().expect("request lock");
        btree_to_rhai_map(&guard.request.vars)
    }

    fn header(&mut self, name: &str) -> String {
        let guard = self.0.lock().expect("request lock");
        guard
            .request
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn set_header(&mut self, name: &str, value: &str) {
        let mut guard = self.0.lock().expect("request lock");
        guard
            .request
            .headers
            .retain(|k, _| !k.eq_ignore_ascii_case(name));
        guard
            .request
            .headers
            .insert(name.to_string(), value.to_string());
    }

    fn remove_header(&mut self, name: &str) {
        self.0
            .lock()
            .expect("request lock")
            .request
            .headers
            .retain(|k, _| !k.eq_ignore_ascii_case(name));
    }

    fn var(&mut self, name: &str) -> String {
        let guard = self.0.lock().expect("request lock");
        guard.request.vars.get(name).cloned().unwrap_or_default()
    }

    fn set_var(&mut self, name: &str, value: &str) {
        self.0
            .lock()
            .expect("request lock")
            .request
            .vars
            .insert(name.to_string(), value.to_string());
    }

    fn skip(&mut self) {
        self.0.lock().expect("request lock").branch = BranchAction::SkipStep;
    }

    fn jump_to(&mut self, step: &str) {
        self.0.lock().expect("request lock").branch = BranchAction::JumpToStep(step.to_string());
    }

    fn abort(&mut self, reason: &str) {
        self.0.lock().expect("request lock").branch =
            BranchAction::AbortIteration(reason.to_string());
    }
}

impl ResponseHandle {
    fn get_status(&mut self) -> i64 {
        i64::from(self.0.lock().expect("response lock").response.status)
    }

    fn get_body(&mut self) -> String {
        self.0.lock().expect("response lock").response.body.clone()
    }

    fn get_headers(&mut self) -> Map {
        let guard = self.0.lock().expect("response lock");
        headers_to_rhai_map(&guard.response.headers)
    }

    fn get_vars(&mut self) -> Map {
        let guard = self.0.lock().expect("response lock");
        btree_to_rhai_map(&guard.response.vars)
    }

    fn header(&mut self, name: &str) -> String {
        let guard = self.0.lock().expect("response lock");
        guard
            .response
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn var(&mut self, name: &str) -> String {
        let guard = self.0.lock().expect("response lock");
        guard.response.vars.get(name).cloned().unwrap_or_default()
    }

    fn set_var(&mut self, name: &str, value: &str) {
        self.0
            .lock()
            .expect("response lock")
            .response
            .vars
            .insert(name.to_string(), value.to_string());
    }

    fn skip(&mut self) {
        self.0.lock().expect("response lock").branch = BranchAction::SkipStep;
    }

    fn jump_to(&mut self, step: &str) {
        self.0.lock().expect("response lock").branch = BranchAction::JumpToStep(step.to_string());
    }

    fn abort(&mut self, reason: &str) {
        self.0.lock().expect("response lock").branch =
            BranchAction::AbortIteration(reason.to_string());
    }
}

fn btree_to_rhai_map(map: &BTreeMap<String, String>) -> Map {
    let mut out = Map::new();
    for (k, v) in map {
        out.insert(k.clone().into(), Dynamic::from(v.clone()));
    }
    out
}

fn headers_to_rhai_map(map: &BTreeMap<String, String>) -> Map {
    let mut out = Map::new();
    for (k, v) in map {
        out.insert(k.to_ascii_lowercase().into(), Dynamic::from(v.clone()));
    }
    out
}

pub(super) fn register_handles(engine: &mut Engine) {
    // Register RequestHandle API.
    engine
        .register_type_with_name::<RequestHandle>("Request")
        .register_get_set(
            "method",
            RequestHandle::get_method,
            RequestHandle::set_method,
        )
        .register_get_set("path", RequestHandle::get_path, RequestHandle::set_path)
        .register_get_set("body", RequestHandle::get_body, RequestHandle::set_body)
        .register_get("headers", RequestHandle::get_headers)
        .register_get("vars", RequestHandle::get_vars)
        .register_fn("header", RequestHandle::header)
        .register_fn("set_header", RequestHandle::set_header)
        .register_fn("remove_header", RequestHandle::remove_header)
        .register_fn("get_var", RequestHandle::var)
        .register_fn("set_var", RequestHandle::set_var)
        .register_fn("skip", RequestHandle::skip)
        .register_fn("jump_to", RequestHandle::jump_to)
        .register_fn("abort", RequestHandle::abort);

    // Register ResponseHandle API.
    engine
        .register_type_with_name::<ResponseHandle>("Response")
        .register_get("status", ResponseHandle::get_status)
        .register_get("body", ResponseHandle::get_body)
        .register_get("headers", ResponseHandle::get_headers)
        .register_get("vars", ResponseHandle::get_vars)
        .register_fn("header", ResponseHandle::header)
        .register_fn("get_var", ResponseHandle::var)
        .register_fn("set_var", ResponseHandle::set_var)
        .register_fn("skip", ResponseHandle::skip)
        .register_fn("jump_to", ResponseHandle::jump_to)
        .register_fn("abort", ResponseHandle::abort);
}
