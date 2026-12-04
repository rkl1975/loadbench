//! Fuzz the MCP sandbox boundary (M10 #161).
//!
//! * `WorkspaceJail` path validation / `cap-std` opening against a scratch workspace created
//!   once per process under the OS temp dir (stale dirs of dead fuzz processes are swept
//!   then). The workspace contains an in-jail symlink, a relative symlink escaping the jail
//!   and an absolute symlink escaping the jail; any path the jail accepts must resolve inside
//!   the workspace root and must never read the outside file.
//! * `escape_untrusted_fence` / `frame_untrusted_response_body`: a payload can never close the
//!   untrusted fence early.
//! * `McpSandbox::validate_spec_yaml` with an allowlisted fake env (never the process env).
#![no_main]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use loadbench_mcp::sandbox::{
    McpSandbox, McpSandboxConfig, SandboxEnv, WorkspaceJail, escape_untrusted_fence,
    frame_untrusted_response_body,
};

const OUTSIDE_MARKER: &[u8] = b"OUTSIDE-THE-JAIL-fuzz-marker";
const FENCE_TAG: &[u8] = b"untrusted_response_body";

struct Fixture {
    root: PathBuf,
    canonical_root: PathBuf,
    jail: WorkspaceJail,
    sandbox: McpSandbox,
}

#[path = "common/scratch.rs"]
mod scratch;

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let base = scratch::scratch_dir("loadbench-fuzz-mcp-");
        let root = base.join("workspace");
        let outside = base.join("outside");
        std::fs::create_dir_all(root.join("data/nested")).expect("workspace dirs");
        std::fs::create_dir_all(&outside).expect("outside dir");
        std::fs::write(outside.join("secret.txt"), OUTSIDE_MARKER).expect("outside file");
        std::fs::write(root.join("data/users.csv"), b"user,password\nalice,dummy\n").expect("csv");
        std::fs::write(root.join("data/nested/hook.wat"), b"(module)").expect("wat");
        std::fs::write(
            root.join("spec.yaml"),
            b"version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\n",
        )
        .expect("spec");
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let _ = symlink("data/users.csv", root.join("link_inside"));
            let _ = symlink("../outside/secret.txt", root.join("link_escape"));
            let _ = symlink(outside.join("secret.txt"), root.join("link_absolute"));
            let _ = symlink("../outside", root.join("dir_escape"));
        }
        let canonical_root = root.canonicalize().expect("canonical root");
        let jail = WorkspaceJail::open(&root).expect("open jail");
        let config = McpSandboxConfig {
            workspace_root: root.clone(),
            ..McpSandboxConfig::default()
        };
        let allow: BTreeSet<String> = ["TARGET_URL".to_string()].into_iter().collect();
        let vars = BTreeMap::from([(
            "TARGET_URL".to_string(),
            "https://staging.example.com".to_string(),
        )]);
        let sandbox =
            McpSandbox::with_env(config, SandboxEnv::from_map(allow, vars)).expect("sandbox");
        Fixture {
            root,
            canonical_root,
            jail,
            sandbox,
        }
    })
}

/// Count `</` + optional ASCII whitespace + fence tag (ASCII case-insensitive) occurrences.
fn count_closing_fences(text: &[u8]) -> usize {
    let mut count = 0;
    let mut i = 0;
    while i + 1 < text.len() {
        if text[i] == b'<' && text[i + 1] == b'/' {
            let mut j = i + 2;
            while j < text.len() && text[j].is_ascii_whitespace() {
                j += 1;
            }
            if text.len() - j >= FENCE_TAG.len()
                && text[j..j + FENCE_TAG.len()].eq_ignore_ascii_case(FENCE_TAG)
            {
                count += 1;
                i = j + FENCE_TAG.len();
                continue;
            }
        }
        i += 1;
    }
    count
}

fn assert_inside_root(fx: &Fixture, raw_path: &str) {
    let resolved = fx.root.join(raw_path.trim());
    if let Ok(canonical) = resolved.canonicalize() {
        assert!(
            canonical.starts_with(&fx.canonical_root),
            "jail accepted {raw_path:?} resolving outside the workspace: {}",
            canonical.display()
        );
    }
}

struct Input<'a> {
    path: &'a str,
    allow_object_store: bool,
    body: &'a str,
    status: Option<u16>,
    url: &'a str,
    spec: &'a str,
    allow_unresolved_env: bool,
}

// Input layout: `[flags u8][status u16 BE]` then NUL-separated UTF-8 (lossy) fields
// `path \0 body \0 url \0 spec`. `flags` bit0 = `allow_object_store`, bit1 =
// `allow_unresolved_env`, bit2 = status present.
fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let flags = data[0];
    let status = (flags & 0x04 != 0).then(|| u16::from_be_bytes([data[1], data[2]]));
    let mut fields = data[3..]
        .splitn(4, |b| *b == 0)
        .map(String::from_utf8_lossy);
    let path = fields.next().unwrap_or_default();
    let body = fields.next().unwrap_or_default();
    let url = fields.next().unwrap_or_default();
    let spec = fields.next().unwrap_or_default();
    let input = Input {
        path: &path,
        allow_object_store: flags & 0x01 != 0,
        body: &body,
        status,
        url: &url,
        spec: &spec,
        allow_unresolved_env: flags & 0x02 != 0,
    };
    let fx = fixture();

    // Workspace jail.
    if fx
        .jail
        .validate_readable(input.path, input.allow_object_store)
        .is_ok()
    {
        assert_inside_root(fx, input.path);
    }
    if let Ok(bytes) = fx
        .jail
        .read_bytes_capped(input.path, input.allow_object_store, 4096)
    {
        assert!(
            !bytes
                .windows(OUTSIDE_MARKER.len())
                .any(|w| w == OUTSIDE_MARKER),
            "jail read the outside file via {:?}",
            input.path
        );
    }
    if fx
        .jail
        .validate_dir_readable(input.path, input.allow_object_store)
        .is_ok()
    {
        assert_inside_root(fx, input.path);
    }
    if fx.sandbox.validate_importer_path(input.path).is_ok() {
        assert_inside_root(fx, input.path);
    }
    if fx.sandbox.jail_replay_source(input.path).is_ok() {
        assert_inside_root(fx, input.path);
    }
    assert!(Path::new(&fx.root).is_dir());

    // Untrusted-fence escaping.
    let escaped = escape_untrusted_fence(input.body);
    assert_eq!(
        count_closing_fences(escaped.as_bytes()),
        0,
        "escaped body still closes the fence"
    );
    let framed = frame_untrusted_response_body(input.body, input.status, input.url);
    assert_eq!(
        count_closing_fences(framed.framed_text.as_bytes()),
        1,
        "framed body must contain exactly one closing fence"
    );

    // Sandbox spec validation (fake allowlisted env only).
    let _ = fx
        .sandbox
        .validate_spec_yaml(input.spec, input.allow_unresolved_env);
});
