//! Pod Security Standards `restricted` hardening for every reconciled pod.

use k8s_openapi::api::core::v1::{
    Capabilities, PodSecurityContext, PodSpec, SeccompProfile, SecurityContext,
};

/// Non-root UID/GID used by the distroless loadbench image.
pub const NON_ROOT_ID: i64 = 65532;

fn runtime_default_seccomp() -> SeccompProfile {
    SeccompProfile {
        type_: "RuntimeDefault".to_string(),
        localhost_profile: None,
    }
}

/// Pod-level PSS `restricted` security context.
#[must_use]
pub fn restricted_pod_security_context() -> PodSecurityContext {
    PodSecurityContext {
        run_as_non_root: Some(true),
        run_as_user: Some(NON_ROOT_ID),
        run_as_group: Some(NON_ROOT_ID),
        fs_group: Some(NON_ROOT_ID),
        seccomp_profile: Some(runtime_default_seccomp()),
        ..Default::default()
    }
}

/// Container-level PSS `restricted` security context.
#[must_use]
pub fn restricted_container_security_context() -> SecurityContext {
    SecurityContext {
        allow_privilege_escalation: Some(false),
        privileged: Some(false),
        read_only_root_filesystem: Some(true),
        run_as_non_root: Some(true),
        run_as_user: Some(NON_ROOT_ID),
        run_as_group: Some(NON_ROOT_ID),
        capabilities: Some(Capabilities {
            drop: Some(vec!["ALL".to_string()]),
            add: None,
        }),
        seccomp_profile: Some(runtime_default_seccomp()),
        ..Default::default()
    }
}

/// Apply `automountServiceAccountToken: false` plus pod- and per-container restricted
/// security contexts (including init containers).
pub fn harden_pod_spec(spec: &mut PodSpec) {
    spec.automount_service_account_token = Some(false);
    spec.security_context = Some(restricted_pod_security_context());
    for c in &mut spec.containers {
        c.security_context = Some(restricted_container_security_context());
    }
    if let Some(init) = spec.init_containers.as_mut() {
        for c in init {
            c.security_context = Some(restricted_container_security_context());
        }
    }
}

#[cfg(test)]
mod tests {
    use k8s_openapi::api::core::v1::Container;

    use super::*;

    #[test]
    fn harden_sets_restricted_contexts() {
        let mut spec = PodSpec {
            containers: vec![Container {
                name: "c".to_string(),
                ..Default::default()
            }],
            init_containers: Some(vec![Container {
                name: "i".to_string(),
                ..Default::default()
            }]),
            ..Default::default()
        };
        harden_pod_spec(&mut spec);
        assert_eq!(spec.automount_service_account_token, Some(false));
        assert_eq!(
            spec.security_context.as_ref().unwrap().run_as_non_root,
            Some(true)
        );
        for c in spec
            .containers
            .iter()
            .chain(spec.init_containers.as_ref().unwrap())
        {
            let sc = c.security_context.as_ref().unwrap();
            assert_eq!(sc.allow_privilege_escalation, Some(false));
            assert_eq!(
                sc.capabilities.as_ref().unwrap().drop.as_deref(),
                Some(&["ALL".to_string()][..])
            );
            assert_eq!(sc.seccomp_profile.as_ref().unwrap().type_, "RuntimeDefault");
        }
    }
}
