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
