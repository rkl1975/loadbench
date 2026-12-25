use super::*;

#[test]
fn metrics_ack_and_transient_rpc_errors_are_recoverable_while_auth_and_invalid_are_fatal() {
    assert!(is_recoverable_session_error(&ClusterError::MetricsAck(
        "timed out waiting for final MetricsAck".to_string()
    )));
    assert!(is_recoverable_session_error(&ClusterError::RpcStatus(
        Box::new(tonic::Status::unavailable("coordinator restarting"))
    )));
    assert!(is_recoverable_session_error(&ClusterError::RpcStatus(
        Box::new(tonic::Status::deadline_exceeded("ack deadline"))
    )));

    assert!(!is_recoverable_session_error(&ClusterError::RpcStatus(
        Box::new(tonic::Status::permission_denied("bad cert"))
    )));
    assert!(!is_recoverable_session_error(&ClusterError::RpcStatus(
        Box::new(tonic::Status::unauthenticated("missing token"))
    )));
    assert!(!is_recoverable_session_error(&ClusterError::RpcStatus(
        Box::new(tonic::Status::invalid_argument("bad delta"))
    )));
}
