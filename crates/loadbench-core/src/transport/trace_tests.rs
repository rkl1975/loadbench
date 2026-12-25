use super::*;

#[test]
fn generates_valid_w3c_traceparent_and_x_request_id() {
    let mut headers = HeaderMap::new();
    let ctx = inject_trace_headers(&mut headers);

    assert!(is_valid_traceparent(&ctx.traceparent));
    assert!(ctx.traceparent.starts_with("00-"));
    assert!(ctx.traceparent.ends_with("-01"));
    assert_eq!(ctx.traceparent.len(), 55);
    assert!(Uuid::parse_str(&ctx.request_id).is_ok());

    assert_eq!(
        headers.get(&TRACEPARENT_HEADER).unwrap().to_str().unwrap(),
        ctx.traceparent
    );
    assert_eq!(
        headers.get(&X_REQUEST_ID_HEADER).unwrap().to_str().unwrap(),
        ctx.request_id
    );
}

#[test]
fn preserves_existing_trace_headers_when_present() {
    let mut headers = HeaderMap::new();
    let custom_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    headers.insert(
        TRACEPARENT_HEADER.clone(),
        HeaderValue::from_static(custom_tp),
    );
    headers.insert(
        X_REQUEST_ID_HEADER.clone(),
        HeaderValue::from_static("req-custom-123"),
    );

    let ctx = inject_trace_headers(&mut headers);
    assert_eq!(ctx.traceparent, custom_tp);
    assert_eq!(ctx.request_id, "req-custom-123");
}
