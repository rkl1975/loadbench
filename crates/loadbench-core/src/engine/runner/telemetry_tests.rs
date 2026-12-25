use super::stub::{TelemetryRunHandle, TelemetryRuntime};

#[test]
fn telemetry_stubs_are_zero_sized() {
    assert_eq!(std::mem::size_of::<TelemetryRuntime>(), 0);
    assert_eq!(std::mem::size_of::<TelemetryRunHandle>(), 0);
}
