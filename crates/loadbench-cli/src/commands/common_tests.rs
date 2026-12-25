#[cfg(feature = "wasm-hooks")]
#[test]
fn exit_code_for_runner_error_maps_wasm_hook_to_3() {
    use super::*;

    let err = RunnerError::WasmHook(loadbench_core::scripting::WasmHookError::Trap(
        "trap".to_string(),
    ));
    assert_eq!(exit_code_for_runner_error(&err), ExitCode::from(3));
}
