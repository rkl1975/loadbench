use super::{CompiledStepHooks, HookCompileCtx};

#[test]
fn hook_stubs_are_zero_sized() {
    assert_eq!(std::mem::size_of::<CompiledStepHooks>(), 0);
    assert_eq!(std::mem::size_of::<HookCompileCtx<'_>>(), 0);
}
