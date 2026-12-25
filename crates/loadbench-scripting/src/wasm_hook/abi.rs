//! Host ABI v1 definitions, guest memory/fuel plumbing, host functions, and linker wiring.

mod host_fns;
mod linker;
mod memory;

pub(super) use linker::{build_linker, validate_imports};
pub(super) use memory::EXPORT_MEMORY;
