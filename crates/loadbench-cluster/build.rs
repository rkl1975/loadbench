fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/cluster.proto");
    let fds = protox::compile(["proto/cluster.proto"], ["proto"])?;
    // `SecretEntry` gets a hand-written redacting `Debug` (src/lib.rs), so `{:?}` of
    // `StartRunCommand` / `SecretSetUpdate` never prints secret values.
    tonic_build::configure()
        .skip_debug(".loadbench.cluster.v1.SecretEntry")
        .compile_fds(fds)?;
    Ok(())
}
