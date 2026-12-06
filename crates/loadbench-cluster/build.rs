fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/cluster.proto");
    let fds = protox::compile(["proto/cluster.proto"], ["proto"])?;
    // `SecretEntry` and `StartRunCommand` get hand-written redacting `Debug` impls (src/lib.rs),
    // so `{:?}` of `StartRunCommand` / `SecretSetUpdate` never prints secret values or raw spec YAML.
    tonic_prost_build::configure()
        .skip_debug([
            ".loadbench.cluster.v1.SecretEntry",
            ".loadbench.cluster.v1.StartRunCommand",
        ])
        .compile_fds(fds)?;
    Ok(())
}
