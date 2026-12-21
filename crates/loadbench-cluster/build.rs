fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=proto/cluster.proto");
    let fds = protox::compile(["proto/cluster.proto"], ["proto"])?;
    // Secret-bearing protobuf messages get hand-written redacting `Debug` impls (src/lib.rs),
    // so `{:?}` never prints tokens, secret values, taint secrets, or raw spec YAML.
    tonic_prost_build::configure()
        .skip_debug([
            ".loadbench.cluster.v1.SecretEntry",
            ".loadbench.cluster.v1.StartRunCommand",
            ".loadbench.cluster.v1.RegisterWorkerRequest",
            ".loadbench.cluster.v1.RegisterWorkerResponse",
            ".loadbench.cluster.v1.ControlSubscribeRequest",
            ".loadbench.cluster.v1.SecretSetUpdate",
        ])
        .compile_fds(fds)?;
    Ok(())
}
