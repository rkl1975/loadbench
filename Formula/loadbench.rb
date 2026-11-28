class Loadbench < Formula
  desc "Zero-compile Rust load testing engine for AI-driven testing and CI/CD regression gates"
  homepage "https://loadbench.dev"
  version "__VERSION__"
  license "Proprietary"

  on_macos do
    on_arm do
      url "https://github.com/rkl1975/loadbench/releases/download/__TAG__/loadbench-__TAG__-aarch64-apple-darwin.tar.gz"
      sha256 "__SHA256_MACOS_ARM64__"
    end
    on_intel do
      url "https://github.com/rkl1975/loadbench/releases/download/__TAG__/loadbench-__TAG__-x86_64-apple-darwin.tar.gz"
      sha256 "__SHA256_MACOS_X64__"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/rkl1975/loadbench/releases/download/__TAG__/loadbench-__TAG__-aarch64-unknown-linux-musl.tar.gz"
      sha256 "__SHA256_LINUX_ARM64__"
    end
    on_intel do
      url "https://github.com/rkl1975/loadbench/releases/download/__TAG__/loadbench-__TAG__-x86_64-unknown-linux-musl.tar.gz"
      sha256 "__SHA256_LINUX_X64__"
    end
  end

  def install
    bin.install "loadbench"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/loadbench --version")
  end
end
