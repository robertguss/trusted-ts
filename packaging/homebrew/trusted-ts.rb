class TrustedTs < Formula
  desc "Strict preemptible TypeScript engine (tts) and zero-trust capability actor host (tts-box)"
  homepage "https://github.com/robertguss/trusted-ts"
  version "0.26.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/robertguss/trusted-ts/releases/download/v#{version}/trusted-ts-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_DARWIN_ARM64_SHA256"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/robertguss/trusted-ts/releases/download/v#{version}/trusted-ts-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
    on_arm do
      url "https://github.com/robertguss/trusted-ts/releases/download/v#{version}/trusted-ts-v#{version}-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_LINUX_AARCH64_SHA256"
    end
  end

  def install
    bin.install "tts"
    bin.install "tts-box"
    bin.install "tts-dx"
    bin.install "tts-studio"
    doc.install "README.md", "LICENSE-MIT", "LICENSE-APACHE"
    (doc/"contract").install Dir["contract/*"] if Dir.exist?("contract")
    (doc/"docs").install Dir["docs/*"] if Dir.exist?("docs")
  end

  def caveats
    <<~EOS
      `tts` and strict-actor `tts-box` (init, dev, doctor, audit, serve, host, mcp, wal, replay)
      work natively on both macOS and Linux.

      Sandboxed npm box commands (`tts-box add`, `install`, `run`, `status`, and manifests with
      non-empty `boxes`) require Linux with Landlock ABI v6+, 64-bit seccomp-BPF, and user systemd
      cgroup v2 delegation; they refuse cleanly with exit 2 on macOS.

      Run `tts-box doctor` to check optional toolchain prerequisites (tsgo/TypeScript, Node.js 24+, and Z3).
    EOS
  end

  test do
    assert_match(/\A[0-9a-f]{40}\s*\z/, shell_output("#{bin}/tts --version"))
    assert_match(/\A[0-9a-f]{40}\s*\z/, shell_output("#{bin}/tts-box --version"))
    assert_match(/\A[0-9a-f]{40}\s*\z/, shell_output("#{bin}/tts-dx --version"))
    assert_match(/\A[0-9a-f]{40}\s*\z/, shell_output("#{bin}/tts-studio --version"))
    assert_match(/"platform"/, shell_output("#{bin}/tts-box doctor --json", 0))
  end
end
