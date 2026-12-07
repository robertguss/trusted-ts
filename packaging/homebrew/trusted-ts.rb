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

  depends_on "z3"

  def install
    bin.install "tts"
    bin.install "tts-box"
    doc.install "README.md", "LICENSE-MIT", "LICENSE-APACHE"
    (doc/"contract").install Dir["contract/*"] if Dir.exist?("contract")
    (doc/"docs").install Dir["docs/*"] if Dir.exist?("docs")
  end

  def caveats
    <<~EOS
      `tts` and strict-actor `tts-box` (init, dev, doctor, audit, serve, host, mcp, wal, replay)
      work natively on both macOS and Linux without Node.js or an external TypeScript checker.

      Sandboxed npm boxes require Linux with Landlock ABI 1+, 64-bit seccomp-BPF, and Node.js 22.18+.
      Installing dependencies requires npm 11.10+ and Landlock ABI 4+. Run `tts-box doctor --json`
      on the Linux host to see the active resource mode (delegated cgroup v2, user systemd, or container).
      Box commands refuse with exit 2 on macOS.

    EOS
  end

  test do
    assert_match(/\A[0-9a-f]{40}\s*\z/, shell_output("#{bin}/tts --version"))
    assert_match(/\A[0-9a-f]{40}\s*\z/, shell_output("#{bin}/tts-box --version"))
    assert_match(/"platform"/, shell_output("#{bin}/tts-box doctor --json", 0))
    system bin/"tts-box", "init", "--template=webhook", "svc"
    system bin/"tts", "check", "svc/actor.ts", "svc/actor.test.ts"
    system bin/"tts", "test", "svc"
    system bin/"tts", "sim", "--seeds=1..2", "--steps=3", "svc/manifest.json"
    system bin/"tts", "prove", "svc/manifest.json"
  end
end
