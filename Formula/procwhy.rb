class Procwhy < Formula
  desc "Diagnostic snapshot tool for interrogating processes and explaining their footprint"
  homepage "https://github.com/CtxtArc/procwhy"
  version "1.0.0"
  license "MIT"

  # v1.0.0 has no macOS binaries. When a release publishes them, add an
  # on_macos block with the *-apple-darwin.tar.gz assets and remove this line.
  depends_on :linux

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "7b7db090e980f68af51aea9f100ccae680509a14407040e692d32d0f96fce5e6"
    else
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "5ccd8e58c4cc4dea92d2af8e48c0518a55e1c8df6e062d9a57aa9d8c9f7cd7eb"
    end
  end

  def install
    bin.install "procwhy"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/procwhy --version")
  end
end
