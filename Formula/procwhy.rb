class Procwhy < Formula
  desc "Diagnostic snapshot tool for interrogating processes and explaining their footprint"
  homepage "https://github.com/CtxtArc/procwhy"
  version "1.2.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-aarch64-apple-darwin.tar.gz"
      sha256 "2de49b004518282f4018b4f9a40a59e12ce82784e061a55f256f52379eff44a5"
    else
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-x86_64-apple-darwin.tar.gz"
      sha256 "3c074ce9f326b171560585e09e5ee0fe6a79a0490d7afa09025a07188d91dd31"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "a2b108280048ca5f7143ec264cafb9b26366ffb640cf99df4e183622e2b0ab91"
    else
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "a24fb74b207bddb5e11d5c7204fec7cf3238b9a4afc2bf6c9bbf36be41539c9b"
    end
  end

  def install
    bin.install "procwhy"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/procwhy --version")
  end
end
