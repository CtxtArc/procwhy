class Procwhy < Formula
  desc "Diagnostic snapshot tool for interrogating processes and explaining their footprint"
  homepage "https://github.com/CtxtArc/procwhy"
  version "1.1.1"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-aarch64-apple-darwin.tar.gz"
      sha256 "e12cc8fd5c5f4519b478c02640c11578a2d55ad1291fe220d882974cf5014e93"
    else
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-x86_64-apple-darwin.tar.gz"
      sha256 "663bfe3209a805f5a44674a616cf6cd4286bcf3816891e7b5969d128a33a03c2"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "697b158f16430183b478bc8d7426c685dd067679d5ff417bef00c2b224dc2556"
    else
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "637b321693e703d617d2df1fe01d31719a286ea8c5e56b849833a76945a1a4e7"
    end
  end

  def install
    bin.install "procwhy"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/procwhy --version")
  end
end
