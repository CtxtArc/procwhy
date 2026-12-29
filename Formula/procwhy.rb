class Procwhy < Formula
  desc "Diagnostic snapshot tool for interrogating processes and explaining their footprint"
  homepage "https://github.com/CtxtArc/procwhy"
  version "1.1.0"
  license "MIT"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-aarch64-apple-darwin.tar.gz"
      sha256 "70e0cabad296d48df8ef99a23ef3416fa6b64828ebecb359172964aa2f58fba3"
    else
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-x86_64-apple-darwin.tar.gz"
      sha256 "242bbc8ab39410ad5ac2c6846842751ecde68a572bacb02698efa9a95e39c58d"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "7d1a9c91d2b0786b659756aefb3f4356c2d7cc7ceec6ff215d7574a92b4bc561"
    else
      url "https://github.com/CtxtArc/procwhy/releases/download/v#{version}/procwhy-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "aa8fe49e7bb054357870eda15d2439ed1832fe19eeb3b657c4be64fca99b6200"
    end
  end

  def install
    bin.install "procwhy"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/procwhy --version")
  end
end
