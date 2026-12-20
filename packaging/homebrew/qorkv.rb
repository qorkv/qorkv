class Qorkv < Formula
  desc "Zero-Trust Hybrid KV, SQL Document, Queue & AI Vector Engine in 100% safe Rust"
  homepage "https://qorkv.com"
  version "1.1.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/qorkv/qorkv/releases/download/v1.1.0/qorkv-v1.1.0-aarch64-apple-darwin.tar.gz"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/qorkv/qorkv/releases/download/v1.1.0/qorkv-v1.1.0-x86_64-unknown-linux-gnu.tar.gz"
    end
    on_arm do
      url "https://github.com/qorkv/qorkv/releases/download/v1.1.0/qorkv-v1.1.0-aarch64-unknown-linux-gnu.tar.gz"
    end
  end

  def install
    bin.install "qorkv-server"
    bin.install "qorkv-bench"
  end

  test do
    assert_match "qorkv", shell_output("#{bin}/qorkv-server --help 2>&1", 0)
  end
end
