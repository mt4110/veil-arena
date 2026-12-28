# Homebrew Formula for Veil Suite (v0.21.0)
#
# Verified SHA-256 digests from the signed v0.21.0 GitHub Release SHA256SUMS.
# Zero Python runtime dependencies required.

class VeilSuite < Formula
  desc "Zero-Python Rust security isolation, red-team verification, and air-gapped audit suite"
  homepage "https://github.com/mt4110/veil-arena"
  version "0.21.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/mt4110/veil-arena/releases/download/v0.21.0/veil-arena-0.21.0-macos-arm64.tar.gz"
      sha256 "012f18d476c4d6eae0e345d8823501030caa758eddff9e53a8100262a8224254"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/mt4110/veil-arena/releases/download/v0.21.0/veil-arena-0.21.0-linux-x86_64-gnu.tar.gz"
      sha256 "7aa2440447dd6407e03021c98a445610f7d468ff3533deb924fdfd6b9236b4f1"
    end
    on_arm do
      url "https://github.com/mt4110/veil-arena/releases/download/v0.21.0/veil-arena-0.21.0-linux-aarch64-gnu.tar.gz"
      sha256 "adf9bc42230779a6964950c224637d0c24200cac80ac598ae363c94d66429107"
    end
  end

  def install
    bin.install "veil-arena-resilience"
    bin.install "veil-arena" if File.exist?("veil-arena")
  end

  test do
    assert_match "veil-arena-resilience", shell_output("#{bin}/veil-arena-resilience --version")
    output = shell_output("#{bin}/veil-arena-resilience doctor --json")
    assert_match "veil-arena-doctor.v1", output
  end
end
