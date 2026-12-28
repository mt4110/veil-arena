# Homebrew Formula for Veil Suite (v0.22.0)
#
# Verified SHA-256 digests from the signed v0.22.0 GitHub Release SHA256SUMS.
# Zero Python runtime dependencies required.

class VeilSuite < Formula
  desc "Zero-Python Rust security isolation, red-team verification, and air-gapped audit suite"
  homepage "https://github.com/mt4110/veil-arena"
  version "0.22.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/mt4110/veil-arena/releases/download/v0.22.0/veil-arena-0.22.0-macos-arm64.tar.gz"
      sha256 "6b352c7006d20cdf02b14b088d3cb53b6ec091a45021a8709aa8981d77879d9c"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/mt4110/veil-arena/releases/download/v0.22.0/veil-arena-0.22.0-linux-x86_64-gnu.tar.gz"
      sha256 "a23f538b534c12104ae6718c7003b8994eb4f78f2b15041b07077957a767fb89"
    end
    on_arm do
      url "https://github.com/mt4110/veil-arena/releases/download/v0.22.0/veil-arena-0.22.0-linux-aarch64-gnu.tar.gz"
      sha256 "08f51d040eeaaf14c6b9f4fd64045052dd9ae208a52dcb0b12c7e48302f1b617"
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
