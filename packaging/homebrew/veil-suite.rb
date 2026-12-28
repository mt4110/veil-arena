# Homebrew Formula Template for Veil Suite (v0.20.0)
#
# Release pipeline note:
# Replace the placeholder SHA-256 digests below with the verified digests from
# BINARIES.SHA256SUMS generated during the signed GitHub Release workflow before
# publishing to a Homebrew tap. Zero Python runtime dependencies required.

class VeilSuite < Formula
  desc "Zero-Python Rust security isolation, red-team verification, and air-gapped audit suite"
  homepage "https://github.com/mt4110/veil-arena"
  version "0.20.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/mt4110/veil-arena/releases/download/v0.20.0/veil-arena-0.20.0-macos-arm64.tar.gz"
      sha256 "REPLACE_WITH_MACOS_ARM64_SHA256_FROM_RELEASE_SUMS"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/mt4110/veil-arena/releases/download/v0.20.0/veil-arena-0.20.0-linux-x86_64-gnu.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256_FROM_RELEASE_SUMS"
    end
    on_arm do
      url "https://github.com/mt4110/veil-arena/releases/download/v0.20.0/veil-arena-0.20.0-linux-aarch64-gnu.tar.gz"
      sha256 "REPLACE_WITH_LINUX_AARCH64_SHA256_FROM_RELEASE_SUMS"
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
