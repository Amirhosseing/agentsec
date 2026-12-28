class Agentsec < Formula
  desc "Unified CLI, bundle and MCP server for the Agent Security Stack"
  homepage "https://github.com/Amirhosseing/agentsec"
  version "0.9.1"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.1/agentsec_0.9.1_darwin_arm64.tar.gz"
      sha256 "ecabceb7f7e5442d2cc7dc7bd54fef7e941d76e598073d186955921a1cc3a706"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.1/agentsec_0.9.1_darwin_amd64.tar.gz"
      sha256 "930f73ca62f11e97aabb1d0c205b02da499298812013bb6b01fb5f7c574dbb2e"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.1/agentsec_0.9.1_linux_arm64.tar.gz"
      sha256 "6e340f09050f28d12c111118c01586a11629e4bf7c5e331cd53a1c153a85ffd3"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.1/agentsec_0.9.1_linux_amd64.tar.gz"
      sha256 "df7918a3d511b90119342d87b5ccadf5493377c043a3577709714c41652eff6f"
    end
  end

  def install
    # Homebrew strips the archive's single top-level directory during staging.
    %w[agentsec mcpmap aig agentir trustgate preflight-detect agent-preflight preflight agent-catalog].each do |tool|
      bin.install tool => tool
    end
    # Keep self-test fixtures beside bin/: the launcher resolves bin/share/<tool>.
    bin.install "share"
  end

  test do
    assert_match "agentsec 0.9.1", shell_output("#{bin}/agentsec version")
  end
end
