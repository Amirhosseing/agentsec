class Agentsec < Formula
  desc "Unified CLI, bundle and MCP server for the Agent Security Stack"
  homepage "https://github.com/Amirhosseing/agentsec"
  version "0.9.2"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.2/agentsec_0.9.2_darwin_arm64.tar.gz"
      sha256 "9acb87c7f833e91508ad0c0656d9a41b986ed13462e73291bbd576920cd04cee"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.2/agentsec_0.9.2_darwin_amd64.tar.gz"
      sha256 "8295a06e6d2e3da4f595455526347bee046335e2bf26261ce32b7a9c6aa6ecc2"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.2/agentsec_0.9.2_linux_arm64.tar.gz"
      sha256 "22b0a99c9d8ea7248694c42d4dfc812bed2da34b7da500037768cde9715580ef"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.2/agentsec_0.9.2_linux_amd64.tar.gz"
      sha256 "5da6153b5aed17190df646164f554ca5bb737484ac9b7ca2dc8cd8a21974def8"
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
    assert_match "agentsec 0.9.2", shell_output("#{bin}/agentsec version")
  end
end
