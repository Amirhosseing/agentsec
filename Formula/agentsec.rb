class Agentsec < Formula
  desc "Unified CLI, bundle and MCP server for the Agent Security Stack"
  homepage "https://github.com/Amirhosseing/agentsec"
  version "0.8.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.8.0/agentsec_0.8.0_darwin_arm64.tar.gz"
      sha256 "0b5979b57d90ca75dd649400b48cb4cff8ea68773a8e642b1a25fcb35afaa0b2"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.8.0/agentsec_0.8.0_darwin_amd64.tar.gz"
      sha256 "32255f501dd2806303f21d7d41c70467969611e11c6ea3df31df88c782a84d20"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.8.0/agentsec_0.8.0_linux_arm64.tar.gz"
      sha256 "4747625040ccf2d5d3aec5a8c249203ccb3e4a45b591f43d76c94a2d41d347df"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.8.0/agentsec_0.8.0_linux_amd64.tar.gz"
      sha256 "2557e958b41774c773b4600b41160fa37d9cc8d224743910eaad4df7b8775884"
    end
  end

  def install
    bin.install Dir["*/agentsec"].first => "agentsec"
    bin.install Dir["*/mcpmap"].first => "mcpmap"
    bin.install Dir["*/aig"].first => "aig"
    bin.install Dir["*/agentir"].first => "agentir"
    bin.install Dir["*/trustgate"].first => "trustgate"
    bin.install Dir["*/preflight-detect"].first => "preflight-detect"
    bin.install Dir["*/agent-preflight"].first => "agent-preflight"
    bin.install Dir["*/preflight"].first => "preflight"
    bin.install Dir["*/agent-catalog"].first => "agent-catalog"
  end

  test do
    assert_match "agentsec 0.8.0", shell_output("#{bin}/agentsec version")
  end
end
