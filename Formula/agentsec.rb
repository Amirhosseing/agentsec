class Agentsec < Formula
  desc "Unified CLI, bundle and MCP server for the Agent Security Stack"
  homepage "https://github.com/Amirhosseing/agentsec"
  version "0.7.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.7.0/agentsec_0.7.0_darwin_arm64.tar.gz"
      sha256 "53c80f5773546e2b43a8d848dc27a5eb920d30a2baa34ac13efd4b05e21c712a"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.7.0/agentsec_0.7.0_darwin_amd64.tar.gz"
      sha256 "f64687c685a006c987f65f07d70038df2f464f4e278e6574c393cdab5c2c7122"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.7.0/agentsec_0.7.0_linux_arm64.tar.gz"
      sha256 "7604fd893b2abd7cdead3d7f7bcf1c40f6f80b8684a52b9fc766ed10bdca5b07"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.7.0/agentsec_0.7.0_linux_amd64.tar.gz"
      sha256 "18324534c9402ae8e00779a7f5c2f4ed28368ee464e8a80c19a37e63dbaf0a4f"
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
    assert_match "agentsec 0.7.0", shell_output("#{bin}/agentsec version")
  end
end
