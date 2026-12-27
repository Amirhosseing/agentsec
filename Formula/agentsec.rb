class Agentsec < Formula
  desc "Unified CLI, bundle and MCP server for the Agent Security Stack"
  homepage "https://github.com/Amirhosseing/agentsec"
  version "0.9.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.0/agentsec_0.9.0_darwin_arm64.tar.gz"
      sha256 "fa0649c7075900c0e74390fac62f935fc93a2b78790f61cce1d5ed72b0e7254d"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.0/agentsec_0.9.0_darwin_amd64.tar.gz"
      sha256 "4f6be55662107c972f3ee2efa8015e4771dd6f94e2c6dc59e469332786cbbff6"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.0/agentsec_0.9.0_linux_arm64.tar.gz"
      sha256 "a2ebd3052201f889f17fa6509776ec53fcc97f069293ecada500cbaefd2627c2"
    else
      url "https://github.com/Amirhosseing/agentsec/releases/download/v0.9.0/agentsec_0.9.0_linux_amd64.tar.gz"
      sha256 "9ef381870388a72c6de0aaa0a5aa0c58b52edfd5cdb3d679fd4559916ffcbe20"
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
    assert_match "agentsec 0.9.0", shell_output("#{bin}/agentsec version")
  end
end
