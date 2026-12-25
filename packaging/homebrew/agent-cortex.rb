class AgentCortex < Formula
  desc "Local-first shared knowledge factory, zero-exposure secrets broker, and multi-PC sync CLI for AI agents"
  homepage "https://github.com/The-darknova/agent-cortex"
  url "https://github.com/The-darknova/agent-cortex/archive/refs/tags/v0.1.0.tar.gz"
  # Replace with the release tarball checksum before publishing to a Homebrew tap.
  sha256 "REPLACE_WITH_RELEASE_TARBALL_SHA256"
  license "MIT"

  depends_on "go" => :build

  def install
    ENV["CGO_ENABLED"] = "0"
    ldflags = %W[
      -s -w
      -X github.com/The-darknova/agent-cortex/internal/cli.Version=#{version}
      -X github.com/The-darknova/agent-cortex/internal/cli.Commit=homebrew
      -X github.com/The-darknova/agent-cortex/internal/cli.BuildDate=release
    ]
    system "go", "build", *std_go_args(output: bin/"cortex", ldflags: ldflags), "./cmd/cortex"
    pkgshare.install "skills/SKILL.md"
    generate_completions_from_executable(bin/"cortex", "completion")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/cortex version")
    assert_match "status=", shell_output("#{bin}/cortex --config #{testpath}/config.toml init")
  end
end
