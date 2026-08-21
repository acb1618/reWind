# Homebrew formula for rewind, for Mac users who manage remote Linux
# boxes and want the CLI locally to drive `rewind diff` / `rewind
# revert` over SSH. The daemon itself is Linux-only — this formula
# installs the client binary, and `rewind daemon` / `rewind snapshot`
# will simply refuse to run anything that depends on Linux-only
# collectors when invoked on macOS.
#
# Lives in a separate tap repo, rewind-project/homebrew-tap, per
# Homebrew convention for a project that isn't in homebrew-core (yet).
# Install with:
#
#   brew install rewind-project/tap/rewind
#
# Release process fills in url/sha256 per architecture; the two
# placeholders below are replaced by the release workflow from the
# same checksums.txt install.sh verifies against, so this formula and
# the curl installer can never drift on what a given version's bytes
# are.
class Rewind < Formula
  desc "Snapshot server state, explain what changed, revert it safely"
  homepage "https://github.com/rewind-project/rewind"
  version "REPLACED_BY_RELEASE_WORKFLOW"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/rewind-project/rewind/releases/download/vREPLACED/rewind_darwin_arm64.tar.gz"
      sha256 "REPLACED_BY_RELEASE_WORKFLOW"
    end
    on_intel do
      url "https://github.com/rewind-project/rewind/releases/download/vREPLACED/rewind_darwin_amd64.tar.gz"
      sha256 "REPLACED_BY_RELEASE_WORKFLOW"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/rewind-project/rewind/releases/download/vREPLACED/rewind_linux_arm64.tar.gz"
      sha256 "REPLACED_BY_RELEASE_WORKFLOW"
    end
    on_intel do
      url "https://github.com/rewind-project/rewind/releases/download/vREPLACED/rewind_linux_amd64.tar.gz"
      sha256 "REPLACED_BY_RELEASE_WORKFLOW"
    end
  end

  def install
    bin.install "rewind"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/rewind version")
  end
end
