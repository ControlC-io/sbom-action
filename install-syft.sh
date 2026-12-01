#!/usr/bin/env bash
# Installs the Syft this action pins, and says where it is.
#
# GitHub now and then refuses the download of a release asset: Anchore's installer, which this replaces, logged
# "received HTTP status=618" for the release's checksums file and had no second try, and a job that could not
# install Syft failed its whole build. So:
# - the archive is kept in <folder>/archive, which the action keeps in the Actions cache, and nothing is downloaded
#   when it is already there (restored from the cache, or left by an earlier use of the action in the same job);
# - otherwise it is downloaded, up to five times, each try getting a new link from GitHub;
# - found or downloaded, an archive is unpacked only if its SHA-256 is the one <checksums> pins. The checksums come
#   with the action, not from the release: there is one file to download, and no archive is unpacked unchecked,
#   whether it comes from GitHub or from the cache.
#
# Usage: install-syft.sh <version> <folder> <checksums>      version without the "v": 1.57.1
# Writes to $GITHUB_OUTPUT, once Syft is installed and not before: cmd=<folder>/bin/syft, then downloaded=true
# (this use downloaded the archive) or downloaded=false (it was already there).
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: install-syft.sh <version> <folder> <checksums>" >&2
  exit 2
fi
version="$1"
dir="$2"
sums="$3"

# Five tries; the pause before a new one grows by 15 seconds each time (15, 30, 45, 60). A download is stopped after
# two minutes and counts as a failed try: with curl always, with gh where the runner has `timeout` (Linux runners do;
# where it is missing, a gh that hangs waits for the job's own time limit).
tries=5
pause=15
limit=120

output() {
  if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1" >> "$GITHUB_OUTPUT"; fi
}

case "$version" in
  "" | *[!0-9.]*)
    echo "::error::\"${version}\" is not a Syft version: digits and dots are expected, like 1.57.1"
    exit 1
    ;;
esac

runner_os="${RUNNER_OS:-$(uname -s)}"
runner_arch="${RUNNER_ARCH:-$(uname -m)}"
case "$runner_os" in
  Linux) os=linux ;;
  macOS | Darwin) os=darwin ;;
  *)
    echo "::error::sbom-action installs Syft on Linux and macOS runners only (this one: ${runner_os})"
    exit 1
    ;;
esac
case "$runner_arch" in
  X64 | x86_64 | amd64) arch=amd64 ;;
  ARM64 | arm64 | aarch64) arch=arm64 ;;
  *)
    echo "::error::Syft has no archive for this runner's architecture (${runner_arch})"
    exit 1
    ;;
esac
asset="syft_${version}_${os}_${arch}.tar.gz"

# The line of this archive, and no other: "<name>.sbom" is another file of the same release.
pinned=""
if [ -f "$sums" ]; then
  pinned="$(awk -v name="$asset" '$2 == name { print $1; exit }' "$sums")"
fi
if [[ ! "$pinned" =~ ^[0-9a-f]{64}$ ]]; then
  echo "::error::${sums} has no SHA-256 for ${asset}: only an archive pinned there is installed, so add the checksums of Syft ${version} to it"
  exit 1
fi

sha256() {
  if command -v sha256sum > /dev/null 2>&1; then
    sha256sum "$1" | awk '{ print $1 }'
  else
    shasum -a 256 "$1" | awk '{ print $1 }'
  fi
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# One download of the archive into $tmp. The odd tries ask through the gh CLI with the job's token, where the runner
# has both (every GitHub-hosted runner): the request is authenticated. The even tries, and every try without them,
# take the public link with curl. So what fails one way only (a token that may not read another repository, a runner
# of another GitHub host) is not asked for five times the same way.
download() {
  local cmd
  rm -f "${tmp}/${asset}"
  if [ $((try % 2)) -eq 1 ] && [ -n "${GH_TOKEN:-}" ] && command -v gh > /dev/null 2>&1; then
    cmd=(gh release download "v${version}" --repo anchore/syft --pattern "$asset" --dir "$tmp" --clobber)
    if command -v timeout > /dev/null 2>&1; then cmd=(timeout "$limit" "${cmd[@]}"); fi
  else
    cmd=(curl -fsSL --connect-timeout 20 --max-time "$limit" -o "${tmp}/${asset}"
      "https://github.com/anchore/syft/releases/download/v${version}/${asset}")
  fi
  "${cmd[@]}"
}

# One try: download, then check. A download that is not the pinned archive is a failed try like any other.
why=""
fetch() {
  local actual
  if ! download; then
    why="the download failed"
    return 1
  fi
  actual="$(sha256 "${tmp}/${asset}" 2> /dev/null || true)"
  if [ "$actual" != "$pinned" ]; then
    why="the download does not have the pinned SHA-256 (it has ${actual:-no content}, ${sums} pins ${pinned})"
    rm -f "${tmp}/${asset}"
    return 1
  fi
}

kept="${dir}/archive/${asset}"
downloaded=false
try=1
if [ -f "$kept" ] && [ "$(sha256 "$kept")" = "$pinned" ]; then
  echo "The pinned archive of Syft ${version} is already in ${dir}/archive: nothing to download"
else
  if [ -e "$kept" ]; then
    echo "::warning::${kept} is not the archive this action pins: it is not used, and Syft ${version} is downloaded again"
    rm -rf "$kept"
  fi
  until fetch; do
    if [ "$try" -ge "$tries" ]; then
      echo "::error::Syft ${version} could not be installed after ${tries} tries to get ${asset} from github.com/anchore/syft: ${why}"
      exit 1
    fi
    seconds=$((try * pause))
    echo "::warning::Syft ${version}, try ${try} of ${tries}: ${why}; trying again in ${seconds} s"
    sleep "$seconds"
    try=$((try + 1))
  done
  mkdir -p "${dir}/archive"
  mv "${tmp}/${asset}" "$kept"
  downloaded=true
fi

# Unpacked on every use, from the archive that was just checked.
unpacked="${tmp}/unpacked"
mkdir "$unpacked"
if ! tar -xzf "$kept" -C "$unpacked" || [ ! -f "${unpacked}/syft" ]; then
  echo "::error::${asset} could not be unpacked, or holds no syft"
  exit 1
fi
syft="${dir}/bin/syft"
rm -rf "${dir}/bin"
mkdir -p "${dir}/bin"
install -m 0755 "${unpacked}/syft" "$syft"

# The token is for the download: Syft does not get it.
if ! env -u GH_TOKEN "$syft" version; then
  echo "::error::the syft of ${asset} does not run on this runner (${runner_os}, ${runner_arch})"
  exit 1
fi

output "cmd=${syft}"
output "downloaded=${downloaded}"
