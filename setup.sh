#!/bin/sh
# Downloads the pinned scanner releases (macOS arm64) and checks them against the digests GitHub publishes.
set -eu
cd "$(dirname "$0")"
mkdir -p bin
get() {
  folder=$(mktemp -d)
  gh release download "$2" -R "$1" -p "$3" -D "$folder"
  want=$(gh api "repos/$1/releases/tags/$2" --jq ".assets[]|select(.name==\"$3\")|.digest")
  [ "$want" = "sha256:$(shasum -a 256 "$folder/$3" | cut -d' ' -f1)" ] || { echo "digest mismatch: $3"; exit 1; }
  tar -xzf "$folder/$3" -C "$folder" && cp "$folder/$4" bin/
}
get gitleaks/gitleaks v8.30.1 gitleaks_8.30.1_darwin_arm64.tar.gz gitleaks
get betterleaks/betterleaks v2.0.3 betterleaks_2.0.3_darwin_arm64.tar.gz betterleaks
get trufflesecurity/trufflehog v3.101.0 trufflehog_3.101.0_darwin_arm64.tar.gz trufflehog
get mongodb/kingfisher v2.25.0 kingfisher-darwin-arm64.tgz kingfisher
