#!/bin/sh
set -eu

tag=$1
dist=$2
template=$(dirname "$0")/../packaging/homebrew/trusted-ts.rb
digest() {
  awk -v name="trusted-ts-${tag}-${1}.tar.gz" '$2 == name { print $1 }' "$dist/SHA256SUMS"
}

darwin=$(digest aarch64-apple-darwin)
linux_x86=$(digest x86_64-unknown-linux-gnu)
linux_arm=$(digest aarch64-unknown-linux-gnu)
for sum in "$darwin" "$linux_x86" "$linux_arm"; do
  case "$sum" in
    *[!0-9a-f]*) exit 1 ;;
  esac
  [ "${#sum}" -eq 64 ]
done

formula=$(mktemp "$dist/.trusted-ts.XXXXXX")
trap 'rm -f "$formula"' EXIT
sed -e "s/version \"[^\"]*\"/version \"${tag#v}\"/" \
  -e "s/REPLACE_WITH_DARWIN_ARM64_SHA256/$darwin/g" \
  -e "s/REPLACE_WITH_LINUX_X86_64_SHA256/$linux_x86/g" \
  -e "s/REPLACE_WITH_LINUX_AARCH64_SHA256/$linux_arm/g" \
  "$template" > "$formula"
if grep -q REPLACE_WITH_ "$formula"; then
  exit 1
fi
chmod 0644 "$formula"
mv -f "$formula" "$dist/trusted-ts.rb"
