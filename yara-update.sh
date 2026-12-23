#!/bin/bash
# Build yara-rules.yarc (the repo scan's YARA rules) from every public rule set we can get: YARA Forge's full set plus
# collections it leaves out. Each file is test-compiled alone and dropped if it fails (broken rules, missing modules),
# so one bad file can't break the update. Run daily (cron). False positives are fine: flagged files go to VirusTotal.
# Elastic's rules are under the Elastic License 2.0: fine for scanning, not for reselling.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/src"
curl -fsSL -o "$tmp/forge.zip" https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-full.zip
python3 -m zipfile -e "$tmp/forge.zip" "$tmp/forge" # no unzip needed
cp "$tmp/forge/packages/full/yara-rules-full.yar" "$tmp/src/forge.yar"
for repo in elastic/protections-artifacts Yara-Rules/rules bartblaze/Yara-rules mikesxrs/Open-Source-YARA-rules 100DaysofYARA/2024 100DaysofYARA/2025; do
  d="$tmp/src/${repo//\//_}"; mkdir "$d"
  curl -fsSL "https://codeload.github.com/$repo/tar.gz/HEAD" | tar -xz -C "$d" || echo "skipped $repo (download failed)"
done
n=0; bad=0; args=()
while IFS= read -r -d '' f; do
  grep -q '^[[:space:]]*include[[:space:]]' "$f" && continue # an index of other files: they're compiled on their own
  # One namespace per file: the same rule name in two collections isn't an error.
  if yarac -w "$f" "$tmp/test.yarc" 2>/dev/null; then n=$((n + 1)); args+=("n$n:$f"); else bad=$((bad + 1)); fi
done < <(find "$tmp/src" -mindepth 2 -type f \( -name '*.yar' -o -name '*.yara' \) -print0) # forge.yar (depth 1) is added as is
# Drop the extra files that fire on well-known clean software: they describe what a file is (a PE, crypto constants, a
# packer, "has a URL"), not malware, and would flag every executable. YARA Forge's set is already vetted for that.
mkdir "$tmp/clean"
for u in https://the.earth.li/~sgtatham/putty/latest/w64/putty.exe https://www.7-zip.org/a/7z2409-x64.exe \
  https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7.1/npp.8.7.1.Installer.x64.exe \
  https://github.com/pbatard/rufus/releases/download/v4.6/rufus-4.6.exe https://bootstrap.pypa.io/get-pip.py \
  https://code.jquery.com/jquery-3.7.1.min.js https://raw.githubusercontent.com/ScoopInstaller/Install/master/install.ps1 \
  https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe https://sh.rustup.rs \
  https://raw.githubusercontent.com/nvm-sh/nvm/master/install.sh; do
  curl -fsSL -o "$tmp/clean/$(basename "$u")" "$u" || echo "clean sample skipped: $u"
done
yarac -w "${args[@]}" "$tmp/extra.yarc"
noisy=$(yara -C -e -r -a 120 "$tmp/extra.yarc" "$tmp/clean" 2>/dev/null | grep -v '^0x' | cut -d: -f1 | sort -u || true)
keep=("forge:$tmp/src/forge.yar"); dropped=0
for a in "${args[@]}"; do if grep -qx "${a%%:*}" <<<"$noisy"; then dropped=$((dropped + 1)); else keep+=("$a"); fi; done
yarac -w "${keep[@]}" "$tmp/rules.yarc"
mv "$tmp/rules.yarc" yara-rules.yarc # atomic: a scan never sees a half-written file
echo "yara-rules.yarc updated: YARA Forge full + $((n - dropped)) more files ($bad broken, $dropped fire on clean software)"
