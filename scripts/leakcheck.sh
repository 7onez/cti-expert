#!/usr/bin/env bash
# leakcheck.sh — fail if case/investigation data is about to enter a tracked file (CLAUDE.md RULE 1).
#
# Scans the STAGED diff by default; pass file paths to scan those instead.
#   bash scripts/leakcheck.sh                 # staged diff
#   bash scripts/leakcheck.sh SKILL.md a.md   # specific files
#
# Exit 0 = clean, 1 = leak found. Wire it as a pre-commit hook to enforce rather than document.
#
# NOTE ON -i: the ID patterns run CASE-SENSITIVELY on purpose. With `grep -i`, `G-[A-Z0-9]{6}`
# matches inside ordinary hyphenated words ("findin(g-framew)ork", "GA-(GTM-AdSen)se") and the
# check produces false positives on its own docs — which teaches people to ignore it.
set -uo pipefail

if [ "$#" -gt 0 ]; then
  # File mode scans WHOLE files — used for a full-tree audit and by the PreToolUse hook, which
  # hands over the payload a write is about to produce.
  SRC="$(cat "$@")"
else
  # Diff mode scans only ADDED lines. The `+++ b/path` header is dropped so a filename can never
  # masquerade as content.
  #
  # This is not a loosening. The check exists to stop case data ENTERING a tracked file, and a `-`
  # line is data LEAVING one. Scanning deletions made the gate self-locking: a commit whose entire
  # purpose is to remove a leaked value contains that value on its `-` lines, so the cleanup was
  # refused and the only way through was --no-verify — i.e. the gate pushed you toward the exact
  # bypass it exists to prevent. Found the hard way, by trying to remove four of them.
  #
  # Pre-existing leaks in untouched lines are still caught: run the file mode over the tree
  # (`bash scripts/leakcheck.sh $(git ls-files)`), which is what scripts/audit.sh and CI use.
  SRC="$(git diff --cached | grep '^+' | grep -v '^+++ ')"
fi
[ -n "$SRC" ] && printf '%s' "$SRC" > /tmp/.leakcheck.$$ || : > /tmp/.leakcheck.$$
F=/tmp/.leakcheck.$$
trap 'rm -f "$F"' EXIT

# Approved placeholders from CLAUDE.md's example table — never a leak. The UA entry is the
# synthetic placeholder range from that table (e.g. UA-100000001); a real UA carries a dashed
# property suffix, which this pattern deliberately does not match.
ALLOW='X{5,}|example\.(com|org)|CASE-0001|ExampleBitcoinAddress|UA-10000000[0-9]'
# The placeholder LOCAL-PARTS from CLAUDE.md's table (`registrant@…`, `operator@…`) stay
# placeholders whichever domain follows them. The noise-filter tests need a real personal-provider
# domain — asserting that `registrant@163.com` is NOT filtered is the whole point of the case — so
# the domain cannot be swapped for example.com without deleting the test's meaning.
ALLOW="$ALLOW"'|(registrant|operator)@'

# GENERIC PUBLIC CONSTANTS — enumerated one by one, never a class-wide hole.
#
# CLAUDE.md already exempts "generic public constants … the Sedo/Wix default-favicon hashes",
# because they describe the TOOLING, not a case. These are that same class in wallet/tracker shape:
# they exist in the code precisely so the clustering logic can EXCLUDE them, and treating one as an
# operator artifact is the false-positive the lists were written to prevent.
#
# Each entry is listed literally and justified. Adding a value here is a review decision, not a
# convenience: a bare `0x[0-9a-f]{40}` escape hatch would silence every real ETH wallet too.
#   TR7NHqje…  USDT-TRC20 token contract (Tron)      — wallet_base_rate_exclude
#   0xdAC17F…  USDT ERC-20 token contract (Ethereum) — wallet_base_rate_exclude
#   0x55d398…  USDT BEP-20 token contract (BSC)      — wallet_base_rate_exclude
#   0x0000…dEaD  the burn address                    — never an operator payee
#   0x529084…  the canonical EIP-55 checksum test vector from the spec itself
#   UA-26575989-44  a template-default Analytics property shared by unrelated sites —
#                   noise_tracker_ids, the same role as the parking-favicon hashes
# crypto_reference_addresses.json (wp_crypto_refs) — token contracts and doc/burn constants:
#   0xA0b869…  USDC ERC-20 token contract           — token_contracts
#   0x6B1754…  DAI ERC-20 token contract            — token_contracts
#   0x4Fabb1…  BUSD ERC-20 token contract           — token_contracts
#   TEkxiTeh…  USDC-TRC20 token contract (Tron)     — token_contracts
#   0xd8dA6B…  vitalik.eth, cited in docs/tutorials — reference_crypto_addresses
#   0xde0B29…  Ethereum Foundation address          — reference_crypto_addresses
#   0x71C765…  ubiquitous docs example address      — reference_crypto_addresses
#   T9yD14Nj…  Tron black-hole (all-zero payload)   — reference_crypto_addresses
#   THPvaUho…  TronWeb docs example address         — reference_crypto_addresses
# Verified before allowing: every Tron string was base58check-decoded and every 0x string passes
# its EIP-55 checksum. The contracts above are valid (hence real, hence genuine public constants);
# the Engage test fixture TJ8y5w… fails its checksum, i.e. it is synthetic by construction and
# needs no entry here.
PUBLIC_CONST='TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t|0xdAC17F958D2ee523a2206206994597C13D831ec7'
PUBLIC_CONST="$PUBLIC_CONST"'|0x55d398326f99059fF775485246999027B3197955'
PUBLIC_CONST="$PUBLIC_CONST"'|0x0{36}dEaD|0x52908400098527886E0F7030069857D2E4169EE7'
PUBLIC_CONST="$PUBLIC_CONST"'|UA-26575989-44'
PUBLIC_CONST="$PUBLIC_CONST"'|0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48|0x6B175474E89094C44Da98b954EedeAC495271d0F'
PUBLIC_CONST="$PUBLIC_CONST"'|0x4Fabb145d64652a948d72533023f6E7A623C7C53|TEkxiTehnzSmSe2XqrBj4w32RUN966rdz8'
PUBLIC_CONST="$PUBLIC_CONST"'|0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045|0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe'
PUBLIC_CONST="$PUBLIC_CONST"'|0x71C7656EC7ab88b098defB751B7401B5f6d8976F|T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb'
PUBLIC_CONST="$PUBLIC_CONST"'|THPvaUhoh2Qn2y9THCZML3H815hhFhn5YC'
# Archify maintainer's published feedback address in the vendored template footer (public
# upstream contact in third-party code, never rendered: cti_archify sets meta.feedback_links false).
PUBLIC_CONST="$PUBLIC_CONST"'|2801884530@qq\.com'
ALLOW="$ALLOW|$PUBLIC_CONST"

S='[ .-]'   # what people put between the digits of a phone number
HITS="$(
  {
    # personal mail providers — case-insensitive is safe here
    grep -inE '@(gmail|yahoo|hotmail|outlook|proton|163|qq)\.(com|cn)' "$F"
    # analytics / wallets / case IDs — case-SENSITIVE, anchored on word boundaries
    grep -nE '\b(G-[A-Z0-9]{10}|GTM-[A-Z0-9]{7}|UA-[0-9]{6,}|0x[a-fA-F0-9]{40}|T[A-Za-z0-9]{33})\b' "$F"
    grep -nE '\bCASE-20[0-9]{2}' "$F"
    # logins: a URL that carries one, or a proxy line (host:port:user:password). `user:pass@` is the
    # one placeholder: never write an invented password, nobody can tell it from a real one.
    grep -nE '[A-Za-z][A-Za-z0-9+.-]*://[^]/[:space:]@:"<>{}$()[]+:[^]/[:space:]@"<>{}$()[]+@' "$F" | grep -vF '//user:pass@'
    grep -nE "(^|[^A-Za-z0-9.-])[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+:[0-9]{2,5}:[A-Za-z][^:[:space:]\"'\`]{2,}:[^:[:space:]\"'\`]{6,}" "$F"
    # Vietnamese mobile numbers, in the ways people group the digits: coordinates, IBANs and UUIDs do
    # not fit. A run of zeros, or 1 to 7 in order, marks a made-up number.
    grep -nE "(^|[^0-9A-Za-z.-])(\\+?84|0)${S}?[35789][0-9]([0-9]{7}|[0-9]${S}[0-9]{3}${S}?[0-9]{3}|[0-9](${S}[0-9]{2}){3}|${S}[0-9]{3}${S}?[0-9]{4}|${S}[0-9]{3}(${S}[0-9]{2}){2}|${S}[0-9]{4}${S}[0-9]{3}|[0-9]{2}${S}[0-9]{5})([^0-9A-Za-z-]|$)" "$F" \
      | grep -vE "0${S}?000${S}?000|1${S}?2${S}?3${S}?4${S}?5${S}?6${S}?7"
  } 2>/dev/null | grep -viE "$ALLOW" | sort -u
)"

if [ -n "$HITS" ]; then
  echo "LEAK: case data in a tracked file (CLAUDE.md RULE 1)" >&2
  printf '%s\n' "$HITS" >&2
  echo >&2
  echo "Move it to the git-ignored stores (intel_engine/cases|knowledge|MEMORY)," >&2
  echo "or replace it with a placeholder from CLAUDE.md's example table." >&2
  exit 1
fi
echo "clean"
