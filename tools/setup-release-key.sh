#!/usr/bin/env bash
# Makes FrozenOpus's permanent signing key on the owner's own computer and gives it to the
# protected GitHub environment that signs releases. Run it once:
#
#   bash tools/setup-release-key.sh
#
# Every later update must be signed by this same key, so back up the folder it makes. Running it
# again reuses the key that is already there; it never replaces it. The key is never printed.
set -euo pipefail
umask 077

REPO="FrosTether/FrozenOpus"
ENVIRONMENT="frozenopus-release"
DIR="${FROZENOPUS_SIGNING_DIR:-$HOME/frozenopus-signing}"
KEYSTORE="$DIR/frozenopus-release.p12"
PASSWORD_FILE="$DIR/password.txt"

command -v openssl > /dev/null || { echo "Install openssl first."; exit 1; }

if [ -e "$KEYSTORE" ] || [ -e "$PASSWORD_FILE" ]; then
  [ -s "$KEYSTORE" ] && [ -s "$PASSWORD_FILE" ] || { echo "$DIR holds only half of a key. Restore it from your backup."; exit 1; }
  echo "Using the key already in $DIR"
else
  mkdir -p "$DIR"
  WORK="$(mktemp -d "$DIR/.new.XXXXXX")"
  trap 'rm -rf "$WORK"' EXIT
  openssl rand -hex 32 > "$WORK/password.txt"
  openssl req -x509 -newkey rsa:4096 -sha256 -days 10950 -nodes -subj "/CN=FrozenOpus" \
    -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2> /dev/null
  openssl pkcs12 -export -name frozenopus -inkey "$WORK/key.pem" -in "$WORK/cert.pem" \
    -out "$WORK/key.p12" -passout "file:$WORK/password.txt"
  mv "$WORK/password.txt" "$PASSWORD_FILE"
  mv "$WORK/key.p12" "$KEYSTORE"
  echo "Made a new signing key in $DIR"
fi

SIGNER="$(openssl pkcs12 -in "$KEYSTORE" -passin "file:$PASSWORD_FILE" -nokeys -clcerts 2> /dev/null \
  | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')"
[[ "$SIGNER" =~ ^[0-9a-f]{64}$ ]] || { echo "Couldn't read the key in $DIR."; exit 1; }
echo "Signer SHA-256: $SIGNER"

if ! command -v gh > /dev/null || ! gh auth status > /dev/null 2>&1; then
  echo "The key is ready. Install https://cli.github.com, run: gh auth login"
  echo "and then run this script again to send the key to GitHub."
  exit 2
fi

PINNED="$(gh variable list --repo "$REPO" --env "$ENVIRONMENT" --json name,value \
  --jq '.[] | select(.name == "FROZENOPUS_SIGNER_SHA256").value' 2> /dev/null || true)"
if [ -n "$PINNED" ] && [ "$PINNED" != "$SIGNER" ]; then
  echo "GitHub already uses a different key ($PINNED). Nothing was changed; restore that key instead."
  exit 1
fi

# Signing waits for the owner's click on every release.
OWNER_ID="$(gh api user --jq .id)"
gh api -X PUT "repos/$REPO/environments/$ENVIRONMENT" --input - > /dev/null <<EOF
{"reviewers":[{"type":"User","id":$OWNER_ID}],"deployment_branch_policy":null}
EOF
base64 < "$KEYSTORE" | tr -d '\n' | gh secret set FROZENOPUS_KEYSTORE_B64 --repo "$REPO" --env "$ENVIRONMENT"
tr -d '\n' < "$PASSWORD_FILE" | gh secret set FROZENOPUS_KEYSTORE_PASSWORD --repo "$REPO" --env "$ENVIRONMENT"
gh variable set FROZENOPUS_SIGNER_SHA256 --repo "$REPO" --env "$ENVIRONMENT" --body "$SIGNER"
echo "GitHub has the signing key. Back up $DIR somewhere safe and private."
