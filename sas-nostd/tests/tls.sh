#!/usr/bin/env bash
# TLS integration test: builds the image with the `tls-probe` feature for each platform
# and checks that valid servers succeed and every bad certificate is rejected.
#   tests/tls.sh                 # linux/arm64 and linux/amd64
#   PLATFORMS=linux/arm64 tests/tls.sh
set -u
cd "$(dirname "$0")/.."
PLATFORMS="${PLATFORMS:-linux/arm64 linux/amd64}"
RESOLVER_IMAGE=nicolaka/netshoot

resolve() { docker run --rm "$RESOLVER_IMAGE" dig +short "$1" A | grep -E '^[0-9.]+$' | head -1; }

NORDVPN=$(resolve api.nordvpn.com)
IPINFO=$(resolve ipinfo.io)
BADSSL=$(resolve expired.badssl.com)
[ -n "$NORDVPN" ] && [ -n "$IPINFO" ] && [ -n "$BADSSL" ] || { echo "DNS resolution failed"; exit 2; }

CASES=(
  "api.nordvpn.com $NORDVPN /v1/servers/countries ok"
  "ipinfo.io $IPINFO /json ok"
  "expired.badssl.com $BADSSL / err=CertificateExpired"
  "wrong.host.badssl.com $BADSSL / err=NameMismatch"
  "self-signed.badssl.com $BADSSL / err=UnknownIssuer"
  "api.nordvpn.com $IPINFO /v1/servers/countries err=NameMismatch"
)

failures=0
for platform in $PLATFORMS; do
  image="sas-nostd:tls-probe-${platform#linux/}"
  docker buildx build -q --platform "$platform" --build-arg FEATURES=tls-probe -t "$image" --load . >/dev/null \
    || { echo "FAIL $platform: build"; failures=$((failures + 1)); continue; }
  for case in "${CASES[@]}"; do
    read -r host ip url_path expected <<<"$case"
    outcome=$(docker run --rm --platform "$platform" -e PROBE_HOST="$host" -e PROBE_IP="$ip" \
      -e PROBE_PATH="$url_path" "$image" https-get 2>&1 | cut -d' ' -f1)
    case "$outcome" in
      "$expected"*) echo "PASS $platform $host@$ip -> $outcome" ;;
      *) echo "FAIL $platform $host@$ip: expected $expected, got '$outcome'"; failures=$((failures + 1)) ;;
    esac
  done
done
[ "$failures" -eq 0 ]
