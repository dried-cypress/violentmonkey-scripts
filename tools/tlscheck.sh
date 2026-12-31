#!/usr/bin/env bash
# Certificate and post-quantum key exchange check. PQC needs OpenSSL 3.5+.
set -euo pipefail
host=${1:?usage: tlscheck.sh host [port]}
port=${2:-443}
connect() { openssl s_client -connect "$host:$port" -servername "$host" "$@" </dev/null 2>&1; }

out=$(connect) || { echo "Connection failed"; exit 1; }
echo "$out" | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
echo "$out" | openssl x509 -noout -text | grep -E 'Signature Algorithm|Public-Key' | head -3
echo "$out" | grep -E 'Protocol|Cipher|Verify return code' | sort -u

if ! openssl list -tls-groups 2>/dev/null | grep -q X25519MLKEM768; then
  echo "PQC: not tested (this OpenSSL lacks X25519MLKEM768)"
elif connect -groups X25519MLKEM768 >/dev/null; then
  echo "PQC: X25519MLKEM768 supported"
else
  echo "PQC: X25519MLKEM768 handshake failed"
fi
