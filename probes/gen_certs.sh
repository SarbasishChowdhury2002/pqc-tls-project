#!/usr/bin/env bash
# Fixed classical authentication material: ECDSA P-256 leaf from a private test root.
# Test-only keys.
set -euo pipefail
umask 077

PREFIX="${OPENSSL_PREFIX:-$HOME/pqc-tls-project/install/openssl-3.5.9}"

LIB=""
for d in lib64 lib; do
    if [ -z "$LIB" ] && [ -d "$PREFIX/$d" ]; then
        LIB="$PREFIX/$d"
    fi
done

[ -n "$LIB" ] || {
    echo "ERROR: No library directory under $PREFIX"
    exit 2
}

export LD_LIBRARY_PATH="$LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

OSSL="$PREFIX/bin/openssl"
OUT="${1:-certs}"

[ -x "$OSSL" ] || {
    echo "ERROR: OpenSSL executable not found: $OSSL"
    exit 2
}

mkdir -p "$OUT"
cd "$OUT"

echo "=== OpenSSL version ==="
"$OSSL" version -a

echo "=== Generating private test root ==="
"$OSSL" ecparam -name prime256v1 -genkey -noout -out root.key

"$OSSL" req -x509 -new -key root.key -sha256 -days 30 \
    -subj "/CN=Gate4 Test Root" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" \
    -out root.pem

echo "=== Generating ECDSA P-256 leaf ==="
"$OSSL" ecparam -name prime256v1 -genkey -noout -out leaf.key

"$OSSL" req -new -key leaf.key \
    -subj "/CN=probe.test" \
    -out leaf.csr

printf 'subjectAltName=DNS:probe.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > leaf.ext

"$OSSL" x509 -req -in leaf.csr \
    -CA root.pem -CAkey root.key -CAcreateserial \
    -sha256 -days 30 \
    -extfile leaf.ext \
    -out leaf.pem

echo "=== Certificate hashes ==="
sha256sum leaf.pem leaf.key root.pem | tee cert_hashes.sha256

echo "=== Private-key permissions ==="
stat -c '%a %n' root.key leaf.key

echo "=== Certificate generation successful ==="
echo "Certificate directory: $(pwd)"
