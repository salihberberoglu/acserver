#!/bin/bash
# TLS Certificate Generation Script for License Server
# Run this script on your Linux server to generate self-signed certificates

set -e

OUTPUT_DIR="${1:-./config}"
DAYS_VALID=3650  # 10 years
CN="${2:-license-server}"

echo "============================================"
echo "  TLS Certificate Generator"
echo "============================================"
echo ""
echo "Output directory: $OUTPUT_DIR"
echo "Common Name: $CN"
echo "Validity: $DAYS_VALID days"
echo ""

# Create output directory if it doesn't exist
mkdir -p "$OUTPUT_DIR"

# Generate private key and certificate
openssl req -x509 -nodes -days $DAYS_VALID -newkey rsa:2048 \
    -keyout "$OUTPUT_DIR/server.key" \
    -out "$OUTPUT_DIR/server.crt" \
    -subj "/CN=$CN"

# Set proper permissions
chmod 600 "$OUTPUT_DIR/server.key"
chmod 644 "$OUTPUT_DIR/server.crt"

echo ""
echo "============================================"
echo "  Certificate Generated Successfully!"
echo "============================================"
echo ""
echo "Files created:"
echo "  - $OUTPUT_DIR/server.crt (public certificate)"
echo "  - $OUTPUT_DIR/server.key (private key)"
echo ""
echo "IMPORTANT: Copy the certificate content below to"
echo "J3LueAC/Net/CACertificate.h for client verification:"
echo ""
echo "-----BEGIN CERTIFICATE CONTENT-----"
cat "$OUTPUT_DIR/server.crt"
echo "-----END CERTIFICATE CONTENT-----"
echo ""
echo "Remember to update config.json with the correct paths!"
