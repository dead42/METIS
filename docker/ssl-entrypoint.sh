#!/bin/sh
set -e

SSL_DIR="/etc/nginx/ssl"
CERT_FILE="$SSL_DIR/nginx.crt"
KEY_FILE="$SSL_DIR/nginx.key"

# Create SSL directory if it doesn't exist
mkdir -p "$SSL_DIR"

# Generate self-signed certificate if none exists
if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
    echo "============================================="
    echo " No SSL certificate found. Generating..."
    echo "============================================="
    
    # Build SAN — always include hostname and localhost
    SAN="DNS:${SSL_HOSTNAME:-metis},DNS:localhost,IP:127.0.0.1"
    # Include host machine IP if set (so browsers trust connections by IP)
    if [ -n "${HOST_IP:-}" ]; then
        SAN="${SAN},IP:${HOST_IP}"
        echo " Including Host IP in cert SAN: ${HOST_IP}"
    fi

    openssl req -x509 \
        -nodes \
        -days 365 \
        -newkey rsa:2048 \
        -keyout "$KEY_FILE" \
        -out "$CERT_FILE" \
        -subj "/C=US/ST=State/L=City/O=METIS/CN=${SSL_HOSTNAME:-metis}" \
        -addext "subjectAltName=${SAN}"
    
    chmod 600 "$KEY_FILE"
    chmod 644 "$CERT_FILE"
    
    echo "============================================="
    echo " Self-signed certificate generated!"
    echo " Valid for 365 days."
    echo " CN: ${SSL_HOSTNAME:-metis}"
    echo "============================================="
    echo ""
    echo " To replace with a real certificate, mount"
    echo " your .crt and .key files to:"
    echo "   $CERT_FILE"
    echo "   $KEY_FILE"
    echo " Then restart the container."
    echo "============================================="
else
    echo "SSL certificate found, using existing cert."
    # Show cert info
    openssl x509 -in "$CERT_FILE" -noout -subject -enddate 2>/dev/null || true
fi

# Start nginx
exec nginx -g "daemon off;"
