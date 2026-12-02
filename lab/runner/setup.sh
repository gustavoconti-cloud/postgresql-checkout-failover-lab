#!/usr/bin/env bash
set -euo pipefail
umask 077

region=${1:-}
if [[ $# != 1 || ! $region =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ || $EUID != 0 ]]; then
    echo 'Usage: sudo bash setup.sh AWS_REGION' >&2
    exit 64
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
dnf -q -y install python3.11 python3.11-pip postgresql16 chrony
systemctl enable --now chronyd
python3.11 -m venv .venv
.venv/bin/python -m pip --disable-pip-version-check install -r requirements.txt

ca="rds-ca-${region}.pem"
ca_tmp=$(mktemp .rds-ca-XXXXXX)
trap 'rm -f -- "$ca_tmp"' EXIT
curl --fail --silent --show-error --proto '=https' --connect-timeout 5 --max-time 45 \
    "https://truststore.pki.rds.amazonaws.com/${region}/${region}-bundle.pem" \
    --output "$ca_tmp"
openssl crl2pkcs7 -nocrl -certfile "$ca_tmp" | openssl pkcs7 -print_certs -noout >/dev/null
mv -f -- "$ca_tmp" "$ca"
chmod 600 "$ca"
install -d -m 0700 /run/failover-lab
.venv/bin/python -c 'import platform, psycopg; print("Python", platform.python_version(), "psycopg", psycopg.__version__, "libpq", psycopg.pq.version())'
