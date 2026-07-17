#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

cat >/etc/apt/apt.conf.d/99-force-ipv4 <<'EOF_APT'
Acquire::ForceIPv4 "true";
EOF_APT

if [ -f /etc/apt/sources.list ]; then
  sed -i \
    -e 's#https://mirrors.edge.kernel.org/ubuntu#http://mirrors.digitalocean.com/ubuntu#g' \
    -e 's#http://mirrors.edge.kernel.org/ubuntu#http://mirrors.digitalocean.com/ubuntu#g' \
    /etc/apt/sources.list
fi

apt-get update
apt-get install -y ca-certificates curl wget gnupg apt-transport-https \
  netcat-openbsd procps psmisc iproute2 tcpdump libcap2-bin tar gzip coreutils

codename="$(. /etc/os-release && printf '%s' "$VERSION_CODENAME")"
wget -qO- https://deb.torproject.org/torproject.org/A3C4F0F979CAA22CDBA8F512EE8CBC9E886DDD89.asc \
  | gpg --dearmor >/usr/share/keyrings/deb.torproject.org-keyring.gpg

cat >/etc/apt/sources.list.d/tor.sources <<EOF_TOR_SOURCES
Types: deb
URIs: https://deb.torproject.org/torproject.org/
Suites: ${codename}
Components: main
Signed-By: /usr/share/keyrings/deb.torproject.org-keyring.gpg
EOF_TOR_SOURCES

apt-get update
apt-get install -y tor deb.torproject.org-keyring

mkdir -p /home/vagrant/wfdef-lab/results
chown -R vagrant:vagrant /home/vagrant/wfdef-lab

chmod +x /wfdef/obfs4proxy/obfs4proxy
setcap cap_net_raw,cap_net_admin=eip "$(command -v tcpdump)" 2>/dev/null || true
