#!/usr/bin/env bash
set -euo pipefail

version="${TBB_VERSION:-15.0.17}"
lang="${TBB_LANG:-en-US}"
arch="${TBB_ARCH:-linux-x86_64}"
base_dir="${TBB_BASE_DIR:-/home/vagrant/wfdef-lab/tbb}"
downloads_dir="${base_dir}/downloads"
template_dir="${base_dir}/template"
archive="${downloads_dir}/tor-browser-${arch}-${version}.tar.xz"
url="https://dist.torproject.org/torbrowser/${version}/tor-browser-${arch}-${version}.tar.xz"
gecko_archive="${downloads_dir}/geckodriver-${arch}-${version}.tar.xz"
gecko_url="https://dist.torproject.org/torbrowser/${version}/geckodriver-${arch}-${version}.tar.xz"

export DEBIAN_FRONTEND=noninteractive

dpkg --configure -a || true
apt-get update
apt-get install -y --no-install-recommends \
  ca-certificates curl wget tar xz-utils rsync python3 python3-pip \
  xvfb xauth dbus-x11 \
  libgtk-3-0 libdbus-glib-1-2 libasound2 libxt6 libx11-xcb1 libnss3 libxss1 \
  libatk-bridge2.0-0 libdrm2 libgbm1 libegl1 libgl1 libglx-mesa0 \
  libxdamage1 libxrandr2 libpangocairo-1.0-0 \
  fonts-dejavu fonts-liberation

python3 -m pip install --upgrade selenium

mkdir -p "$downloads_dir" "$template_dir"
chown -R vagrant:vagrant "$base_dir"

if [ ! -f "$archive" ]; then
  sudo -u vagrant wget -O "$archive" "$url"
fi

if [ ! -d "${template_dir}/tor-browser" ]; then
  tmp_extract="${base_dir}/extract-tmp"
  rm -rf "$tmp_extract"
  mkdir -p "$tmp_extract"
  chown -R vagrant:vagrant "$tmp_extract"
  sudo -u vagrant tar -C "$tmp_extract" -xf "$archive"
  extracted="$(find "$tmp_extract" -maxdepth 1 -type d -name 'tor-browser*' | head -n 1)"
  if [ -z "$extracted" ]; then
    echo "Tor Browser archive did not contain tor-browser directory" >&2
    exit 1
  fi
  rm -rf "${template_dir}/tor-browser"
  mv "$extracted" "${template_dir}/tor-browser"
  chown -R vagrant:vagrant "${template_dir}/tor-browser"
  rm -rf "$tmp_extract"
fi

if [ ! -f "$gecko_archive" ]; then
  sudo -u vagrant wget -O "$gecko_archive" "$gecko_url"
fi

gecko_dir="${base_dir}/geckodriver"
mkdir -p "$gecko_dir"
chown -R vagrant:vagrant "$gecko_dir"
if [ ! -x "${gecko_dir}/geckodriver" ]; then
  sudo -u vagrant tar -C "$gecko_dir" -xf "$gecko_archive"
  chmod +x "${gecko_dir}/geckodriver"
fi

chown -R vagrant:vagrant "$base_dir"

cat <<EOF_INFO
TBB_VERSION=${version}
TBB_URL=${url}
TBB_TEMPLATE=${template_dir}/tor-browser
GECKODRIVER=${gecko_dir}/geckodriver
EOF_INFO
