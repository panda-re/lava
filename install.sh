#!/bin/bash

set -ex

# shellcheck disable=SC2034
sudo=""
if [ $EUID -ne 0 ]; then
  SUDO=sudo
fi

progress() {
  echo
  echo -e "\e[32m[lava_install]\e[0m \e[1m$1\e[0m"
}

CAPSTONE_VERSION="5.0.5"
CMAKE_INSTALL_PREFIX="${CMAKE_INSTALL_PREFIX:-/usr}"
# SKIP_DEPS=1: skip apt/dpkg dependency installs (they need root); use once deps are installed.
SKIP_DEPS="${SKIP_DEPS:-0}"

if [ "$SKIP_DEPS" != 1 ]; then
  . /etc/os-release
  dep_base="./dependencies/${ID:?Missing ID in /etc/os-release}_${VERSION_ID:?Missing VERSION_ID in /etc/os-release}"
  for dependency_file in "${dep_base}_base.txt" "${dep_base}_build.txt"; do
    if [ ! -f "$dependency_file" ]; then
      echo "Missing dependency list for $ID $VERSION_ID: $dependency_file" >&2
      exit 1
    fi
  done

  $SUDO apt-get -qq update
  # shellcheck disable=SC2046
  DEBIAN_FRONTEND=noninteractive $SUDO apt-get -y install --no-install-recommends curl jq \
    $(grep -h -o '^[^#]*' "${dep_base}_base.txt" "${dep_base}_build.txt")

  # Check if capstone is installed
  if ! dpkg -l | grep -q libcapstone; then
    curl -LJ -o /tmp/libcapstone-dev_${CAPSTONE_VERSION}_amd64.deb https://github.com/capstone-engine/capstone/releases/download/${CAPSTONE_VERSION}/libcapstone-dev_${CAPSTONE_VERSION}_amd64.deb
    $SUDO dpkg -i /tmp/libcapstone-dev_${CAPSTONE_VERSION}_amd64.deb
    rm -rf /tmp/libcapstone-dev_${CAPSTONE_VERSION}_amd64.deb
  fi

  # TODO: ideally should point to panda-re, but messlab will have to do...
  # Check if pandare is installed
  if ! dpkg -l | grep -q pandare; then
    echo "pandare is not installed. Installing now..."
    panda_package="pandare_${VERSION_ID}.deb"
    curl -LJ -o "/tmp/$panda_package" "https://github.com/messlabnyu/panda/releases/latest/download/$panda_package"
    $SUDO apt-get -y install "/tmp/$panda_package"
    rm "/tmp/$panda_package"
  else
    echo "pandare is already installed."
  fi

  # TODO: Switch to panda-re libhc when available
  # Check if libhc is installed
  if ! dpkg -l | grep -q libhc-dev; then
    release_url=$(curl --fail --silent --show-error --location --retry 5 \
      --output /dev/null --write-out '%{url_effective}' \
      https://github.com/AndrewQuijano/libhc/releases/latest) || exit 1

    LIBHC_VERSION=${release_url##*/}
    LIBHC_TAG=${LIBHC_VERSION#v}

    curl --fail --show-error --location --retry 5 \
      --output /tmp/libhc-dev_all.deb \
      "https://github.com/AndrewQuijano/libhc/releases/download/${LIBHC_VERSION}/libhc-dev_${LIBHC_TAG}_all.deb" \
      || exit 1

    $SUDO apt-get -y install /tmp/libhc-dev_all.deb
    rm /tmp/libhc-dev_all.deb
  else
    echo "libhc is already installed."
  fi
  progress "Installed build dependencies"
else
  progress "SKIP_DEPS=1: skipping build dependencies"
fi

progress "Configure lavaTool"
# Start clean: a stale build tree or ODB/protobuf output can get repackaged as-is
rm -rf "./tools/build" "./tools/lavaODB/generated"
cmake -B"./tools/build" \
      -H"./tools" \
      -DCMAKE_INSTALL_PREFIX="$CMAKE_INSTALL_PREFIX" \
      -DCMAKE_BUILD_TYPE=Release \
      -DLAVA_ENABLE_COVERAGE="${LAVA_ENABLE_COVERAGE:-OFF}"

progress "Compiling lavaTool"
cmake --build "./tools/build" --parallel "$(nproc)" --config Release
if [ "$CMAKE_INSTALL_PREFIX" = /usr ]; then
  pushd ./tools/build
  cpack -G DEB
  # --reinstall: the package version is always 0.0.0, so apt may otherwise skip it
  $SUDO apt-get install --reinstall ./lava*.deb
  popd
else
  # Non-system prefix (e.g. ~/.local): no .deb, no root. Keep the file list outside tools/build
  # (wiped on every run) so this install can be removed later:
  #   xargs rm -f < "$CMAKE_INSTALL_PREFIX/share/lava/install_manifest.txt"
  cmake --install "./tools/build"
  mkdir -p "$CMAKE_INSTALL_PREFIX/share/lava"
  cp "./tools/build/install_manifest.txt" "$CMAKE_INSTALL_PREFIX/share/lava/install_manifest.txt"
fi

progress "Installed LAVA"

# Two installs (the lava .deb in /usr and a prefix install) shadow each other by PATH order.
for tool in lavaTool lavaFnTool lavaInitTool duasan; do
  # readlink -f: /bin is a symlink to /usr/bin on Ubuntu, so which -a lists that copy twice
  copies=$(which -a "$tool" | xargs -r readlink -f | sort -u)
  if [ "$(echo "$copies" | grep -c .)" -gt 1 ]; then
    echo "WARNING: more than one $tool on PATH, using $(command -v "$tool"):"
    echo "$copies"
  fi
done
