#!/bin/sh
set -eu
image=phone-sudo-lab:$$
docker build -q --build-arg OS="${1:-ubuntu:24.04}" -t "$image" -f hosts/Dockerfile .
trap 'docker image rm "$image" >/dev/null' EXIT
docker run --init --rm --hostname lab-node --network none "$image"
