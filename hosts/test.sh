#!/bin/sh
set -eu
image=agent-sudo-lab:$$
docker build -q --build-arg OS="${1:-ubuntu:24.04}" -t "$image" -f hosts/Dockerfile .
trap 'docker image rm "$image" >/dev/null' EXIT
docker run --init --rm -e AGENT_SUDO_TEST_USER --hostname lab-node --network none "$image"
