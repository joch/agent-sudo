ARG OS=ubuntu:24.04
FROM ${OS}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends sudo procps python3 python3-aiohttp python3-cryptography ca-certificates openssh-server openssh-client openssl
WORKDIR /fixture
COPY decisions.py discord_relay.py test_discord_relay.py ./
COPY hosts/privacy.py hosts/settings.py hosts/dispatch.py hosts/bootstrap.py hosts/install.sh hosts/remove.sh hosts/force hosts/test.py ./hosts/
CMD ["python3", "-u", "hosts/test.py"]
