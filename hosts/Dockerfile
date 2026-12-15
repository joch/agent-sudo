ARG OS=ubuntu:24.04
FROM ${OS}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends sudo procps python3 ca-certificates openssh-server openssh-client openssl
WORKDIR /fixture
COPY decisions.py ./
COPY hosts/privacy.py hosts/settings.py hosts/dispatch.py hosts/bootstrap.py hosts/install.sh hosts/remove.sh hosts/force hosts/test.py ./hosts/
CMD ["python3", "-u", "hosts/test.py"]
