# files.acme.lab (10.88.2.40): an up-to-date Debian 12 file server. Its banner says
# "OpenSSH 9.2p1 Debian-2+deb12u..." - and by that upstream version alone, NVD lists
# flaws like regreSSHion (CVE-2024-6387) that Debian has long fixed by backports,
# without changing "9.2p1". A version-only scanner reports them as real. ZuesScan must
# call them tentative (a distribution package), and withdraw them once it logs in with
# the audit key and reads the installed package against the Debian security tracker.
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && mkdir -p /run/sshd \
 && useradd --create-home --shell /bin/sh audit \
 && passwd -l audit
# The host key and the audit user's public key come from the lab's key volume (made by
# the `keys` service of compose.acme.yaml), so that the scanner can know the host key
# in advance: no trust on first use.
COPY sshd_config /etc/ssh/sshd_config.d/acme.conf
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
