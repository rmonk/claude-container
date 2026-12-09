# The egress proxy: mitmproxy plus the addon that enforces egress/egress.toml (egress.py), built
# and published like the claude and gate images (ghcr.io/rmonk/claude-proxy). The tests run
# during the build, so an image with a broken addon is never pushed. To build it locally:
#
#   podman build --pull -t ghcr.io/rmonk/claude-proxy:latest proxy/
#
ARG MITMPROXY_VERSION=12.3.1
FROM docker.io/mitmproxy/mitmproxy:${MITMPROXY_VERSION}

ENV PYTHONDONTWRITEBYTECODE=1 \
    # Otherwise the connection log (every host claude reaches) sits in a buffer.
    PYTHONUNBUFFERED=1

# Security fixes the base image lacks:
# - Debian updates newer than the mitmproxy release (glibc, openssl, zlib, ...).
# - pyasn1 (an ldap3 dependency) raised to a fixed release; still within ldap3's range.
# - tornado removed: only mitmweb uses it (this runs mitmdump), and mitmproxy pins it
#   below the fixed release.
# - pip removed last, with its vendored urllib3, msgpack and pkg_resources; nothing installs
#   packages at runtime.
# `mitmdump --version` checks mitmproxy still imports cleanly.
RUN apt-get update \
 && apt-get upgrade -y \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir 'pyasn1==0.6.5' \
 && pip uninstall -y tornado \
 && pip uninstall -y pip \
 && mitmdump --version

COPY egress.py test_egress.py /opt/egress/
RUN cd /opt/egress && python3 -m unittest -v test_egress && rm test_egress.py
COPY --chmod=755 entrypoint.sh /usr/local/bin/egress-proxy

# Starts as root to publish the CA certificate, then drops to the mitmproxy user.
ENTRYPOINT ["/usr/local/bin/egress-proxy"]
