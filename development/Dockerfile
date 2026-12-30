ARG NETBOX_VERSION=v4.5.5
FROM netboxcommunity/netbox:${NETBOX_VERSION}

# The netbox-branching version for this NetBox: 1.1.3 supports 4.4 to 4.6, 1.2.x only 4.7. "latest" for the newest
# release, "none" to leave it out.
ARG BRANCHING_VERSION=1.1.3

# Installing from source proves the package metadata and package data are complete. docker-compose.yml also mounts the
# working copy over PYTHONPATH so code changes apply after a container restart without a rebuild.
COPY pyproject.toml README.md MANIFEST.in /opt/netbox-drift/
COPY netbox_drift /opt/netbox-drift/netbox_drift
RUN /usr/local/bin/uv pip install --python /opt/netbox/venv/bin/python --no-cache "/opt/netbox-drift[all]" \
    && if [ "$BRANCHING_VERSION" != "none" ]; then \
        /usr/local/bin/uv pip install --python /opt/netbox/venv/bin/python --no-cache \
            "netboxlabs-netbox-branching$([ "$BRANCHING_VERSION" = "latest" ] || echo "==$BRANCHING_VERSION")"; \
    fi
