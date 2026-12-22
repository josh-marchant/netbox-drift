ARG NETBOX_VERSION=v4.5.5
FROM netboxcommunity/netbox:${NETBOX_VERSION}

# Installing from source proves the package metadata and package data are complete. docker-compose.yml also mounts the
# working copy over PYTHONPATH so code changes apply after a container restart without a rebuild.
ARG WITH_BRANCHING=true
COPY pyproject.toml README.md MANIFEST.in /opt/netbox-drift/
COPY netbox_drift /opt/netbox-drift/netbox_drift
RUN /usr/local/bin/uv pip install --python /opt/netbox/venv/bin/python --no-cache "/opt/netbox-drift[all]" \
    && if [ "$WITH_BRANCHING" = "true" ]; then \
        /usr/local/bin/uv pip install --python /opt/netbox/venv/bin/python --no-cache netboxlabs-netbox-branching==1.1.3; \
    fi
