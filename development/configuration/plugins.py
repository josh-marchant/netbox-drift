# Loaded by the NetBox image from /etc/netbox/config/. The drift KEK comes from DRIFT_KEK in development/.env.
import os
from importlib import import_module

# Only for generating migrations: docker compose run -e DRIFT_DEVELOPER=true ...
DEVELOPER = os.environ.get("DRIFT_DEVELOPER", "false") == "true"

PLUGINS = ["netbox_drift"]
PLUGINS_CONFIG = {
    "netbox_drift": {
        # Local development only: plain HTTP on 127.0.0.1. Production must keep HTTPS required.
        "ingest_require_https": os.environ.get("DRIFT_REQUIRE_HTTPS", "false") == "true",
        "public_url": os.environ.get("DRIFT_PUBLIC_URL", "http://127.0.0.1:8010"),
    },
}

if os.environ.get("ENABLE_BRANCHING", "true") == "true":
    from netbox_branching.utilities import DynamicSchemaDict

    PLUGINS.append("netbox_branching")  # must be last
    PLUGINS_CONFIG["netbox_branching"] = {"provision_workers": 1}
    DATABASES = DynamicSchemaDict(import_module("netbox.configuration.configuration").DATABASES)
    DATABASE_ROUTERS = ["netbox_branching.database.BranchAwareRouter"]
