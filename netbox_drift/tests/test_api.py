"""Ingestion API, REST endpoints and actions, metrics and GraphQL."""
import gzip
import json
from unittest import mock

from django.urls import reverse
from rest_framework.test import APIClient

from dcim.models import Interface
from users.models import Token
from utilities.testing import TestCase

from ..models import Credential, DataSource, Deviation, Snapshot
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source

API = "plugins-api:netbox_drift-api"


def queued():
    return mock.patch("netbox_drift.ingestion.loader.queue_processing", return_value=None)


@drift_settings(ingest_rate_per_minute=1000)
class IngestionAPITests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(name="ansible", type="external", authoritative=True)
        self.token = self.source.generate_token()
        self.source.save()
        self.api = APIClient()
        self.api.credentials(HTTP_AUTHORIZATION=f"Bearer {self.token}")

    def post(self, name, body, args=(), raw=False, **extra):
        data = body if raw else json.dumps(body)
        return self.api.post(reverse(f"{API}:{name}", args=args), data=data, content_type="application/json", **extra)

    def test_token_is_hashed_and_scoped(self):
        self.assertNotIn(self.token, json.dumps(self.source.serialize_object()))
        self.assertNotEqual(self.source.token_hash, self.token)
        anonymous = APIClient()
        self.assertEqual(anonymous.post(reverse(f"{API}:ingest"), {}, format="json").status_code, 401)
        bad = APIClient()
        bad.credentials(HTTP_AUTHORIZATION="Bearer drift_wrong")
        self.assertEqual(bad.post(reverse(f"{API}:ingest"), {}, format="json").status_code, 401)
        # A NetBox user token is not an ingestion token.
        user_token = Token.objects.create(user=self.user)
        other = APIClient()
        other.credentials(HTTP_AUTHORIZATION=f"Token {user_token.key}" if hasattr(user_token, "key") else "Token x")
        self.assertIn(other.post(reverse(f"{API}:ingest"), {}, format="json").status_code, (401, 403))
        self.source.enabled = False
        self.source.save()
        self.assertEqual(self.post("ingest", device_envelope(self.fx)).status_code, 403)

    def test_single_shot_idempotent_and_processed(self):
        with queued() as queue:
            response = self.post("ingest", device_envelope(self.fx, key="k1"))
            self.assertEqual(response.status_code, 202, response.content)
            self.assertEqual(queue.call_count, 1)
            again = self.post("ingest", device_envelope(self.fx, key="k1"))
            self.assertEqual(again.status_code, 200)
            self.assertEqual(again.json()["snapshot_id"], response.json()["snapshot_id"])
            self.assertEqual(queue.call_count, 1)
        snapshot = Snapshot.objects.get(pk=response.json()["snapshot_id"])
        self.assertEqual(snapshot.observations.count(), len(device_envelope(self.fx)["observations"]))
        status = self.api.get(response.json()["status_url"])
        self.assertEqual(status.json()["status"], "queued")

    def test_real_enqueue_creates_job(self):
        from core.models import Job

        response = self.post("ingest", device_envelope(self.fx, key="real-job"))
        self.assertEqual(response.status_code, 202, response.content)
        snapshot = Snapshot.objects.get(pk=response.json()["snapshot_id"])
        job = Job.objects.get(pk=snapshot.job_id)
        self.assertEqual(job.object, snapshot)
        self.assertEqual(job.name, "Drift: process snapshot")

    def test_validation_errors_have_pointers(self):
        envelope = device_envelope(self.fx)
        envelope["observations"][1]["key"] = {"nope": 1}
        response = self.post("ingest", envelope)
        self.assertEqual(response.status_code, 400)
        self.assertTrue(any(e["pointer"].startswith("/observations/1/key") for e in response.json()["errors"]))
        envelope = device_envelope(self.fx)
        envelope["observations"].append({"type": "toaster", "key": {"x": 1}})
        self.assertEqual(self.post("ingest", envelope).status_code, 400)
        envelope = device_envelope(self.fx)
        envelope["observations"][2]["parent"] = "missing-ref"
        self.assertEqual(self.post("ingest", envelope).status_code, 400)

    def test_unknown_fields_are_warnings(self):
        envelope = device_envelope(self.fx, key="warn")
        envelope["observations"][0]["data"]["colour"] = "blue"
        with queued():
            response = self.post("ingest", envelope)
        self.assertEqual(response.status_code, 202)
        self.assertEqual(response.json()["warnings"][0]["pointer"], "/observations/0/data/colour")

    def test_gzip_and_size_limit(self):
        body = gzip.compress(json.dumps(device_envelope(self.fx, key="gz")).encode())
        with queued():
            response = self.api.post(reverse(f"{API}:ingest"), data=body, content_type="application/json",
                                     HTTP_CONTENT_ENCODING="gzip")
        self.assertEqual(response.status_code, 202, response.content)
        with drift_settings(ingest_max_bytes=200):
            self.assertEqual(self.post("ingest", device_envelope(self.fx, key="big")).status_code, 413)
            bomb = gzip.compress(b"[" + b"0," * 10000 + b"0]")
            response = self.api.post(reverse(f"{API}:ingest"), data=bomb, content_type="application/json",
                                     HTTP_CONTENT_ENCODING="gzip")
            self.assertEqual(response.status_code, 413)

    def test_chunked_flow(self):
        envelope = device_envelope(self.fx, key="chunked")
        observations = envelope.pop("observations")
        opened = self.post("ingest-snapshots", envelope)
        self.assertEqual(opened.status_code, 201, opened.content)
        sid = opened.json()["snapshot_id"]
        half = len(observations) // 2
        # Parents in batch 2 may refer to refs from batch 1.
        self.assertEqual(self.post("ingest-observations", {"observations": observations[:half]}, args=[sid])
                         .status_code, 202)
        self.assertEqual(self.post("ingest-observations", {"observations": observations[half:]}, args=[sid])
                         .status_code, 202)
        with queued() as queue:
            committed = self.post("ingest-commit", {}, args=[sid])
            self.assertEqual(committed.status_code, 202)
            queue.assert_called_once()
        snapshot = Snapshot.objects.get(pk=sid)
        self.assertEqual(snapshot.observations.count(), len(observations))
        self.assertEqual(snapshot.observations.exclude(parent_ref="").filter(parent__isnull=True).count(), 0)
        self.assertEqual(self.post("ingest-observations", {"observations": observations[:1]}, args=[sid]).status_code,
                         409)
        with drift_settings(ingest_batch_max=1):
            opened = self.post("ingest-snapshots", {**envelope, "idempotency_key": "c2"}).json()["snapshot_id"]
            self.assertEqual(self.post("ingest-observations", {"observations": observations[:2]}, args=[opened])
                             .status_code, 413)
        aborted = self.api.delete(reverse(f"{API}:ingest-snapshot", args=[opened]))
        self.assertEqual(aborted.status_code, 204)
        self.assertEqual(Snapshot.objects.get(pk=opened).status, "aborted")

    def test_other_source_cannot_touch_snapshot(self):
        other = DataSource.objects.create(name="other", type="external")
        snapshot = Snapshot.objects.create(data_source=other, status="open")
        self.assertEqual(self.api.get(reverse(f"{API}:ingest-snapshot", args=[snapshot.pk])).status_code, 404)

    def test_rate_limit_ip_and_https(self):
        with drift_settings(ingest_rate_per_minute=2):
            from django.core.cache import cache

            cache.clear()
            codes = [self.api.get(reverse(f"{API}:ingest-snapshot", args=[999999])).status_code for _ in range(3)]
            self.assertEqual(codes[-1], 429)
        self.source.token_allowed_networks = ["192.0.2.0/24"]
        self.source.save()
        self.assertEqual(self.post("ingest", device_envelope(self.fx)).status_code, 403)
        self.source.token_allowed_networks = []
        self.source.save()
        with drift_settings(ingest_require_https=True):
            self.assertEqual(self.post("ingest", device_envelope(self.fx)).status_code, 403)

    def test_schema_endpoint_is_public(self):
        response = APIClient().get(reverse(f"{API}:ingest-schema"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["properties"]["schema_version"]["const"], "1.0")


@drift_settings()
class RestAPITests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.user.is_superuser = True
        self.user.save()
        self.api = APIClient()
        self.api.force_authenticate(self.user)
        self.source = make_source()

        def mtu(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        ingest_and_process(self.source, device_envelope(self.fx, key="api", mutate=mtu))
        self.deviation = Deviation.objects.get(field="mtu")

    def test_list_endpoints(self):
        for name in ("datasource", "sitemapping", "vnetmapping", "credential", "credentialassignment", "snapshot", "observation",
                     "checkdefinition", "compliancerule", "deviation", "deviationevent", "suppression", "alertrule",
                     "alertrecipient", "notificationlog", "remediationrun", "emailsettings", "driftsettings"):
            response = self.api.get(reverse(f"{API}:{name}-list"))
            self.assertEqual(response.status_code, 200, (name, response.content[:300]))
        response = self.api.get(reverse(f"{API}:deviation-list") + "?field=mtu&status=open&min_severity=low")
        self.assertEqual(response.json()["count"], 1)
        self.assertEqual(response.json()["results"][0]["netbox_object"]["id"], self.deviation.netbox_object_id)

    def test_credential_assignment_by_device_filter(self):
        credential = Credential.objects.create(name="filter-cred", type="snmp_v2c")
        url = reverse(f"{API}:credentialassignment-list")
        response = self.api.post(url, {"credential": credential.pk, "device_filter": {"role_id": [self.fx.role.pk]}},
                                 format="json")
        self.assertEqual(response.status_code, 201, response.content)
        body = response.json()
        self.assertEqual((body["scope_type"], body["scope"], body["device_filter"]),
                         (None, None, {"role_id": [self.fx.role.pk]}))
        neither = self.api.post(url, {"credential": credential.pk}, format="json")
        self.assertEqual(neither.status_code, 400, neither.content)
        invalid = self.api.post(url, {"credential": credential.pk, "device_filter": {"role_id": ["not-a-number"]}},
                                format="json")
        self.assertEqual(invalid.status_code, 400, invalid.content)

    def test_credential_secrets_write_only(self):
        response = self.api.post(reverse(f"{API}:credential-list"), {
            "name": "api-cred", "type": "ssh_password", "username": "netops", "password": "never-returned-pw"},
            format="json")
        self.assertEqual(response.status_code, 201, response.content)
        self.assertNotIn("never-returned-pw", response.content.decode())
        self.assertTrue(response.json()["secret_set"])
        detail = self.api.get(reverse(f"{API}:credential-detail", args=[response.json()["id"]]))
        self.assertNotIn("never-returned-pw", detail.content.decode())
        self.assertNotIn("ciphertext", detail.json())
        bad = self.api.post(reverse(f"{API}:credential-list"), {"name": "x", "type": "snmp_v2c", "password": "p"},
                            format="json")
        self.assertEqual(bad.status_code, 400)
        credential = Credential.objects.get(name="api-cred")
        test = self.api.post(reverse(f"{API}:credential-test-access", args=[credential.pk]))
        self.assertTrue(test.json()["success"])

    def test_credential_moved_to_a_vault_writes_there(self):
        """Storage details and a secret in one request: the secret goes to the new backend, not the old one."""
        credential = Credential(name="move", type="http_basic", backend="local")
        credential.set_secrets({"password": "old-pw"})
        credential.save()
        url = reverse(f"{API}:credential-detail", args=[credential.pk])
        body = {"backend": "azure_reference", "vault_name": "kv-one", "vault_secret_name": "sw", "password": "new-pw"}
        with mock.patch("netbox_drift.secrets.backends.AzureReferenceBackend.set") as write:
            response = self.api.patch(url, body, format="json")
        self.assertEqual(response.status_code, 200, response.content)
        write.assert_called_once_with(mock.ANY, {"password": "new-pw"})
        credential.refresh_from_db()
        self.assertEqual((credential.backend, credential.ciphertext), ("azure_reference", ""))

    def test_1password_credentials_are_read_only(self):
        body = {"name": "op", "type": "ssh_password", "backend": "onepassword_item", "vault_name": "Network",
                "vault_secret_name": "core switches"}
        url = reverse(f"{API}:credential-list")
        refused = self.api.post(url, {**body, "password": "typed-pw"}, format="json")
        self.assertEqual(refused.status_code, 400)
        self.assertIn("only reads from 1Password", refused.content.decode())
        self.assertNotIn("typed-pw", refused.content.decode())
        self.assertEqual(self.api.post(url, body, format="json").status_code, 201)

    def test_token_rotation_endpoint(self):
        external = DataSource.objects.create(name="ext", type="external")
        response = self.api.post(reverse(f"{API}:datasource-rotate-token", args=[external.pk]))
        self.assertEqual(response.status_code, 201)
        token = response.json()["token"]
        self.assertTrue(token.startswith("drift_"))
        listing = self.api.get(reverse(f"{API}:datasource-detail", args=[external.pk])).json()
        self.assertTrue(listing["token_set"])
        self.assertNotIn(token, json.dumps(listing))

    def test_deviation_actions(self):
        url = reverse(f"{API}:deviation-acknowledge", args=[self.deviation.pk])
        self.assertEqual(self.api.post(url, {"note": "on it", "assigned_to": self.user.pk}, format="json")
                         .json()["status"], "acknowledged")
        dismissed = self.api.post(reverse(f"{API}:deviation-dismiss", args=[self.deviation.pk]), {}, format="json")
        self.assertEqual(dismissed.status_code, 400)  # reason required
        self.assertEqual(self.api.post(reverse(f"{API}:deviation-list"), {}, format="json").status_code, 400)
        # Deleting would only lose history: the next snapshot detects it again.
        self.assertEqual(self.api.delete(reverse(f"{API}:deviation-detail", args=[self.deviation.pk])).status_code,
                         405)

    def test_check_api_is_locked_down(self):
        from ..models import CheckDefinition

        check = CheckDefinition.objects.get(slug="interface-fields")
        url = reverse(f"{API}:checkdefinition-detail", args=[check.pk])
        created = self.api.post(reverse(f"{API}:checkdefinition-list"),
                                {"name": "x", "slug": "x", "object_type": "device", "kind": "mismatch"}, format="json")
        self.assertEqual(created.status_code, 405)
        self.assertEqual(self.api.delete(url).status_code, 405)
        read = self.api.get(url).json()
        self.assertEqual(read["area"], "interfaces")
        self.api.patch(url, {"kind": "missing", "name": "renamed"}, format="json")  # read-only: ignored
        check.refresh_from_db()
        self.assertEqual((check.kind, check.name), ("mismatch", "Interface settings differ"))
        fields = read["fields"]
        changed = [dict(f, comparator="iexact") if f["field"] == "mtu" else f for f in fields]
        self.assertEqual(self.api.patch(url, {"fields": changed}, format="json").status_code, 400)
        all_off = [dict(f, enabled=False) for f in fields]
        self.assertEqual(self.api.patch(url, {"fields": all_off}, format="json").status_code, 400)
        params = self.api.patch(url, {"parameters": {"ignore_regex": ["x"]}}, format="json")
        self.assertEqual(params.status_code, 400)
        undocumented = CheckDefinition.objects.get(slug="device-undocumented")
        scoped = self.api.patch(reverse(f"{API}:checkdefinition-detail", args=[undocumented.pk]),
                                {"scope_filter": {"site_id": [self.fx.site.pk]}}, format="json")
        self.assertEqual(scoped.status_code, 400, scoped.content)
        # Turning a check off through the API closes its open deviations, as the UI does.
        off = self.api.patch(url, {"enabled": False}, format="json")
        self.assertEqual(off.status_code, 200, off.content)
        self.deviation.refresh_from_db()
        self.assertEqual(self.deviation.status, "resolved")

    def test_apply_and_bulk_apply(self):
        from .. import branching

        payload = {"dry_run": True}
        if branching.enabled():
            missing_target = self.api.post(reverse(f"{API}:deviation-apply", args=[self.deviation.pk]), payload,
                                           format="json")
            self.assertEqual(missing_target.status_code, 400)  # the user must choose live or branch
            payload["target"] = "live"
        dry = self.api.post(reverse(f"{API}:deviation-apply", args=[self.deviation.pk]), payload, format="json")
        self.assertEqual(dry.status_code, 200, dry.content)
        self.assertEqual(dry.json()["status"], "dry_run")
        payload["dry_run"] = False
        bulk = self.api.post(reverse(f"{API}:deviation-bulk-apply"), {**payload, "deviations": [self.deviation.pk]},
                             format="json")
        self.assertEqual(bulk.status_code, 200, bulk.content)
        self.assertEqual(bulk.json()["status"], "completed")
        self.assertEqual(Interface.objects.get(pk=self.deviation.netbox_object_id).mtu, 9000)
        unknown = self.api.post(reverse(f"{API}:deviation-bulk-apply"), {**payload, "deviations": [999999]},
                                format="json")
        self.assertEqual(unknown.status_code, 400)

    def test_permissions_enforced(self):
        self.user.is_superuser = False
        self.user.save()
        api = APIClient()
        api.force_authenticate(self.user)
        self.assertEqual(api.post(reverse(f"{API}:deviation-apply", args=[self.deviation.pk]), {"target": "live"},
                                  format="json").status_code, 403)
        self.assertEqual(api.get(reverse(f"{API}:metrics")).status_code, 403)

    def test_metrics(self):
        response = self.api.get(reverse(f"{API}:metrics"))
        self.assertEqual(response.status_code, 200)
        text = response.content.decode()
        self.assertIn('netbox_drift_deviations{status="open",kind="mismatch",severity="low"} 1', text)
        self.assertIn("netbox_drift_source_consecutive_failures", text)

    def test_graphql(self):
        query = """{ drift_deviation_list(filters: {field: {exact: "mtu"}}) { id kind status field_diffs
                     check_definition { slug } data_sources { name } }
                     drift_credential_list { name } }"""
        self.client.force_login(self.user)
        response = self.client.post("/graphql/", data=json.dumps({"query": query}), content_type="application/json")
        self.assertEqual(response.status_code, 200, response.content)
        data = response.json()
        self.assertNotIn("errors", data, data)
        rows = data["data"]["drift_deviation_list"]
        self.assertEqual(rows[0]["check_definition"]["slug"], "interface-fields")
        bad = self.client.post("/graphql/", data=json.dumps({"query": "{ drift_credential_list { ciphertext } }"}),
                               content_type="application/json")
        self.assertIn("errors", bad.json())  # secret columns are not part of the schema
