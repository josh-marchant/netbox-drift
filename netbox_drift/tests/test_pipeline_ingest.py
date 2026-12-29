"""Ingestion limits, values that can't be stored, deep parent chains and overlapping chunked uploads."""
import gzip
import json
from unittest import mock

from django.urls import reverse
from rest_framework.test import APIClient

from utilities.testing import TestCase

from ..ingestion import loader
from ..models import DataSource, Snapshot
from .utils import Fixtures, device_envelope, drift_settings, find

API = "plugins-api:netbox_drift-api"


@drift_settings(ingest_rate_per_minute=1000)
class IngestSafetyTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = DataSource.objects.create(name="ansible", type="external")
        token = self.source.generate_token()
        self.source.save()
        self.api = APIClient(raise_request_exception=False)
        self.api.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
        patcher = mock.patch("netbox_drift.ingestion.loader.queue_processing", return_value=None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def post(self, body, name="ingest", args=(), **extra):
        data = body if isinstance(body, (bytes, str)) else json.dumps(body)
        return self.api.post(reverse(f"{API}:{name}", args=args), data=data, content_type="application/json", **extra)

    def big(self, key, megabytes):
        def text(obs):
            obs.append({"type": "config", "parent": "d0", "key": {"kind": "running"},
                        "data": {"text": "x" * int(megabytes * 1024 * 1024)}})
        return json.dumps(device_envelope(self.fx, key=key, mutate=text))

    # Size ---------------------------------------------------------------------------------------------------------
    def test_body_above_djangos_own_limit(self):
        response = self.post(self.big("big", 4))
        self.assertEqual(response.status_code, 202, response.content[:300])
        response = self.post(gzip.compress(self.big("big-gz", 4).encode()), HTTP_CONTENT_ENCODING="gzip")
        self.assertEqual(response.status_code, 202, response.content[:300])

    def test_body_above_our_limit(self):
        with drift_settings(ingest_max_bytes=3 * 1024 * 1024):
            for response in (self.post(self.big("over", 4)),
                             self.post(gzip.compress(self.big("over-gz", 4).encode()), HTTP_CONTENT_ENCODING="gzip")):
                self.assertEqual(response.status_code, 413)
                self.assertIn("ingest/snapshots/", response.json()["detail"])
        self.assertFalse(Snapshot.objects.exists())

    # Values the database can't store ------------------------------------------------------------------------------
    def test_unusable_values_are_rejected_with_a_pointer(self):
        for name, token in (("nan", "NaN"), ("infinity", "-Infinity"), ("overflow", "1e999"), ("nul", '"a\\u0000b"'),
                            ("surrogate", '"\\ud800"')):
            with self.subTest(name):
                envelope = device_envelope(self.fx, key=name)
                find(envelope["observations"], "interface", name="ethernet1/1/1")["data"]["description"] = "@@"
                response = self.post(json.dumps(envelope).replace('"@@"', token))
                self.assertEqual(response.status_code, 400, response.content[:300])
                self.assertEqual(response.json()["errors"][0]["pointer"], "/observations/1/data/description")
        envelope = device_envelope(self.fx, key="field-name")
        envelope["observations"][0]["data"]["a\x00b"] = 1
        self.assertEqual(self.post(envelope).status_code, 400)
        envelope = device_envelope(self.fx, key="emoji")  # a proper surrogate pair in the JSON
        envelope["observations"][0]["data"]["description"] = "\U0001f600"
        self.assertEqual(self.post(envelope).status_code, 202)

    def test_deep_nesting_is_rejected(self):
        for depth in (500, 200000):
            with self.subTest(depth):
                envelope = json.dumps(device_envelope(self.fx, key=f"deep-{depth}"))
                body = envelope.replace('"hostname": "sw1"', '"x": ' + "[" * depth + "]" * depth, 1)
                self.assertNotEqual(body, envelope)
                response = self.post(body)
                self.assertEqual(response.status_code, 400, response.content[:300])
                self.assertIn("deep", response.json()["errors"][0]["message"])

    # Parents ------------------------------------------------------------------------------------------------------
    def chain(self, length):
        """Each observation's parent comes after it: the worst order to work the keys out in."""
        return [{"type": "inventory_item", "ref": f"i{n}", "parent": f"i{n + 1}", "key": {"name": f"part {n}"}}
                for n in range(length)] + [{"type": "device", "ref": f"i{length}", "key": {"name": "sw1"}}]

    def test_long_parent_chain(self):
        envelope = {**device_envelope(self.fx, key="chain"), "observations": self.chain(5000)}
        snapshot, _ = loader.create_snapshot(self.source, envelope)
        self.assertEqual(snapshot.observations.count(), 5001)
        self.assertEqual(snapshot.observations.exclude(ref="i5000").filter(parent=None).count(), 0)
        self.assertEqual(snapshot.observations.get(ref="i4999").key_str,
                         'inventory_item|device||{"name":"sw1"}|{"name":"part 4999"}')

    def test_parent_cycles(self):
        for length in (1, 2, 3000):
            observations = self.chain(length)[:length]
            observations[-1]["parent"] = "i0"
            with self.subTest(length), self.assertRaises(loader.IngestError) as caught:
                loader.create_snapshot(self.source, {**device_envelope(self.fx, key=f"cycle-{length}"),
                                                     "observations": observations})
            self.assertEqual(caught.exception.errors, [{"pointer": "/observations/0/parent",
                                                        "message": "Parent cycle."}])

    # Overlapping chunked requests: each works from the snapshot as it was read before the other one finished --------
    def opened(self, key):
        envelope = device_envelope(self.fx, key=key)
        observations = envelope.pop("observations")
        snapshot, _ = loader.create_snapshot(self.source, envelope, chunked=True)
        return snapshot, observations

    def test_overlapping_batches_are_both_counted(self):
        snapshot, observations = self.opened("batches")
        second = observations[5:]
        second[0]["data"]["colour"] = "blue"
        stale = Snapshot.objects.get(pk=snapshot.pk)
        loader.append_observations(snapshot, {"observations": observations[:5]}, 5000)
        result = loader.append_observations(stale, {"observations": second}, 5000)
        self.assertEqual(result.counts, {"observations": len(observations), "batches": 2})
        self.assertEqual(result.warnings[0]["pointer"], "/observations/5/data/colour")

    def test_nothing_is_added_once_committed_or_aborted(self):
        for name, finish in (("commit", loader.commit_snapshot), ("abort", loader.abort_snapshot)):
            snapshot, observations = self.opened(name)
            stale = Snapshot.objects.get(pk=snapshot.pk)
            done = finish(snapshot)
            for late in (lambda s: loader.append_observations(s, {"observations": observations}, 5000),
                         loader.commit_snapshot, loader.abort_snapshot):
                with self.subTest(name), self.assertRaises(loader.IngestError) as caught:
                    late(stale)
                self.assertEqual(caught.exception.status, 409)
            stale.refresh_from_db()
            self.assertEqual(stale.status, done.status)
            self.assertFalse(stale.observations.exists())
