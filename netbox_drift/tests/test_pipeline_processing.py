"""One bad value or failing check never fails a whole snapshot, reports anything missing or resolves anything."""
from unittest import mock

from utilities.testing import TestCase

from ..choices import DeviationStatusChoices as S
from ..models import CheckDefinition, Deviation
from .utils import Fixtures, device_envelope, drift_settings, find, ingest_and_process, make_source

TYPES = ["device", "interface", "ip_address", "vlan", "neighbor", "prefix", "service", "module", "scan_host"]


def boom(*args, **kwargs):
    raise ValueError("broken")


@drift_settings()
class BadValueTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = make_source()
        CheckDefinition.objects.filter(slug__in=("device-missing", "interface-missing", "ip-missing")) \
            .update(enabled=True)
        self.runs = 0

    def run_with(self, mutate=None, **kwargs):
        self.runs += 1
        return ingest_and_process(self.source, device_envelope(self.fx, key=f"r{self.runs}", mutate=mutate,
                                                               object_types=TYPES, **kwargs))

    def test_bad_values_become_warnings(self):
        from dcim.models import ModuleBay

        for number in "12":
            ModuleBay.objects.create(device=self.fx.sw1, name=f"PSU{number}", position=number)
        bad = {
            "prefix": {"type": "prefix", "key": {"prefix": "garbage"}},
            "port": {"type": "service", "parent": "d0", "key": {"protocol": "tcp", "port": 99999999999}},
            "bay_kind": {"type": "module", "parent": "d0", "key": {"name": "PSU"}, "data": {"bay_kind": ["psu"]}},
            "slot": {"type": "module", "parent": "d0", "key": {"name": "PSU"},
                     "data": {"bay_kind": "psu", "slot": "left"}},
            "names": {"type": "interface", "parent": "d0", "key": {"name": "NIC.Slot.1-1"}, "data": {"names": 5}},
            "speed": {"type": "interface", "parent": "d0", "key": {"name": "vmnic0"},
                      "data": {"alias": True, "mac": "02:00:00:00:00:01", "speed_kbps": "10G"}},
        }
        for name, observation in bad.items():
            with self.subTest(name):
                def mutate(obs):
                    obs.append(observation)
                    find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

                Deviation.objects.all().delete()
                snapshot = self.run_with(mutate)
                self.assertEqual(snapshot.status, "completed")
                self.assertTrue(snapshot.warnings)
                self.assertTrue(Deviation.objects.filter(field="mtu", status=S.OPEN).exists())
                self.assertFalse(Deviation.objects.filter(kind="missing").exists())

    def test_bad_scan_prefix(self):
        CheckDefinition.objects.filter(slug="scan-not-responding").update(enabled=True)
        envelope = device_envelope(self.fx, key="scan", object_types=TYPES)
        envelope["scope"]["prefixes"] = ["not-a-prefix"]
        self.assertEqual(ingest_and_process(self.source, envelope).status, "completed")

    def fail_interface(self, name, where="match"):
        """Fail one interface's matching or evaluation."""
        from ..engine.checks import Evaluator
        from ..engine.matching import Matcher

        cls, method = (Matcher, "match_child") if where == "match" else (Evaluator, "eval_interface")
        real = getattr(cls, method)

        def patched(self, obs, *args):
            if obs.obs_type == "interface" and obs.natural_key["name"] == name:
                boom()
            return real(self, obs, *args)

        return mock.patch.object(cls, method, patched)

    def test_failed_observation_resolves_and_misses_nothing(self):
        def mtu(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        for where in ("match", "evaluate"):
            with self.subTest(where):
                self.run_with(mtu)
                deviation = Deviation.objects.get(field="mtu")
                self.assertEqual(deviation.status, S.OPEN)
                with self.fail_interface("ethernet1/1/2", where):
                    snapshot = self.run_with()  # agrees with NetBox now, but couldn't be checked
                self.assertEqual(snapshot.status, "completed")
                self.assertEqual(snapshot.counts["unchecked_types"], ["interface"])
                self.assertTrue(snapshot.warnings)
                deviation.refresh_from_db()
                self.assertEqual(deviation.status, S.OPEN)
                self.assertFalse(Deviation.objects.filter(kind="missing").exists())
                self.run_with()
                deviation.refresh_from_db()
                self.assertEqual(deviation.status, S.RESOLVED)

    def test_failed_device_takes_its_children_with_it(self):
        def mutate(obs):
            find(obs, "interface", name="ethernet1/1/2")["data"]["mtu"] = 9000

        self.run_with(mutate)
        with mock.patch("netbox_drift.engine.matching.Matcher.match_device", boom):
            snapshot = self.run_with()
        self.assertEqual(snapshot.status, "completed")
        self.assertEqual(Deviation.objects.get(field="mtu").status, S.OPEN)
        self.assertFalse(Deviation.objects.filter(kind__in=("missing", "undocumented")).exists())

    def test_other_devices_still_resolve(self):
        def mutate(obs):
            for o in obs:
                if o["type"] == "interface" and o["key"]["name"] == "ethernet1/1/2" and o["parent"] == "d1":
                    o["data"]["mtu"] = 9000

        self.run_with(mutate)
        with self.fail_interface("ethernet1/1/1"):  # on both switches
            self.run_with()
        self.assertEqual(Deviation.objects.get(field="mtu").status, S.OPEN)

        real = Deviation.objects.get(field="mtu")
        from ..engine.checks import Evaluator
        original = Evaluator.eval_interface

        def only_sw1(evaluator, obs, obj, parent):
            if parent == self.fx.sw1:
                boom()
            return original(evaluator, obs, obj, parent)

        with mock.patch.object(Evaluator, "eval_interface", only_sw1):
            self.run_with()
        real.refresh_from_db()
        self.assertEqual(real.status, S.RESOLVED)

    def test_unchecked_run_does_not_count_towards_missing(self):
        def drop(obs):
            obs.remove(find(obs, "interface", name="ethernet1/1/3"))

        with drift_settings(missing_grace_snapshots=2):
            with self.fail_interface("ethernet1/1/3"):
                self.run_with()
            self.run_with(drop)  # absent once; the run before couldn't say
            self.assertFalse(Deviation.objects.filter(kind="missing").exists())
            self.run_with(drop)
            self.assertTrue(Deviation.objects.filter(kind="missing").exists())

    def test_failing_snapshot_checks_resolve_nothing(self):
        self.run_with(include_sw2=False)
        missing = Deviation.objects.get(kind="missing", object_type="device")

        def both(obs):
            for o in obs:
                if o["type"] == "ip_address":
                    o["key"]["address"] = "10.10.0.1/24"

        self.run_with(both)
        missing.refresh_from_db()
        self.assertEqual(missing.status, S.RESOLVED)
        duplicate = Deviation.objects.get(field="duplicate")
        self.run_with(include_sw2=False)
        for name in ("evaluate_missing", "evaluate_duplicates", "evaluate_oob", "evaluate_primary_ip",
                     "evaluate_unidentified", "fold_contained_fixes", "link_late_dependents"):
            Deviation.objects.filter(pk__in=(missing.pk, duplicate.pk)).update(status=S.OPEN)
            failing = {"evaluate_missing": missing, "evaluate_duplicates": duplicate}.get(name)
            with self.subTest(name), mock.patch(f"netbox_drift.engine.checks.Evaluator.{name}", autospec=True,
                                                side_effect=boom) as patched:
                patched.__name__ = name
                snapshot = self.run_with(include_sw2=False)
                self.assertEqual(snapshot.status, "completed")
                self.assertTrue(snapshot.warnings)
                if failing:
                    failing.refresh_from_db()
                    self.assertEqual(failing.status, S.OPEN)

    def test_key_fields_must_be_single_values(self):
        from ..ingestion.loader import IngestError

        envelope = device_envelope(self.fx, key="types")
        envelope["observations"][1]["key"] = {"name": ["ethernet1/1/1"]}
        with self.assertRaises(IngestError) as caught:
            ingest_and_process(self.source, envelope)
        self.assertEqual(caught.exception.errors[0]["pointer"], "/observations/1/key/name")
        for key in ({"vid": "10"}, {"vid": 10}):  # both have always been accepted
            envelope = device_envelope(self.fx, key=f"vid-{key['vid']!r}")
            envelope["observations"].append({"type": "vlan", "parent": "d0", "key": key})
            self.assertEqual(ingest_and_process(self.source, envelope).status, "completed")


@drift_settings(missing_grace_snapshots=2)
class GracePeriodTests(TestCase):
    """Only an earlier run that could have seen an object counts towards it being missing."""

    @classmethod
    def setUpTestData(cls):
        cls.fx = Fixtures()

    def setUp(self):
        super().setUp()
        self.source = make_source()
        CheckDefinition.objects.filter(slug__in=("device-missing", "interface-missing", "ip-missing")) \
            .update(enabled=True)
        self.runs = 0

    def run_with(self, mutate=None, scope=None, **kwargs):
        self.runs += 1
        envelope = device_envelope(self.fx, key=f"g{self.runs}", mutate=mutate, **kwargs)
        envelope["scope"].update(scope or {})
        return ingest_and_process(self.source, envelope)

    def missing(self, object_type):
        return Deviation.objects.filter(kind="missing", object_type=object_type).count()

    @staticmethod
    def drop(obs):
        """sw1 no longer reports one port, nor the address on its VLAN interface."""
        obs.remove(find(obs, "interface", name="ethernet1/1/3"))
        obs.remove(find(obs, "ip_address", address="10.10.0.1/24"))
        obs.append({"type": "ip_address", "parent": "d0-vlan10", "key": {"address": "10.10.0.9/24"}})

    def test_run_that_failed_to_reach_the_device(self):
        self.run_with(include_sw2=False, scope={"failed_targets": ["sw2.example.com"]})
        self.run_with(include_sw2=False)
        self.assertEqual(self.missing("device"), 0)
        self.run_with(include_sw2=False)
        self.assertEqual(self.missing("device"), 1)

    def test_ports_and_addresses_of_a_device_not_reached(self):
        self.run_with(lambda obs: obs.__setitem__(slice(None), [o for o in obs if o.get("ref", "").startswith("d1")
                                                                or o.get("parent", "").startswith("d1")]),
                      scope={"failed_targets": ["sw1"]})
        self.run_with(self.drop)
        self.assertEqual((self.missing("interface"), self.missing("ip_address")), (0, 0))
        self.run_with(self.drop)
        self.assertEqual((self.missing("interface"), self.missing("ip_address")), (1, 1))

    def test_run_that_read_the_type_in_part(self):
        self.run_with(self.drop, scope={"partial_types": ["interface"]})
        self.run_with(self.drop)
        self.assertEqual((self.missing("interface"), self.missing("ip_address")), (0, 1))
        self.run_with(self.drop)
        self.assertEqual(self.missing("interface"), 1)

    def test_run_with_an_ambiguous_match(self):
        first = self.run_with(self.drop)
        first.observations.filter(obs_type="device").update(match_method="ambiguous", matched_id=None)
        self.run_with(self.drop)
        self.assertEqual((self.missing("interface"), self.missing("ip_address")), (0, 0))
        self.run_with(self.drop)
        self.assertEqual((self.missing("interface"), self.missing("ip_address")), (1, 1))
