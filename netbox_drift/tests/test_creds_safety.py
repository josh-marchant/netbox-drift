"""Stored credentials: who may read them, and who may choose where they are sent."""
from unittest import mock

from django.contrib.contenttypes.models import ContentType
from django.urls import reverse
from jinja2.exceptions import SecurityError
from rest_framework.test import APIClient

from core.models import ObjectType
from dcim.models import Device, Site
from extras.models import Tag
from users.models import ObjectPermission
from utilities.jinja2 import render_jinja2
from utilities.testing import TestCase

from ..collectors.base import CollectorError
from ..models import (
    ComplianceRule, Credential, CredentialAssignment, DataSource, EmailSettings, Suppression,
)
from ..secrets import crypto, store_secrets
from .test_views import form_data
from .utils import TEST_KEK, TEST_KEK_2, Fixtures, drift_settings, ingest_and_process, make_source, device_envelope

API = "plugins-api:netbox_drift-api"
INVENTORY = {"clusters": ["DC1/lab", "DC1/prod"], "folders": ["vm"], "pools": ["Resources"], "portgroups": ["Backup"]}
LIST_INVENTORY = "netbox_drift.collectors.vcenter.list_inventory"
LIST_ORGANISATIONS = "netbox_drift.collectors.meraki.list_organisations"
SOURCE_BASE = {"priority": 100, "schedule_type": "manual", "concurrency": 5, "timeout": 60}


def page(name, *args):
    return reverse(f"plugins:netbox_drift:{name}", args=args)


def browser_data(form, **overrides):
    """form_data() without NetBox's "changed since the form was rendered" marker, so it can be posted again."""
    return form_data(form, **{"_init_time": None, **overrides})


def make_credential(name, type="vcenter", **secrets):
    credential = Credential(name=name, type=type, username="reader")
    store_secrets(credential, secrets or {"password": "stored-pw"})
    credential.save()
    return credential


@drift_settings()
class CredentialTestCase(TestCase):
    """A user who can edit sources, assignments and mail settings and view credentials, but not change them."""

    user_permissions = tuple(f"netbox_drift.{action}_{model}" for model in (
        "datasource", "credentialassignment", "emailsettings") for action in ("view", "add", "change")) + (
        "netbox_drift.view_credential", "dcim.view_site", "dcim.view_devicerole")

    def allow(self, action, model=Credential, **constraints):
        permission = ObjectPermission.objects.create(name=f"{action} {model.__name__} {constraints}", actions=[action],
                                                     constraints=constraints or None)
        permission.users.add(self.user)
        permission.object_types.add(ObjectType.objects.get_for_model(model))
        if hasattr(self.user, "_object_perm_cache"):
            del self.user._object_perm_cache
        return permission

    def api(self):
        client = APIClient()
        client.force_authenticate(self.user)
        client.force_login(self.user)
        return client

    def assertSaved(self, response):
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)

    def assertRefused(self, response):
        self.assertEqual(response.status_code, 200)
        self.assertIn("permission to change this credential", str(response.context["form"].errors))


class SandboxTests(CredentialTestCase):
    def test_templates_cannot_read_or_change_secrets(self):
        credential = make_credential("vc")
        source = DataSource.objects.create(name="vc", type="vcenter", credential=credential,
                                           parameters={"host": "vc.example.com"})
        assignment = CredentialAssignment.objects.create(credential=credential,
                                                         scope=Site.objects.create(name="HQ", slug="hq"))
        for code in ("{{ source.credential.get_secrets() }}", "{{ assignment.credential.get_secrets() }}",
                     "{{ source.credential.set_secrets({'password': 'x'}) }}",
                     "{{ source.credential.record_use(False, 'x') }}", "{{ source.generate_token() }}"):
            with self.subTest(code), self.assertRaises(SecurityError):
                render_jinja2(code, {"source": source, "assignment": assignment})
        self.assertEqual(render_jinja2("{{ source.credential.name }}", {"source": source}), "vc")
        self.assertEqual(credential.get_secrets(), {"password": "stored-pw"})  # Drift itself still can


class CredentialApiTests(CredentialTestCase):
    user_permissions = CredentialTestCase.user_permissions + (
        "netbox_drift.add_credential", "netbox_drift.change_credential")

    def test_bulk_create_keeps_each_items_secret(self):
        response = self.api().post(reverse(f"{API}:credential-list"), [
            {"name": "one", "type": "ssh_password", "password": "pw-one"},
            {"name": "two", "type": "snmp_v2c", "community": "community-two"},
            {"name": "three", "type": "ssh_password"}], format="json")
        self.assertEqual(response.status_code, 201, response.content)
        secrets = {c.name: c.get_secrets() if c.is_set else {} for c in Credential.objects.all()}
        self.assertEqual(secrets, {"one": {"password": "pw-one"}, "two": {"community": "community-two"}, "three": {}})
        self.assertNotIn("pw-one", response.content.decode())

    def test_bulk_patch_keeps_each_items_secret(self):
        one, two, three = (make_credential(n, "ssh_password") for n in ("one", "two", "three"))
        response = self.api().patch(reverse(f"{API}:credential-list"), [
            {"id": one.pk, "password": "new-one"}, {"id": two.pk, "password": "new-two"},
            {"id": three.pk, "description": "no new secret"}], format="json")
        self.assertEqual(response.status_code, 200, response.content)
        self.assertEqual({c.name: c.get_secrets()["password"] for c in Credential.objects.all()},
                         {"one": "new-one", "two": "new-two", "three": "stored-pw"})


class LookupTests(CredentialTestCase):
    """The pick-lists read from vCenter and Meraki while the data source form is open."""

    def setUp(self):
        super().setUp()
        self.vcenter = make_credential("vc")
        self.key = make_credential("mx", "meraki_api_key", api_key="stored-key")
        self.vc = DataSource.objects.create(name="vc", type="vcenter", credential=self.vcenter, parameters={
            "host": "vc.example.com", "cluster_include": ["^DC1/prod$"]})
        self.mx = DataSource.objects.create(name="mx", type="meraki", credential=self.key,
                                            parameters={"organization_id": "1"})

    def get(self, url, data=None):
        response = self.client.get(url, data or {}, HTTP_HX_REQUEST="true")
        self.assertEqual(response.status_code, 200)
        return response

    def test_a_link_never_sends_the_vcenter_password(self):
        self.allow("change")  # even with every permission
        edit = page("datasource_edit", self.vc.pk)
        saved = {"type": "vcenter", "credential": self.vcenter.pk, "vcenter_host": "vc.example.com",
                 "vcenter_port": 443, "vcenter_verify_ssl": "on", "redrawn": "1"}
        other = make_credential("other")
        with mock.patch(LIST_INVENTORY, return_value=INVENTORY) as read:
            for change in ({"vcenter_host": "192.0.2.9"}, {"vcenter_port": 8443}, {"credential": other.pk},
                           {"vcenter_verify_ssl": None}):
                data = {k: v for k, v in {**saved, **change}.items() if v is not None}
                with self.subTest(change):
                    response = self.get(edit, data)
                    self.assertContains(response, "_load_lists")
            self.get(page("datasource_add"), saved)
            self.client.get(edit, {"vcenter_host": "192.0.2.9"})
            read.assert_not_called()
            # What is saved is still read, as the form opens and as it redraws.
            self.get(edit)
            self.get(edit, saved)
            self.assertEqual(read.call_count, 2)

    def test_a_link_never_sends_the_meraki_key(self):
        self.allow("change")
        with mock.patch(LIST_ORGANISATIONS, return_value=[("1", "Example")]) as read:
            for url, data in (
                    (page("datasource_add"), {"type": "meraki", "credential": self.key.pk}),
                    (page("datasource_edit", self.mx.pk), {"meraki_base_url": "https://api.meraki.ca/api/v1"})):
                self.assertContains(self.get(url, data), "_load_lists")
            read.assert_not_called()
            self.get(page("datasource_edit", self.mx.pk))
            read.assert_called_once()

    def test_load_lists_needs_change_on_the_credential(self):
        edit = page("datasource_edit", self.vc.pk)
        data = {"type": "vcenter", "name": "vc", "credential": self.vcenter.pk, "vcenter_host": "vc2.example.com",
                "vcenter_verify_ssl": "on", "redrawn": "1", "_load_lists": "1"}
        with mock.patch(LIST_INVENTORY, return_value=INVENTORY) as read:
            response = self.client.post(edit, data, HTTP_HX_REQUEST="true")
            self.assertEqual(response.status_code, 200)
            read.assert_not_called()
            self.assertContains(response, "permission to change")
            self.allow("change", name="another")
            self.client.post(edit, data, HTTP_HX_REQUEST="true")
            read.assert_not_called()  # object-level
            self.allow("change", name="vc")
            response = self.client.post(edit, data, HTTP_HX_REQUEST="true")
            read.assert_called_once_with("vc2.example.com", self.vcenter, 443, True)
        form = response.context["form"]
        self.assertFalse(form.fields["vcenter_cluster_include_pick"].disabled)
        self.assertEqual(form["vcenter_cluster_include_pick"].value(), ["DC1/prod"])  # the saved pick, not lost
        self.assertEqual(form["vcenter_host"].value(), "vc2.example.com")
        self.vc.refresh_from_db()
        self.assertEqual(self.vc.parameters["host"], "vc.example.com")  # nothing saved

    def test_load_lists_is_csrf_protected(self):
        self.allow("change")
        from django.test import Client

        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        with mock.patch(LIST_INVENTORY) as read:
            response = client.post(page("datasource_edit", self.vc.pk), {
                "type": "vcenter", "credential": self.vcenter.pk, "vcenter_host": "192.0.2.9", "_load_lists": "1"})
        self.assertEqual(response.status_code, 403)
        read.assert_not_called()

    def test_saving_without_loading_the_lists_keeps_the_picks(self):
        """Lists not drawn: the browser sends no picks, which must not read as 'emptied'."""
        self.allow("change")
        edit = page("datasource_edit", self.vc.pk)
        with mock.patch(LIST_INVENTORY, return_value=INVENTORY) as read:
            form = self.get(edit, {"type": "vcenter", "name": "vc", "credential": self.vcenter.pk,
                                   "vcenter_host": "vc2.example.com", "vcenter_verify_ssl": "on", "redrawn": "1",
                                   "vcenter_lists_drawn": "1", **SOURCE_BASE}).context["form"]
            self.assertTrue(form.fields["vcenter_cluster_include_pick"].disabled)
            self.assertSaved(self.client.post(edit, browser_data(form, vcenter_cluster_include_pick=None,
                                                              login_timeout=30)))
            read.assert_not_called()
        self.vc.refresh_from_db()
        self.assertEqual(self.vc.parameters["host"], "vc2.example.com")
        self.assertEqual(self.vc.parameters["cluster_include"], ["^DC1/prod$"])

    def test_typed_text_is_escaped_and_checked_before_connecting(self):
        self.allow("change")
        edit = page("datasource_edit", self.vc.pk)
        bad = "<img src=x onerror=alert(1)>"
        with mock.patch(LIST_INVENTORY) as read:
            response = self.client.post(edit, {"type": "vcenter", "credential": self.vcenter.pk, "vcenter_host": bad,
                                               "_load_lists": "1"}, HTTP_HX_REQUEST="true")
            read.assert_not_called()
        self.assertNotContains(response, "<img src=x")
        with mock.patch(LIST_INVENTORY, side_effect=CollectorError(f"vCenter connection failed: {bad}")):
            self.assertNotContains(self.get(edit), "<img src=x")
        with mock.patch(LIST_ORGANISATIONS, side_effect=CollectorError(bad)):
            self.assertNotContains(self.get(page("datasource_edit", self.mx.pk)), "<img src=x")

    def test_addresses_are_validated(self):
        from django.core.exceptions import ValidationError

        def problem(type, **parameters):
            try:
                DataSource(name="x", type=type, parameters=parameters).clean()
            except ValidationError as exc:
                return str(exc)

        for host in ("vc", "vc.example.com", "vc_1.example.com", "192.0.2.4", "2001:db8::4"):
            self.assertIsNone(problem("vcenter", host=host), host)
        for host in ("https://vc.example.com", "vc.example.com/x", "a b", "vc.example.com:443", "-x", "a..b", "x@y"):
            self.assertIn("host name or IP address", problem("vcenter", host=host) or "", host)
        for url in ("https://api.meraki.com/api/v1", "https://n1.meraki.com/api/v1/", "https://api.meraki.ca/api/v1",
                    "https://api.meraki.cn/api/v1", "https://api.meraki.in/api/v1",
                    "https://api.gov-meraki.com/api/v1", ""):
            self.assertIsNone(problem("meraki", organization_id="1", base_url=url), url)
        for url in ("http://api.meraki.com/api/v1", "https://api.meraki.com.example.net/api/v1",
                    "https://example.net/api.meraki.com", "https://notmeraki.com/api/v1",
                    "https://user@api.meraki.com/api/v1", "https://example.net\\@api.meraki.com/",
                    "https://example.net#.meraki.com", "https://api.meraki.com:8443/api/v1"):
            self.assertIn("Meraki API", problem("meraki", organization_id="1", base_url=url) or "", url)


class RepointTests(CredentialTestCase):
    """Saving may not send a stored credential somewhere new without permission to change that credential."""

    def setUp(self):
        super().setUp()
        self.fx = Fixtures()
        self.credential = make_credential("vc", "http_basic")  # for vCenter, and for devices (iDRAC)
        self.vc = DataSource.objects.create(name="vc", type="vcenter", credential=self.credential,
                                            parameters={"host": "vc.example.com", "verify_ssl": True})
        for target in (LIST_INVENTORY, LIST_ORGANISATIONS):
            patcher = mock.patch(target, side_effect=CollectorError("not read"))
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_data_source_form(self):
        edit = page("datasource_edit", self.vc.pk)
        same = browser_data(self.client.get(edit).context["form"])
        self.assertSaved(self.client.post(edit, {**same, "description": "unchanged target"}))
        self.assertRefused(self.client.post(edit, {**same, "vcenter_host": "192.0.2.9"}))
        self.assertRefused(self.client.post(edit, {**same, "vcenter_port": 8443}))
        self.assertRefused(self.client.post(edit, {k: v for k, v in same.items() if k != "vcenter_verify_ssl"}))
        self.assertRefused(self.client.post(edit, {**same, "credential": make_credential("other").pk}))
        self.assertRefused(self.client.post(page("datasource_add"), {**same, "name": "copy"}))
        self.assertSaved(self.client.post(edit, {**same, "credential": "", "vcenter_host": "192.0.2.9"}))
        self.assertRefused(self.client.post(edit, {**same, "vcenter_host": "192.0.2.9"}))  # and back in two steps
        self.allow("change", name="vc")
        self.assertSaved(self.client.post(edit, {**same, "vcenter_host": "vc2.example.com"}))

    def test_data_source_api(self):
        api, url = self.api(), reverse(f"{API}:datasource-detail", args=[self.vc.pk])
        parameters = {"host": "vc.example.com", "verify_ssl": True}

        def patch(**data):
            return api.patch(url, data, format="json")

        self.assertEqual(patch(description="x", parameters={**parameters, "vm_include": ["^a"]}).status_code, 200)
        self.assertEqual(patch(credential=self.credential.pk, parameters=parameters).status_code, 200)
        for data in ({"parameters": {**parameters, "host": "192.0.2.9"}}, {"parameters": {"host": "vc.example.com",
                     "verify_ssl": False}}, {"credential": make_credential("other").pk},
                     {"targets_filter": {"site": ["hq"]}}, {"scope_sites": [self.fx.site.pk]}):
            with self.subTest(data):
                response = patch(**data)
                self.assertEqual(response.status_code, 400, response.content)
                self.assertIn("permission to change this credential", response.content.decode())
        self.vc.refresh_from_db()
        self.assertEqual(self.vc.parameters, parameters)
        created = api.post(reverse(f"{API}:datasource-list"), [
            {"name": "new", "type": "vcenter", "credential": self.credential.pk, "parameters": {"host": "h"}}],
            format="json")
        self.assertEqual(created.status_code, 400, created.content)
        bulk = api.patch(reverse(f"{API}:datasource-list"), [{"id": self.vc.pk, "parameters": {"host": "h"}}],
                         format="json")
        self.assertEqual(bulk.status_code, 400, bulk.content)
        self.allow("change")
        self.assertEqual(patch(parameters={**parameters, "host": "192.0.2.9"}).status_code, 200)

    def test_sources_that_use_assignments_need_nothing_more(self):
        api = self.api()
        source = DataSource.objects.create(name="switches", type="devices")
        response = api.patch(reverse(f"{API}:datasource-detail", args=[source.pk]),
                             {"targets_filter": {"site_id": [self.fx.site.pk]}, "scope_sites": [self.fx.site.pk]},
                             format="json")
        self.assertEqual(response.status_code, 200, response.content)

    def test_email_settings(self):
        smtp = make_credential("smtp", "http_basic")
        settings = EmailSettings.load()
        settings.mode, settings.host, settings.username, settings.password_credential = (
            "custom", "smtp.example.com", "drift", smtp)
        settings.save()
        url = page("emailsettings")
        same = browser_data(self.client.get(url).context["form"])
        self.assertSaved(self.client.post(url, {**same, "from_name": "Drift"}))
        for change in ({"host": "192.0.2.9"}, {"port": 2525}, {"security": "none"}, {"username": "x"},
                       {"password_credential": self.credential.pk}):
            with self.subTest(change):
                self.assertRefused(self.client.post(url, {**same, **change}))
        api, detail = self.api(), reverse(f"{API}:emailsettings-detail", args=[settings.pk])
        self.assertEqual(api.patch(detail, {"from_name": "D"}, format="json").status_code, 200)
        self.assertEqual(api.patch(detail, {"host": "192.0.2.9"}, format="json").status_code, 400)
        settings.refresh_from_db()
        self.assertEqual(settings.host, "smtp.example.com")
        self.allow("change", name="smtp")
        self.assertSaved(self.client.post(url, {**same, "host": "smtp2.example.com"}))

    def test_singleton_pages_offer_only_viewable_objects_and_keep_the_saved_one(self):
        smtp = make_credential("smtp", "http_basic")
        settings = EmailSettings.load()
        settings.mode, settings.host, settings.password_credential = "custom", "smtp.example.com", smtp
        settings.save()
        self.remove_permissions("netbox_drift.view_credential")
        self.allow("change")  # so only the pick-list can refuse
        url = page("emailsettings")
        same = browser_data(self.client.get(url).context["form"])
        self.assertSaved(self.client.post(url, {**same, "from_name": "Drift"}))
        settings.refresh_from_db()
        self.assertEqual(settings.password_credential, smtp)
        response = self.client.post(url, {**same, "password_credential": self.credential.pk})
        self.assertIn("password_credential", response.context["form"].errors)

    def test_assignment_form(self):
        site_type = ContentType.objects.get_for_model(Site)
        data = {"credential": self.credential.pk, "scope_type": site_type.pk, "scope": self.fx.site.pk,
                "scope_drawn_for": site_type.pk, "applies_to": "objects", "priority": 100}
        self.assertRefused(self.client.post(page("credentialassignment_add"), data))
        assignment = CredentialAssignment.objects.create(credential=self.credential, scope=self.fx.site)
        edit = page("credentialassignment_edit", assignment.pk)
        self.assertSaved(self.client.post(edit, {**data, "priority": 5}))
        self.assertRefused(self.client.post(edit, {**data, "scope": self.fx.site_b.pk}))
        self.assertRefused(self.client.post(edit, {**data,
                                                   "credential": make_credential("other", "http_basic").pk}))
        self.assertRefused(self.client.post(edit, {**data, "applies_to": "filter",
                                                   "filter_roles": [self.fx.role.pk]}))
        self.allow("change", name="vc")
        self.assertSaved(self.client.post(edit, {**data, "scope": self.fx.site_b.pk}))

    def test_assignment_api(self):
        api = self.api()
        body = {"credential": self.credential.pk, "scope_type": "dcim.site", "scope_id": self.fx.site.pk}
        self.assertEqual(api.post(reverse(f"{API}:credentialassignment-list"), body, format="json").status_code, 400)
        assignment = CredentialAssignment.objects.create(credential=self.credential, scope=self.fx.site)
        url = reverse(f"{API}:credentialassignment-detail", args=[assignment.pk])
        self.assertEqual(api.patch(url, {**body, "priority": 5}, format="json").status_code, 200)
        self.assertEqual(api.patch(url, {"scope_id": self.fx.site_b.pk}, format="json").status_code, 400)
        self.allow("change", name="vc")
        self.assertEqual(api.patch(url, {"scope_id": self.fx.site_b.pk}, format="json").status_code, 200)

    def test_every_new_assignment_is_checked(self):
        """Add permission limited to one site: picking a second one along with it saves neither."""
        self.allow("change")
        self.remove_permissions("netbox_drift.add_credentialassignment")
        self.allow("add", CredentialAssignment, scope_id=self.fx.site.pk)
        site_type = ContentType.objects.get_for_model(Site)
        data = {"credential": self.credential.pk, "scope_type": site_type.pk, "scope_drawn_for": site_type.pk,
                "applies_to": "objects", "priority": 100}
        response = self.client.post(page("credentialassignment_add"),
                                    {**data, "scope": [self.fx.site.pk, self.fx.site_b.pk]})
        self.assertEqual(response.status_code, 200)
        self.assertIn("object-level permissions", str(response.context["form"].errors))
        self.assertFalse(CredentialAssignment.objects.exists())
        self.assertSaved(self.client.post(page("credentialassignment_add"), {**data, "scope": [self.fx.site.pk]}))


class ImportTests(CredentialTestCase):
    def post(self, *lines):
        return self.client.post(page("datasource_bulk_import"), {
            "data": "\n".join(lines), "format": "csv", "csv_delimiter": ","})

    def test_import_vcenter_and_meraki(self):
        header = "name,type,schedule_type,concurrency,timeout,login_timeout,priority,vcenter_host,meraki_organization_id"
        response = self.post(header, "vc,vcenter,manual,5,60,30,100,vc.example.com,",
                             "mx,meraki,manual,5,60,30,100,,123")
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        self.assertEqual(DataSource.objects.get(name="vc").parameters, {"host": "vc.example.com"})
        self.assertEqual(DataSource.objects.get(name="mx").parameters, {"organization_id": "123"})
        for line, column in (("a,vcenter,manual,5,60,30,100,,", "vcenter_host"),
                             ("a,meraki,manual,5,60,30,100,,", "meraki_organization_id"),
                             ("a,vcenter,manual,5,60,30,100,https://x,", "vcenter_host")):
            response = self.post(header, line)
            self.assertEqual(response.status_code, 200)
            self.assertIn(column, str(response.context["form"].errors))
        missing = self.post("name,type,schedule_type,concurrency,timeout,login_timeout,priority",
                            "a,vcenter,manual,5,60,30,100")
        self.assertIn("vcenter_host", str(missing.context["form"].errors))

    def test_updating_keeps_settings_and_needs_permission_to_repoint(self):
        source = DataSource.objects.create(name="vc", type="vcenter", credential=make_credential("vc"),
                                           parameters={"host": "vc.example.com", "verify_ssl": False})
        response = self.post("id,description", f"{source.pk},hello")
        self.assertEqual(response.status_code, 302, response.context and response.context["form"].errors)
        refused = self.post("id,vcenter_host", f"{source.pk},192.0.2.9")
        self.assertIn("permission to change this credential", str(refused.context["form"].errors))
        self.allow("change")
        self.assertEqual(self.post("id,vcenter_host", f"{source.pk},vc2.example.com").status_code, 302)
        source.refresh_from_db()
        self.assertEqual((source.description, source.parameters),
                         ("hello", {"host": "vc2.example.com", "verify_ssl": False}))


class RedrawTests(CredentialTestCase):
    """HTMX redraws of a saved object: what the browser no longer sends was emptied."""

    user_permissions = CredentialTestCase.user_permissions + (
        "netbox_drift.change_suppression", "netbox_drift.view_suppression", "extras.view_tag", "dcim.view_site")

    def test_emptied_lists_stay_empty(self):
        tag, site = Tag.objects.create(name="t", slug="t"), Site.objects.create(name="HQ", slug="hq")
        source = DataSource.objects.create(name="ext", type="external")
        source.tags.add(tag)
        source.scope_sites.add(site)
        edit = page("datasource_edit", source.pk)
        first = self.client.get(edit).context["form"]
        self.assertEqual([getattr(t, "pk", t) for t in first["tags"].value()], [tag.pk])
        self.assertTrue(first["coverage_sites"].value())
        # A link that only pre-fills something isn't a redraw: the saved values stay.
        linked = self.client.get(edit, {"description": "x"}).context["form"]
        self.assertTrue(linked["tags"].value())
        redrawn = self.client.get(edit, {"type": "external", "name": "ext", "redrawn": "1"},
                                  HTTP_HX_REQUEST="true").context["form"]
        for name in ("tags", "scope_sites", "coverage_sites", "enabled"):
            self.assertFalse(redrawn[name].value(), name)
        self.assertEqual(redrawn["name"].value(), "ext")
        kept = self.client.get(edit, {"type": "external", "tags": tag.pk, "coverage_sites": site.pk, "redrawn": "1"},
                               HTTP_HX_REQUEST="true").context["form"]
        self.assertTrue(kept["tags"].value() and kept["coverage_sites"].value())

    def test_unticked_box_on_a_suppression(self):
        suppression = Suppression.objects.create(name="s", reason="r", field="mtu", enabled=True)
        redrawn = self.client.get(page("suppression_edit", suppression.pk), {"name": "s", "redrawn": "1"},
                                  HTTP_HX_REQUEST="true").context["form"]
        self.assertFalse(redrawn["enabled"].value())


class GenericObjectTests(CredentialTestCase):
    user_permissions = ("netbox_drift.view_credentialassignment", "netbox_drift.view_observation")

    def test_deleted_and_hidden_targets(self):
        credential = make_credential("c")
        shown, hidden, gone = (Site.objects.create(name=n, slug=n) for n in ("shown", "hidden", "gone"))
        ids = {s.name: CredentialAssignment.objects.create(credential=credential, scope=s).pk
               for s in (shown, hidden, gone)}
        gone_id = gone.pk
        Site.objects.filter(pk=gone.pk)._raw_delete("default")  # leaves the assignment pointing at nothing
        self.allow("view", Site, name="shown")
        response = self.api().get(reverse(f"{API}:credentialassignment-list"))
        self.assertEqual(response.status_code, 200)
        scopes = {row["id"]: row["scope"] for row in response.json()["results"]}
        self.assertEqual(scopes[ids["shown"]]["display"], "shown")
        self.assertTrue(scopes[ids["shown"]]["url"])
        self.assertEqual(scopes[ids["gone"]], {"id": gone_id, "object_type": "dcim.site", "display": None})
        self.assertEqual(scopes[ids["hidden"]], {"id": hidden.pk, "object_type": "dcim.site", "display": None})

    def test_same_target_is_read_once(self):
        fx = Fixtures()
        self.allow("view", Device)
        ingest_and_process(make_source(), device_envelope(fx, key="k"))
        from ..api.serializers import GenericObjectField
        from ..models import Observation

        observation = Observation.objects.filter(obs_type="device", matched_id__isnull=False).first()
        field = GenericObjectField("matched_type", "matched_id")
        field._context = {"request": mock.Mock(user=self.user, build_absolute_uri=lambda url: url)}
        first = field.to_representation(observation)
        self.assertIsNotNone(first["display"])
        with self.assertNumQueries(0):
            self.assertEqual(field.to_representation(observation), first)


class KeyringTests(CredentialTestCase):
    def test_latest_version_is_the_highest_number(self):
        ring = {"9": TEST_KEK, "10": TEST_KEK_2}
        with drift_settings(kek=ring, kek_current=None):
            self.assertEqual(crypto.load_keyring()[1], "10")
        with drift_settings(kek={"2026-02": TEST_KEK, "2026-10": TEST_KEK_2}, kek_current=None):
            self.assertEqual(crypto.load_keyring()[1], "2026-10")

    def test_current_version_missing_from_the_ring(self):
        credential = make_credential("c", "ssh_password")
        with drift_settings(kek={"1": TEST_KEK}, kek_current="3"):
            self.assertFalse(crypto.is_configured())
            with self.assertRaisesMessage(crypto.KEKNotConfigured, "kek_current is '3'"):
                crypto.current_local_version()
            self.assertEqual(credential.get_secrets(), {"password": "stored-pw"})  # the old key still reads

    def test_azure_cache_is_per_credential_type(self):
        from ..secrets.backends import AzureReferenceBackend, clear_cache

        clear_cache()
        self.addCleanup(clear_cache)
        backend, secret = AzureReferenceBackend(), mock.Mock(value="abc")
        where = {"backend": "azure_reference", "vault_name": "kv-one", "vault_secret_name": "shared"}
        with drift_settings(vault_cache_seconds=60), mock.patch.object(backend, "_client") as client:
            client.return_value.get_secret.return_value = secret
            self.assertEqual(backend.get(Credential(type="ssh_password", **where)), {"password": "abc"})
            self.assertEqual(backend.get(Credential(type="snmp_v2c", **where)), {"community": "abc"})
            backend.get(Credential(type="snmp_v2c", **where))
            self.assertEqual(client.return_value.get_secret.call_count, 2)


class ComplianceRuleTests(CredentialTestCase):
    user_permissions = ("netbox_drift.add_compliancerule", "netbox_drift.view_compliancerule")

    def test_only_public_object_types(self):
        body = {"name": "r", "condition_type": "filter", "filter": {"name": ["x"]}}
        url = reverse(f"{API}:compliancerule-list")
        private = ObjectType.objects.exclude(pk__in=ObjectType.objects.public()).get(app_label="auth",
                                                                                    model="permission")
        refused = self.api().post(url, {**body, "object_type": f"{private.app_label}.{private.model}"}, format="json")
        self.assertEqual(refused.status_code, 400, refused.content)
        self.assertIn("object_type", refused.json())
        self.assertEqual(self.api().post(url, {**body, "object_type": "dcim.site"}, format="json").status_code, 201)
        self.assertEqual(ComplianceRule.objects.filter(name="r").count(), 1)
