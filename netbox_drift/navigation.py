from netbox.plugins import PluginMenu, PluginMenuButton, PluginMenuItem

APP = "netbox_drift"


def item(link, text, perm, add=None):
    buttons = ()
    if add:
        buttons = (PluginMenuButton(link=f"plugins:{APP}:{add}", title="Add", icon_class="mdi mdi-plus-thick",
                                    permissions=[perm.replace("view_", "add_")]),)
    return PluginMenuItem(link=f"plugins:{APP}:{link}", link_text=text, permissions=[perm], buttons=buttons)


menu = PluginMenu(
    label="Drift",
    icon_class="mdi mdi-compare-horizontal",
    groups=(
        ("Drift", (
            item("overview", "Overview", f"{APP}.view_deviation"),
            item("deviation_list", "Deviations", f"{APP}.view_deviation"),
            item("onboarding_list", "Onboarding", f"{APP}.view_onboarding"),
            item("remediationrun_list", "Remediation Runs", f"{APP}.view_remediationrun"),
        )),
        ("Collection", (
            item("datasource_list", "Data Sources", f"{APP}.view_datasource", add="datasource_add"),
            item("snapshot_list", "Snapshots", f"{APP}.view_snapshot"),
            # Site mappings, VM relation rules and object identities are tabs on each data source's page;
            # credential assignments are a tab on the Credentials list.
            item("credential_list", "Credentials", f"{APP}.view_credential", add="credential_add"),
            item("sshsession_list", "SSH Session Log", f"{APP}.view_sshsession"),
        )),
        ("Rules", (
            item("checkdefinition_list", "Checks", f"{APP}.view_checkdefinition"),
            item("compliancerule_list", "Compliance Rules", f"{APP}.view_compliancerule", add="compliancerule_add"),
            item("suppression_list", "Suppressions", f"{APP}.view_suppression", add="suppression_add"),
        )),
        ("Alerting", (
            item("alertrule_list", "Alert Rules", f"{APP}.view_alertrule", add="alertrule_add"),
            item("notificationlog_list", "Notification Log", f"{APP}.view_notificationlog"),
            item("systemalertissue_list", "System Alert Issues", f"{APP}.view_systemalertissue"),
            item("emailsettings", "Email Settings", f"{APP}.view_emailsettings"),
        )),
        ("Settings", (
            item("settings", "Drift Settings", f"{APP}.view_driftsettings"),
        )),
    ),
)
