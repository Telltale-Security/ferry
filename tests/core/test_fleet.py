"""Policy sync behavior independent of Kibana and the Elastic rule library."""

import copy
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import yaml

from detection_tooling import ToolError
from detection_tooling import fleet
from detection_tooling.workspace import Workspace


def agent(identifier="agent-1", name="Linux", **settings):
    return {"id": identifier, "name": name, "namespace": "default", "monitoring_enabled": ["logs", "metrics"], **settings}


def stream(dataset="system.auth", **settings):
    return {"data_stream": {"dataset": dataset, "type": "logs"}, "enabled": True, **settings}


def integration(identifier="pkg-1", name="Linux system", parents=None, **settings):
    return {"id": identifier, "name": name, "namespace": "default", "enabled": True,
            "policy_ids": parents or ["agent-1"], "package": {"name": "system", "version": "2.6.0"},
            "inputs": [{"type": "logfile", "policy_template": "system", "enabled": True,
                        "streams": [stream()]}], **settings}


def profile(agents=None, packages=None):
    return {"schema_version": 1, "agent_policies": [] if agents is None else agents,
            "package_policies": [] if packages is None else packages}


class FakeFleet:
    def __init__(self, agents=None, packages=None):
        self.agents = {item["id"]: copy.deepcopy(item) for item in agents or []}
        self.packages = {item["id"]: copy.deepcopy(item) for item in packages or []}
        self.installed = {"system": {"version": "2.6.0"}}
        self.globals = {"outputs": {"default-output": {}}, "fleet_server_hosts": {"default-host": {}}, "download_sources": {}}
        self.writes = []

    def agent_policies(self):
        return copy.deepcopy(self.agents)

    def package_policies(self):
        return copy.deepcopy(self.packages)

    def installed_packages(self):
        return copy.deepcopy(self.installed)

    def outputs(self):
        return self.globals["outputs"]

    def fleet_server_hosts(self):
        return self.globals["fleet_server_hosts"]

    def download_sources(self):
        return self.globals["download_sources"]

    def get_agent_policy(self, identifier):
        return copy.deepcopy(self.agents[identifier])

    def get_package_policy(self, identifier):
        return copy.deepcopy(self.packages[identifier])

    def _create(self, kind, body):
        self.writes.append(("create", kind, copy.deepcopy(body)))
        values = self.agents if kind == "agent" else self.packages
        values[body["id"]] = copy.deepcopy(body)
        return copy.deepcopy(body)

    def _update(self, kind, identifier, body):
        self.writes.append(("update", kind, copy.deepcopy(body)))
        values = self.agents if kind == "agent" else self.packages
        values[identifier] = {"id": identifier, **copy.deepcopy(body)}
        return copy.deepcopy(values[identifier])

    def create_agent_policy(self, body):
        return self._create("agent", body)

    def create_package_policy(self, body):
        return self._create("package", body)

    def update_agent_policy(self, identifier, body):
        return self._update("agent", identifier, body)

    def update_package_policy(self, identifier, body):
        return self._update("package", identifier, body)


class FleetTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "fleet.yml"

    def write(self, data):
        self.path.write_text(yaml.safe_dump(data), encoding="utf-8")
        return self.path

    def apply(self, client, plan):
        with redirect_stdout(io.StringIO()):
            self.assertTrue(fleet.apply_plan(client, plan))

    def test_default_path_is_host_and_space_specific(self):
        config = SimpleNamespace(fleet_profile=None, kibana_url="https://kibana.example:5601", cloud_id=None,
                                 kibana_space="Blue team", workspace=Workspace(self.root))
        self.assertEqual(fleet.default_profile(config), self.root / "fleet-profiles/kibana.example_5601/Blue_team.yml")
        config.fleet_profile = self.root / "other.yml"
        self.assertEqual(fleet.default_profile(config), config.fleet_profile)

    def test_empty_profile_never_writes_remote_resources(self):
        client = FakeFleet([agent()], [integration()])
        plan = fleet.plan_push(client, profile())
        self.assertTrue(plan.is_empty)
        self.apply(client, plan)
        self.assertEqual(client.writes, [])

    def test_pull_is_portable_private_and_push_is_noop(self):
        package = integration(version="WzE0MzAzLDJd", revision=9, created_by="elastic")
        package["inputs"][0]["id"] = "source-input"
        package["inputs"][0]["streams"][0].update(id="source-stream", compiled_stream={"generated": True})
        client = FakeFleet([agent(revision=19, agents=4, status="active")], [package])
        result = fleet.pull_profile(client, self.path)
        local = fleet.load_profile(self.path)
        self.assertNotIn("revision", local["agent_policies"][0])
        self.assertNotIn("version", local["package_policies"][0])
        self.assertNotIn("id", local["package_policies"][0]["inputs"][0])
        self.assertNotIn("compiled_stream", local["package_policies"][0]["inputs"][0]["streams"][0])
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertTrue(self.path.with_name("fleet.yml.remote.yml").exists())
        self.assertEqual((result.agents, result.packages), (1, 1))
        self.assertTrue(fleet.plan_push(client, local).is_empty)

    def test_pull_refreshes_unedited_fields_but_local_conflicts_win(self):
        client = FakeFleet([agent(description="original")], [integration()])
        fleet.pull_profile(client, self.path)
        local = fleet.load_profile(self.path)
        local["agent_policies"][0]["description"] = "local change"
        self.write(local)
        client.agents["agent-1"]["description"] = "remote conflict"
        client.agents["agent-1"]["namespace"] = "new-remote-namespace"
        fleet.pull_profile(client, self.path)
        saved = fleet.load_profile(self.path)
        self.assertEqual(saved["agent_policies"][0]["description"], "local change")
        self.assertEqual(saved["agent_policies"][0]["namespace"], "new-remote-namespace")

    def test_pull_retains_local_only_policies_and_adds_remote_ones(self):
        self.write(profile([agent("local-only", "Custom")]))
        fleet.pull_profile(FakeFleet([agent()]), self.path)
        saved = fleet.load_profile(self.path)
        self.assertEqual({item["id"] for item in saved["agent_policies"]}, {"local-only", "agent-1"})

    def test_complementary_push_preserves_unrelated_and_merges_nested_settings(self):
        target = integration()
        target["inputs"][0]["streams"].append(stream("system.syslog"))
        target["inputs"][0]["streams"][0]["vars"] = {"period": {"value": "10s"}, "paths": {"value": ["/remote"]}}
        client = FakeFleet([agent(), agent("unrelated", "Windows")], [target, integration("second", "Second system")])
        desired = integration()
        desired["inputs"][0]["streams"][0].update(enabled=False, vars={"period": {"value": "30s"}})
        plan = fleet.plan_push(client, profile([agent(description="local wins")], [desired]))
        self.apply(client, plan)
        current = client.packages["pkg-1"]["inputs"][0]["streams"]
        self.assertEqual(len(current), 2)
        self.assertFalse(current[0]["enabled"])
        self.assertEqual(current[0]["vars"]["period"]["value"], "30s")
        self.assertEqual(current[0]["vars"]["paths"]["value"], ["/remote"])
        self.assertIn("unrelated", client.agents)
        self.assertIn("second", client.packages)
        self.assertTrue(fleet.plan_push(client, profile([agent(description="local wins")], [desired])).is_empty)

    def test_empty_local_inputs_do_not_remove_remote_inputs(self):
        client = FakeFleet([agent()], [integration()])
        self.assertTrue(fleet.plan_push(client, profile(packages=[integration(inputs=[])])).is_empty)

    def test_optional_identity_qualifiers_match_older_api_without_duplicate_inputs(self):
        target = integration()
        target["inputs"][0].pop("policy_template")
        target["inputs"][0]["streams"][0]["data_stream"].pop("type")
        client = FakeFleet([agent()], [target])
        # Qualifiers supplied by a newer profile do not alone trigger a write
        # against an older API that omits them from its stored representation.
        self.assertTrue(fleet.plan_push(client, profile(packages=[integration()])).is_empty)
        local = integration()
        local["inputs"][0]["streams"][0]["enabled"] = False
        plan = fleet.plan_push(client, profile(packages=[local]))
        inputs = plan.changes[0].body["inputs"]
        self.assertEqual(len(inputs), 1)
        self.assertEqual(len(inputs[0]["streams"]), 1)
        self.assertFalse(inputs[0]["streams"][0]["enabled"])
        self.assertNotIn("policy_template", inputs[0])
        self.assertNotIn("type", inputs[0]["streams"][0]["data_stream"])
        self.apply(client, plan)
        self.assertTrue(fleet.plan_push(client, profile(packages=[local])).is_empty)

    def test_omitted_local_stream_and_input_qualifiers_match_destination(self):
        client = FakeFleet([agent()], [integration()])
        local = integration()
        local["inputs"][0].pop("policy_template")
        local["inputs"][0]["streams"][0]["data_stream"].pop("type")
        local["inputs"][0]["streams"][0]["enabled"] = False
        plan = fleet.plan_push(client, profile(packages=[local]))
        inputs = plan.changes[0].body["inputs"]
        self.assertEqual(len(inputs), 1)
        self.assertEqual(inputs[0]["policy_template"], "system")
        self.assertEqual(len(inputs[0]["streams"]), 1)
        self.assertEqual(inputs[0]["streams"][0]["data_stream"]["type"], "logs")

    def test_omitted_qualifier_with_competing_inputs_fails_before_writes(self):
        target = integration()
        target["inputs"].append({"type": "logfile", "policy_template": "other", "enabled": True, "streams": []})
        client = FakeFleet([agent()], [target])
        local = integration()
        local["inputs"][0].pop("policy_template")
        with self.assertRaisesRegex(ToolError, "ambiguous identities"):
            fleet.plan_push(client, profile([agent(description="first change")], [local]))
        self.assertEqual(client.writes, [])
        # An unqualified destination also cannot be guessed to represent two
        # explicitly qualified local inputs.
        target["inputs"] = [{"type": "logfile", "enabled": True, "streams": []}]
        client = FakeFleet([agent()], [target])
        local = integration()
        local["inputs"].append({"type": "logfile", "policy_template": "other", "enabled": True, "streams": []})
        with self.assertRaisesRegex(ToolError, "ambiguous identities"):
            fleet.plan_push(client, profile(packages=[local]))

    def test_omitted_stream_type_with_competing_datasets_fails(self):
        target = integration()
        target["inputs"][0]["streams"].append({"data_stream": {"dataset": "system.auth", "type": "metrics"}, "enabled": True})
        client = FakeFleet([agent()], [target])
        local = integration()
        local["inputs"][0]["streams"][0]["data_stream"].pop("type")
        with self.assertRaisesRegex(ToolError, "ambiguous identities"):
            fleet.plan_push(client, profile(packages=[local]))
        self.assertEqual(client.writes, [])

    def test_pull_aligns_optional_qualifiers_while_retaining_local_edit(self):
        client = FakeFleet([agent()], [integration()])
        fleet.pull_profile(client, self.path)
        local = fleet.load_profile(self.path)
        local["package_policies"][0]["inputs"][0]["streams"][0]["enabled"] = False
        self.write(local)
        client.packages["pkg-1"]["inputs"][0].pop("policy_template")
        client.packages["pkg-1"]["inputs"][0]["streams"][0]["data_stream"].pop("type")
        fleet.pull_profile(client, self.path)
        saved = fleet.load_profile(self.path)["package_policies"][0]["inputs"]
        self.assertEqual(len(saved), 1)
        self.assertEqual(len(saved[0]["streams"]), 1)
        self.assertFalse(saved[0]["streams"][0]["enabled"])

    def test_matching_names_remaps_parent_ids_and_keeps_multiple_instances_distinct(self):
        client = FakeFleet([agent("dest-agent")], [integration("dest-first", "First", ["dest-agent"]),
                                                  integration("dest-second", "Second", ["dest-agent"])])
        local = profile([agent()], [integration("source-first", "First", description="edited"), integration("source-second", "Second")])
        plan = fleet.plan_push(client, local)
        self.assertEqual(plan.agent_ids, {"agent-1": "dest-agent"})
        self.assertEqual(len(plan.changes), 1)
        self.assertEqual(plan.changes[0].target_id, "dest-first")
        self.apply(client, plan)
        self.assertEqual(client.packages["dest-first"]["policy_ids"], ["dest-agent"])
        self.assertEqual(client.packages["dest-first"]["description"], "edited")
        self.assertNotIn("description", client.packages["dest-second"])

    def test_membership_union_never_detaches_other_agent_policy(self):
        client = FakeFleet([agent(), agent("agent-2", "Another")], [integration(parents=["agent-1", "agent-2"])])
        plan = fleet.plan_push(client, profile(packages=[integration(description="edit")]))
        self.assertEqual(plan.changes[0].body["policy_ids"], ["agent-1", "agent-2"])

    def test_package_id_collision_with_other_parent_fails(self):
        client = FakeFleet([agent(), agent("other", "Other")], [integration(parents=["other"])])
        with self.assertRaisesRegex(ToolError, "different agent policy"):
            fleet.plan_push(client, profile(packages=[integration()]))
        self.assertEqual(client.writes, [])

    def test_ambiguous_agent_names_fail(self):
        client = FakeFleet([agent("a"), agent("b")])
        with self.assertRaisesRegex(ToolError, "ambiguous"):
            fleet.plan_push(client, profile([agent()]))

    def test_ambiguous_package_names_fail(self):
        client = FakeFleet([agent()], [integration("a"), integration("b")])
        with self.assertRaisesRegex(ToolError, "ambiguous"):
            fleet.plan_push(client, profile(packages=[integration()]))

    def test_two_local_policies_cannot_target_one_remote(self):
        client = FakeFleet([agent("existing")])
        with self.assertRaisesRegex(ToolError, "same destination"):
            fleet.plan_push(client, profile([agent("a"), agent("b")]))

    def test_installed_package_preflight_fails_before_any_writes(self):
        client = FakeFleet()
        client.installed = {}
        with self.assertRaisesRegex(ToolError, "already be installed"):
            fleet.plan_push(client, profile([agent()], [integration()]))
        self.assertEqual(client.writes, [])

    def test_failed_or_installing_package_is_not_a_satisfied_dependency(self):
        client = FakeFleet([agent()])
        for metadata in ({"version": "2.6.0", "status": "installing"},
                         {"version": "2.6.0", "installationInfo": {"install_status": "failed"}}):
            client.installed = {"system": metadata}
            with self.assertRaisesRegex(ToolError, "already be installed"):
                fleet.plan_push(client, profile(packages=[integration()]))
        self.assertEqual(client.writes, [])

    def test_exact_package_id_cannot_rename_over_another_policy(self):
        client = FakeFleet([agent()], [integration(), integration("other-package", "Other integration")])
        with self.assertRaisesRegex(ToolError, "another policy"):
            fleet.plan_push(client, profile(packages=[integration(name="Other integration")]))
        self.assertEqual(client.writes, [])

    def test_config_id_objects_are_not_mistaken_for_secret_refs(self):
        package = integration(vars={"resource": {"value": {"id": "ordinary-resource"}}})
        client = FakeFleet([agent()], [package])
        fleet.pull_profile(client, self.path)
        saved = fleet.load_profile(self.path)
        self.assertEqual(saved["package_policies"][0]["vars"]["resource"]["value"], {"id": "ordinary-resource"})

    def test_unchanged_older_policy_does_not_require_same_installed_version(self):
        client = FakeFleet([agent()], [integration()])
        client.installed = {"system": {"version": "3.0.0"}}
        self.assertTrue(fleet.plan_push(client, profile(packages=[integration()])).is_empty)

    def test_shared_references_are_preflighted_without_mutating_globals(self):
        client = FakeFleet()
        with self.assertRaisesRegex(ToolError, "missing outputs"):
            fleet.plan_push(client, profile([agent(data_output_id="missing")]))
        self.assertEqual(client.writes, [])
        fleet.plan_push(client, profile([agent(data_output_id="default-output", fleet_server_host_id="default-host", download_source_ids=["default"])]))
        self.assertEqual(client.writes, [])

    def test_unknown_agent_reference_fails(self):
        with self.assertRaisesRegex(ToolError, "unknown agent"):
            fleet.plan_push(FakeFleet(), profile(packages=[integration()]))

    def test_managed_and_preconfigured_policies_are_read_only(self):
        for flag in ("is_managed", "is_preconfigured"):
            client = FakeFleet([agent(**{flag: True})])
            self.assertTrue(fleet.plan_push(client, profile([agent()])).is_empty)
            with self.assertRaisesRegex(ToolError, "managed or preconfigured"):
                fleet.plan_push(client, profile([agent(description="change")]))

    def test_named_setting_lists_preserve_remote_only_items(self):
        client = FakeFleet([agent(agent_features=[{"name": "a", "enabled": True}, {"name": "b", "enabled": True}],
                                 global_data_tags=[{"name": "env", "value": "remote"}, {"name": "owner", "value": "ops"}])])
        local = agent(agent_features=[{"name": "a", "enabled": False}], global_data_tags=[{"name": "env", "value": "local"}])
        plan = fleet.plan_push(client, profile([local]))
        body = plan.changes[0].body
        self.assertEqual(body["agent_features"], [{"name": "a", "enabled": False}, {"name": "b", "enabled": True}])
        self.assertEqual(body["global_data_tags"], [{"name": "env", "value": "local"}, {"name": "owner", "value": "ops"}])

    def test_secret_refs_are_redacted_on_pull_and_preserved_on_update(self):
        package = integration(vars={"api_key": {"type": "password", "value": {"id": "secret-reference", "isSecretRef": True}}})
        client = FakeFleet([agent()], [package])
        result = fleet.pull_profile(client, self.path)
        saved = fleet.load_profile(self.path)
        self.assertTrue(result.secrets)
        self.assertNotIn("secret-reference", self.path.read_text())
        self.assertEqual(saved["package_policies"][0]["vars"]["api_key"]["value"], fleet.SECRET)
        saved["package_policies"][0]["description"] = "changed"
        plan = fleet.plan_push(client, saved)
        self.assertEqual(plan.changes[0].body["vars"]["api_key"]["value"], {"id": "secret-reference", "isSecretRef": True})
        self.assertNotIn("secret-reference", "\n".join(plan.describe()))
        self.apply(client, plan)

    def test_new_secret_marker_on_existing_policy_is_rejected(self):
        client = FakeFleet([agent()], [integration()])
        for vars_ in ({"new": {"value": fleet.SECRET}}, {"new": {"value": "********"}}):
            with self.assertRaisesRegex(ToolError, "redacted"):
                fleet.plan_push(client, profile(packages=[integration(vars=vars_)]))
        self.assertEqual(client.writes, [])

    def test_marker_cannot_resolve_to_missing_or_empty_target_value(self):
        for remote in ({"type": "password"}, {"value": None}, {"value": ""}):
            client = FakeFleet([agent()], [integration(vars={"key": remote})])
            with self.assertRaisesRegex(ToolError, "redacted"):
                fleet.plan_push(client, profile(packages=[integration(vars={"key": {"value": fleet.SECRET}})]))

    def test_opaque_source_secret_refs_are_rejected(self):
        with self.assertRaisesRegex(ToolError, "opaque secret"):
            fleet.plan_push(FakeFleet([agent()]), profile(packages=[integration(vars={"key": {"value": {"id": "source", "isSecretRef": True}}})]))

    def test_foreign_secret_ref_is_rejected_for_existing_policy_update(self):
        target = integration(vars={"key": {"value": {"id": "destination-secret", "isSecretRef": True}}})
        client = FakeFleet([agent()], [target])
        desired = integration(description="local change", vars={"key": {"value": {"id": "foreign-secret", "isSecretRef": True}}})
        with self.assertRaisesRegex(ToolError, "opaque secret"):
            fleet.plan_push(client, profile(packages=[desired]))
        self.assertEqual(client.writes, [])

    def test_new_policies_with_redacted_secrets_are_rejected(self):
        with self.assertRaisesRegex(ToolError, "redacted"):
            fleet.plan_push(FakeFleet(), profile([agent()], [integration(vars={"key": {"value": fleet.SECRET}})]))

    def test_stale_plan_fails_before_first_write(self):
        client = FakeFleet([agent()], [integration()])
        plan = fleet.plan_push(client, profile([agent(description="edited")], [integration(description="edited")]))
        client.packages["pkg-1"]["description"] = "concurrent edit"
        with self.assertRaisesRegex(ToolError, "changed since review"):
            self.apply(client, plan)
        self.assertEqual(client.writes, [])

    def test_changes_during_apply_stop_with_visible_partial_failure(self):
        client = FakeFleet([agent()], [integration()])
        plan = fleet.plan_push(client, profile([agent(description="edited")], [integration(description="edited")]))
        get = client.get_package_policy
        def changed_get(identifier):
            current = get(identifier)
            current["description"] = "a concurrent edit"
            return current
        client.get_package_policy = changed_get
        with self.assertRaisesRegex(ToolError, "some changes may already be applied"):
            self.apply(client, plan)
        self.assertEqual(len(client.writes), 1)
        self.assertEqual(client.writes[0][:2], ("update", "agent"))

    def test_new_collision_and_managed_transition_fail_before_first_write(self):
        client = FakeFleet()
        plan = fleet.plan_push(client, profile([agent()]))
        client.agents["other"] = agent("other")
        with self.assertRaisesRegex(ToolError, "changed since review"):
            self.apply(client, plan)
        self.assertEqual(client.writes, [])
        client = FakeFleet([agent()])
        plan = fleet.plan_push(client, profile([agent(description="edited")]))
        client.agents["agent-1"]["is_managed"] = True
        with self.assertRaisesRegex(ToolError, "became managed"):
            self.apply(client, plan)
        self.assertEqual(client.writes, [])

    def test_empty_integration_namespace_is_valid_and_inherits(self):
        client = FakeFleet([agent()])
        plan = fleet.plan_push(client, profile(packages=[integration(namespace="")]))
        self.apply(client, plan)
        self.assertEqual(client.packages["pkg-1"]["namespace"], "")

    def test_fresh_target_etag_used_on_package_update(self):
        client = FakeFleet([agent()], [integration(version="fresh-token")])
        plan = fleet.plan_push(client, profile(packages=[integration(description="changed")]))
        self.assertNotIn("version", plan.changes[0].body)
        self.apply(client, plan)
        self.assertEqual(client.writes[0][2]["version"], "fresh-token")

    def test_validation_rejects_malformed_duplicate_and_ambiguous_inputs(self):
        bad = [
            {"schema_version": True},
            {"schema_version": 1, "unknown": []},
            profile([agent(), agent()]),
            profile(packages=[integration(enabled="false")]),
            profile([agent(data_output_id=["bad"])]),
            profile([agent(download_source_ids="default")]),
            profile([agent(monitoring_pprof_enabled="false")]),
            profile(packages=[integration(vars=[])]),
            profile(packages=[integration(inputs=[{"type": "logfile"}, {"type": "logfile"}])]),
            profile(packages=[integration(inputs=[{"type": "logfile", "streams": [stream(), stream()]}])]),
        ]
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ToolError):
                fleet.load_profile(self.write(value))

    def test_missing_or_invalid_profile_has_actionable_error(self):
        with self.assertRaisesRegex(ToolError, "could not read Fleet profile"):
            fleet.load_profile(self.path)
        self.path.write_text("[bad yaml", encoding="utf-8")
        with self.assertRaisesRegex(ToolError, "could not read Fleet profile"):
            fleet.load_profile(self.path)


if __name__ == "__main__":
    unittest.main()
