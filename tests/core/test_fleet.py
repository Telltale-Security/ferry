"""Policy sync behavior independent of Kibana and the Elastic rule library."""

import copy
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml

from detection_tooling import ToolError
from detection_tooling import fleet
from detection_tooling.connection import ConnectionFailed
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
        self.install_result = None  # what install_package leaves installed; None: the requested version
        self.statuses = []  # package_status answers after a failed install request

    def install_package(self, name, version):
        self.writes.append(("install", name, version))
        if isinstance(self.install_result, Exception):
            raise self.install_result
        self.installed[name] = self.install_result or {"version": version}

    def package_status(self, name, version):
        status = self.statuses.pop(0) if self.statuses else "not_installed"
        if status == "installed":
            self.installed[name] = {"version": version}
        return status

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

    SOURCE = {"kibana": "https://kibana.example", "space": "default"}

    def build(self, client, *, source=None):
        """Build the profile at self.path, refreshing it from itself when it exists."""
        base = baseline = None
        if self.path.exists():
            base, baseline = fleet.load_base(self.path)
        result = fleet.build_fleet_profile(client, source=source or self.SOURCE, base=base, baseline=baseline)
        fleet.write_build(self.path, result)
        return result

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

    def test_build_is_portable_private_and_push_is_noop(self):
        package = integration(version="WzE0MzAzLDJd", revision=9, created_by="elastic")
        package["inputs"][0]["id"] = "source-input"
        package["inputs"][0]["streams"][0].update(id="source-stream", compiled_stream={"generated": True})
        client = FakeFleet([agent(revision=19, agents=4, status="active")], [package])
        result = self.build(client)
        local = fleet.load_profile(self.path)
        self.assertNotIn("revision", local["agent_policies"][0])
        self.assertNotIn("version", local["package_policies"][0])
        self.assertNotIn("id", local["package_policies"][0]["inputs"][0])
        self.assertNotIn("compiled_stream", local["package_policies"][0]["inputs"][0]["streams"][0])
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertTrue(self.path.with_name("fleet.yml.remote.yml").exists())
        self.assertEqual((result.agents, result.packages), (1, 1))
        self.assertTrue(fleet.plan_push(client, local).is_empty)

    def test_refresh_updates_unedited_fields_but_local_conflicts_win(self):
        client = FakeFleet([agent(description="original")], [integration()])
        self.build(client)
        local = fleet.load_profile(self.path)
        local["agent_policies"][0]["description"] = "local change"
        self.write(local)
        client.agents["agent-1"]["description"] = "remote conflict"
        client.agents["agent-1"]["namespace"] = "new-remote-namespace"
        self.build(client)
        saved = fleet.load_profile(self.path)
        self.assertEqual(saved["agent_policies"][0]["description"], "local change")
        self.assertEqual(saved["agent_policies"][0]["namespace"], "new-remote-namespace")

    def test_refresh_keeps_policies_never_in_fleet_and_adds_fleets(self):
        self.write(profile([agent("local-only", "Custom")]))
        self.build(FakeFleet([agent()]))
        saved = fleet.load_profile(self.path)
        self.assertEqual({item["id"] for item in saved["agent_policies"]}, {"local-only", "agent-1"})

    def test_build_records_its_source_which_push_ignores(self):
        client = FakeFleet([agent()])
        self.build(client)
        saved = fleet.load_profile(self.path)
        self.assertEqual(saved["source"], self.SOURCE)
        self.assertEqual(fleet.load_profile(fleet.baseline_path(self.path))["agent_policies"][0]["id"], "agent-1")
        self.assertTrue(fleet.plan_push(client, saved).is_empty)

    def test_refresh_from_another_environment_is_refused(self):
        self.build(FakeFleet([agent()]))
        for source in ({"kibana": "https://other.example", "space": "default"},
                       {"kibana": "https://kibana.example", "space": "blue"}):
            with self.subTest(source=source), self.assertRaisesRegex(ToolError, "built from https://kibana.example"):
                self.build(FakeFleet([agent()]), source=source)
        # The same Kibana written differently is the same environment.
        self.build(FakeFleet([agent()]), source={"kibana": "HTTPS://Kibana.Example/", "space": "default"})

    def test_refresh_drops_policies_fleet_no_longer_has_unless_edited(self):
        client = FakeFleet([agent(), agent("agent-2", "Old"), agent("agent-3", "Edited")])
        self.build(client)
        local = fleet.load_profile(self.path)
        local["agent_policies"][0]["description"] = "kept edit"  # sorted by name: Edited first
        self.write(local)
        del client.agents["agent-2"], client.agents["agent-3"]
        result = self.build(client)
        saved = fleet.load_profile(self.path)
        self.assertEqual({item["id"] for item in saved["agent_policies"]}, {"agent-1", "agent-3"})
        self.assertEqual(result.dropped, ("agent policy 'Old' [agent-2]",))
        self.assertEqual(result.kept, ("agent policy 'Edited' [agent-3]",))
        self.assertIn("Dropped: no longer in Fleet and not edited", "\n".join(result.describe()))

    def test_refresh_matches_recreated_policies_by_name_like_push(self):
        self.build(FakeFleet([agent()], [integration()]))
        local = fleet.load_profile(self.path)
        local["agent_policies"][0]["description"] = "local edit"
        self.write(local)
        # Fleet's policies were recreated: same names, new IDs.
        client = FakeFleet([agent("agent-2")], [integration("pkg-2", parents=["agent-2"])])
        result = self.build(client)
        saved = fleet.load_profile(self.path)
        self.assertEqual([item["id"] for item in saved["agent_policies"]], ["agent-2"])
        self.assertEqual([(item["id"], item["policy_ids"]) for item in saved["package_policies"]],
                         [("pkg-2", ["agent-2"])])
        self.assertEqual(saved["agent_policies"][0]["description"], "local edit")
        self.assertEqual(result.rematched, ("agent policy 'Linux' [agent-1] -> [agent-2]",
                                            "integration policy 'Linux system' [pkg-1] -> [pkg-2]"))
        self.assertEqual((result.dropped, result.kept, result.duplicates), ((), (), ()))
        plan = fleet.plan_push(client, saved)
        self.assertEqual([(change.action, change.target_id) for change in plan.changes], [("update", "agent-2")])

    def test_refresh_warns_about_kept_duplicates_of_fleet_policies(self):
        # A profile from the old pull: a stale entry with no snapshot, next to Fleet's current one.
        self.write(profile([agent("stale"), agent("agent-2")]))
        result = self.build(FakeFleet([agent("agent-2")]))
        self.assertEqual(result.kept, ("agent policy 'Linux' [stale]",))
        self.assertEqual(result.duplicates, ("agent policy 'Linux' [stale]",))
        self.assertIn("push stops until you merge your edits", "\n".join(result.describe()))

    def test_refresh_keeps_an_agent_policy_a_kept_integration_uses(self):
        client = FakeFleet([agent(), agent("agent-2", "Old")], [integration(parents=["agent-2"])])
        self.build(client)
        local = fleet.load_profile(self.path)
        local["package_policies"][0]["description"] = "edited"
        self.write(local)
        client.agents.pop("agent-2"), client.packages.pop("pkg-1")
        result = self.build(client)
        saved = fleet.load_profile(self.path)
        self.assertEqual({item["id"] for item in saved["agent_policies"]}, {"agent-1", "agent-2"})
        self.assertIn("agent policy 'Old' [agent-2] (an integration policy uses it)", result.kept)
        self.assertEqual(result.dropped, ())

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

    def test_plan_lists_integrations_on_profile_agent_policies_that_the_profile_does_not_list(self):
        linux = {"name": "linux", "version": "1.0.0"}
        client = FakeFleet(
            [agent("dest-agent"), agent("other", "Windows"), agent("hosted", "Cloud", is_managed=True)],
            [integration("dest-pkg", parents=["dest-agent"]),
             integration("metrics", "linux-1", ["dest-agent"], package=linux),
             integration("shared", "Shared", ["other", "dest-agent"]),
             integration("windows", "Windows system", ["other"]),
             integration("fleet-server", "fleet_server-1", ["hosted"])],
        )
        # Matched by name under other IDs: the profile lists 'Linux system' and agent policy 'Linux'.
        local = profile([agent(), agent("hosted", "Cloud")], [integration("source-pkg")])
        plan = fleet.plan_push(client, local)
        self.assertTrue(plan.is_empty)
        self.assertEqual(plan.unlisted, [
            fleet.UnlistedIntegration("linux-1", "metrics", "linux", ("Linux",)),
            fleet.UnlistedIntegration("Shared", "shared", "system", ("Linux",)),
        ])
        self.assertTrue(plan.summary().endswith("; 2 integration(s) not in the profile stay"))
        self.assertEqual(plan.describe_unlisted(), [
            "  linux integration policy 'linux-1' [metrics] on agent policy 'Linux'",
            "  system integration policy 'Shared' [shared] on agent policy 'Linux'",
        ])

        both = fleet.plan_push(client, profile([agent(), agent("other", "Windows")], [integration("source-pkg")]))
        self.assertEqual([(item.id, item.agent_policies) for item in both.unlisted],
                         [("metrics", ("Linux",)), ("shared", ("Windows", "Linux")), ("windows", ("Windows",))])
        self.assertIn("on agent policies 'Windows', 'Linux'", both.describe_unlisted()[1])

        # A new agent policy has nothing in Fleet yet. An integration that names a Fleet agent policy
        # the profile doesn't list leaves that agent policy's other integrations out of the profile's scope.
        self.assertEqual(fleet.plan_push(client, profile([agent("new", "New")])).unlisted, [])
        self.assertEqual(fleet.plan_push(client, profile(packages=[integration("dest-pkg", parents=["dest-agent"])])).unlisted, [])

    OTHER = {"kibana": "https://other.example", "space": "default"}  # a stack the profile wasn't built from

    def test_push_to_another_stack_leaves_policies_that_only_share_the_profile_ids(self):
        # Stacks set up alike reuse fixed IDs: here the destination's metrics policy has the profile's auditd ID.
        client = FakeFleet([agent("shared-id", "Linux metrics", is_preconfigured=True)],
                           [integration("sys", "system-1", ["shared-id"]),
                            integration("shared-pkg", "linux-1", ["shared-id"], package={"name": "linux", "version": "1.0.0"})])
        client.installed["auditd_manager"] = {"version": "1.0.0"}
        auditd = integration("shared-pkg", "auditd_manager-1", ["shared-id"],
                             package={"name": "auditd_manager", "version": "1.0.0"})
        local = {**profile([agent("shared-id", "auditd")], [auditd]), "source": self.SOURCE}
        new_agent, new_package = fleet.derived_id("shared-id"), fleet.derived_id("shared-pkg")

        plan = fleet.plan_push(client, local, destination=self.OTHER)
        self.assertEqual([(change.action, change.target_id) for change in plan.changes],
                         [("create", new_agent), ("create", new_package)])
        self.assertEqual(plan.changes[1].body["policy_ids"], [new_agent])
        self.assertEqual(plan.unlisted, [])  # the metrics policy isn't the profile's
        text = "\n".join(plan.describe(full=True))
        self.assertIn("New ID: the profile's ID belongs to Fleet's agent policy 'Linux metrics', a different policy, "
                      "which push leaves as it is.", text)
        self.assertIn("New ID: the profile's ID belongs to Fleet's integration policy 'linux-1'", text)
        self.apply(client, plan)
        self.assertEqual(client.agents["shared-id"]["name"], "Linux metrics")
        self.assertEqual(client.packages["shared-pkg"]["name"], "linux-1")
        self.assertEqual(client.agents[new_agent]["name"], "auditd")
        self.assertEqual(client.packages[new_package]["policy_ids"], [new_agent])
        self.assertTrue(fleet.plan_push(client, local, destination=self.OTHER).is_empty)

        # The derived ID finds the policy again after a rename in the profile.
        local["agent_policies"][0]["name"] = "auditd hosts"
        plan = fleet.plan_push(client, local, destination=self.OTHER)
        self.assertEqual([(change.action, change.target_id, change.note) for change in plan.changes],
                         [("update", new_agent, "")])

    def test_push_to_another_stack_matches_profile_ids_under_the_same_name(self):
        # Stacks set up alike, or policies an earlier push created under the profile's IDs.
        client = FakeFleet([agent()], [integration()])
        local = {**profile([agent(description="edit")], [integration(description="edit")]), "source": self.SOURCE}
        plan = fleet.plan_push(client, local, destination=self.OTHER)
        self.assertEqual([(change.action, change.target_id) for change in plan.changes],
                         [("update", "agent-1"), ("update", "pkg-1")])

        # New policies get derived IDs; a profile without a source counts as from another stack.
        del local["source"]
        plan = fleet.plan_push(FakeFleet(), local, destination=self.OTHER)
        self.assertEqual([(change.action, change.target_id, change.note) for change in plan.changes],
                         [("create", fleet.derived_id("agent-1"), ""), ("create", fleet.derived_id("pkg-1"), "")])
        self.assertEqual(plan.changes[1].body["policy_ids"], [fleet.derived_id("agent-1")])

    def test_push_to_the_profile_stack_follows_ids_through_renames(self):
        local = {**profile([agent(name="New name")]), "source": self.SOURCE}
        plan = fleet.plan_push(FakeFleet([agent(name="Old name")]), local,
                               destination={"kibana": "https://KIBANA.example/", "space": "default"})
        self.assertEqual([(change.action, change.target_id) for change in plan.changes], [("update", "agent-1")])
        self.assertEqual(fleet.plan_push(FakeFleet(), local, destination=self.SOURCE).changes[0].target_id, "agent-1")
        with self.assertRaisesRegex(ToolError, "ID collision"):
            fleet.plan_push(FakeFleet([agent()], [integration(package={"name": "linux", "version": "1.0.0"})]),
                            {**profile([agent()], [integration()]), "source": self.SOURCE}, destination=self.SOURCE)

    def test_renaming_a_policy_pushed_to_another_stack_under_the_profile_id_explains_the_stop(self):
        client = FakeFleet([agent()], [integration()])
        local = {**profile([agent(name="Linux servers")], [integration()]), "source": self.SOURCE}
        with self.assertRaisesRegex(ToolError, r"Fleet's agent policy 'Linux' \[agent-1\] has the ID of the profile's "
                                               r"'Linux servers' under another name.*rename it in Kibana to match "
                                               r"the profile; if not, remove integration policy 'Linux system' from it"):
            fleet.plan_push(client, local, destination=self.OTHER)
        self.assertEqual(client.writes, [])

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

    def test_refresh_aligns_optional_qualifiers_while_retaining_local_edit(self):
        client = FakeFleet([agent()], [integration()])
        self.build(client)
        local = fleet.load_profile(self.path)
        local["package_policies"][0]["inputs"][0]["streams"][0]["enabled"] = False
        self.write(local)
        client.packages["pkg-1"]["inputs"][0].pop("policy_template")
        client.packages["pkg-1"]["inputs"][0]["streams"][0]["data_stream"].pop("type")
        self.build(client)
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
        with self.assertRaisesRegex(ToolError, "same destination") as raised:
            fleet.plan_push(client, profile([agent("a"), agent("b")]))
        self.assertIn("agent policy 'Linux' [a] and agent policy 'Linux' [b]", str(raised.exception))
        self.assertIn("'Linux' [existing]", str(raised.exception))
        self.assertIn("build_profile.py --fleet-base", str(raised.exception))

    def test_installed_package_preflight_fails_before_any_writes(self):
        client = FakeFleet()
        client.installed = {}
        with self.assertRaisesRegex(ToolError, "already be installed"):
            fleet.plan_push(client, profile([agent()], [integration()]))
        self.assertEqual(client.writes, [])

    def test_missing_packages_are_reported_together_with_what_is_installed(self):
        linux = integration("pkg-2", "Linux metrics", package={"name": "linux", "version": "1.1.0"})
        client = FakeFleet()
        client.installed = {"system": {"version": "2.7.0"}}
        with self.assertRaises(ToolError) as raised:
            fleet.plan_push(client, profile([agent()], [integration(), linux]))
        message = str(raised.exception)
        self.assertIn("linux 1.1.0 (not installed); system 2.6.0 (2.7.0 is installed)", message)
        self.assertIn("never upgrades, downgrades or repairs", message)
        self.assertIn("install_integrations: true", message)
        self.assertEqual(client.writes, [])

    def linux_profile(self):
        linux = integration("pkg-2", "Linux metrics", package={"name": "linux", "version": "1.1.0"})
        return profile([agent()], [integration(), linux])

    def test_missing_packages_can_be_planned_as_installs(self):
        client = FakeFleet()
        client.installed = {"system": {"version": "2.6.0"}}
        plan = fleet.plan_push(client, self.linux_profile(), install_missing=True)
        self.assertEqual(plan.installs, [fleet.PackageInstall("linux", "1.1.0", ("Linux metrics",))])
        self.assertIn("1 integration(s) to install", plan.summary())
        self.assertEqual(plan.describe_installs(), ["  Install integration linux 1.1.0  (for 'Linux metrics')"])
        self.assertEqual(client.writes, [])
        self.assertTrue(fleet.plan_push(FakeFleet([agent()], [integration()]), profile(packages=[integration()]),
                                        install_missing=True).is_empty)

    def test_install_off_names_the_setting_that_allows_it(self):
        client = FakeFleet()
        with self.assertRaisesRegex(ToolError, "install_integrations: true"):
            fleet.plan_push(client, self.linux_profile())

    def test_installs_never_upgrade_downgrade_or_repair(self):
        for metadata in ({"version": "2.7.0"}, {"version": "2.0.0"}, {"version": "2.6.0", "status": "installing"}):
            client = FakeFleet()
            client.installed = {"system": metadata}
            with self.subTest(metadata=metadata), self.assertRaises(ToolError) as raised:
                fleet.plan_push(client, self.linux_profile(), install_missing=True)
            message = str(raised.exception)
            self.assertIn("system 2.6.0", message)
            self.assertNotIn("linux", message)  # installable, so not a problem
            self.assertIn("never upgrades, downgrades or repairs", message)
            self.assertNotIn("install_integrations", message)

    def test_one_package_at_two_missing_versions_cannot_be_installed(self):
        old = integration("pkg-2", "Old linux", package={"name": "linux", "version": "1.0.0"})
        new = integration("pkg-3", "New linux", package={"name": "linux", "version": "1.1.0"})
        with self.assertRaisesRegex(ToolError, "several versions of one package: linux 1.0.0, linux 1.1.0"):
            fleet.plan_push(FakeFleet(), profile([agent()], [old, new]), install_missing=True)

    def test_apply_installs_and_verifies_before_any_policy_write(self):
        client = FakeFleet()
        plan = fleet.plan_push(client, self.linux_profile(), install_missing=True)
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertTrue(fleet.apply_plan(client, plan))
        self.assertEqual(client.writes[0], ("install", "linux", "1.1.0"))
        self.assertEqual([write[:2] for write in client.writes[1:]],
                         [("create", "agent"), ("create", "package"), ("create", "package")])
        self.assertIn("Fleet installed integration linux 1.1.0", output.getvalue())

    def test_install_that_outlives_the_request_is_waited_for(self):
        client = FakeFleet()
        plan = fleet.plan_push(client, self.linux_profile(), install_missing=True)
        client.install_result = ConnectionFailed("could not connect to Kibana (ConnectionError)")
        client.statuses = [None, "installing", "installed", "installed"]  # None: Kibana too busy to answer
        with patch.object(fleet, "INSTALL_POLL", 0), redirect_stdout(io.StringIO()):
            self.assertTrue(fleet.apply_plan(client, plan))
        self.assertEqual([write[0] for write in client.writes], ["install", "create", "create", "create"])

    def test_a_rolled_back_install_is_not_mistaken_for_a_finished_one(self):
        client = FakeFleet()
        plan = fleet.plan_push(client, self.linux_profile(), install_missing=True)
        client.install_result = ConnectionFailed("could not connect to Kibana (ConnectionError)")
        client.statuses = ["installing", "installed", "not_installed"]  # Fleet's last install step failed
        with patch.object(fleet, "INSTALL_POLL", 0), redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(ToolError, "Fleet reports it as not_installed"):
            fleet.apply_plan(client, plan)
        self.assertEqual([write[0] for write in client.writes], ["install"])

    def test_a_busy_kibana_is_asked_again_before_policies_are_written(self):
        client = FakeFleet()
        plan = fleet.plan_push(client, self.linux_profile(), install_missing=True)
        answers = iter([client.installed_packages(), ConnectionFailed("ReadTimeout")])
        original = client.installed_packages

        def installed_packages():
            answer = next(answers, None)
            if isinstance(answer, Exception):
                raise answer
            return original()

        client.installed_packages = installed_packages
        with patch.object(fleet, "INSTALL_POLL", 0), redirect_stdout(io.StringIO()):
            self.assertTrue(fleet.apply_plan(client, plan))
        self.assertEqual([write[0] for write in client.writes], ["install", "create", "create", "create"])

    def test_an_install_fleet_never_reports_on_stops_after_the_wait(self):
        client = FakeFleet()
        plan = fleet.plan_push(client, self.linux_profile(), install_missing=True)
        client.install_result = ConnectionFailed("could not connect to Kibana (ConnectionError)")
        client.statuses = [None] * 5
        with patch.object(fleet, "INSTALL_WAIT", 0), redirect_stdout(io.StringIO()), \
                self.assertRaisesRegex(ToolError, "Fleet didn't say whether it is installed"):
            fleet.apply_plan(client, plan)
        self.assertEqual([write[0] for write in client.writes], ["install"])

    def test_failed_or_unfinished_install_writes_no_policies(self):
        for result, message in ((ConnectionFailed("Kibana request failed (HTTP 500)"), "reports it as not_installed"),
                                ({"version": "1.1.0", "status": "installing"}, "not fully installed")):
            client = FakeFleet()
            plan = fleet.plan_push(client, self.linux_profile(), install_missing=True)
            client.install_result = result
            with self.subTest(result=result), redirect_stdout(io.StringIO()), \
                    self.assertRaisesRegex(ToolError, message) as raised:
                fleet.apply_plan(client, plan)
            self.assertIn("no fleet policies were written", str(raised.exception).lower())
            self.assertEqual([write[0] for write in client.writes], ["install"])

    def test_reviewed_install_made_meanwhile_is_skipped_but_another_version_is_a_conflict(self):
        client = FakeFleet()
        plan = fleet.plan_push(client, self.linux_profile(), install_missing=True)
        client.installed["linux"] = {"version": "1.1.0"}
        self.apply(client, plan)
        self.assertNotIn("install", [write[0] for write in client.writes])

        client = FakeFleet()
        plan = fleet.plan_push(client, self.linux_profile(), install_missing=True)
        client.installed["linux"] = {"version": "1.2.0"}
        with self.assertRaisesRegex(ToolError, "changed since review"):
            fleet.apply_plan(client, plan)
        self.assertEqual(client.writes, [])

    def test_failed_or_installing_package_is_not_a_satisfied_dependency(self):
        client = FakeFleet([agent()])
        for metadata in ({"version": "2.6.0", "status": "installing"},
                         {"version": "2.6.0", "installationInfo": {"install_status": "failed"}}):
            client.installed = {"system": metadata}
            with self.assertRaisesRegex(ToolError, r"system 2\.6\.0 \(not fully installed\)"):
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
        self.build(client)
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

    def test_changes_to_managed_policies_are_skipped_and_listed(self):
        for flags in ({"is_managed": True}, {"is_managed": True, "is_preconfigured": True}):
            client = FakeFleet([agent(**flags)])
            self.assertTrue(fleet.plan_push(client, profile([agent()])).is_empty)
            plan = fleet.plan_push(client, profile([agent(description="change")]))
            self.assertTrue(plan.is_empty)
            self.assertEqual(plan.unchanged, 0)
            self.assertEqual([(change.action, change.target_id) for change in plan.skipped], [("update", "agent-1")])
            self.assertIn("1 skipped: Fleet refuses changes to managed policies", plan.summary())
            text = "\n".join(plan.describe())
            self.assertIn("  Skip agent policy 'Linux' [agent-1]", text)
            self.assertIn("Not pushed: it is managed (hosted), and Fleet refuses changes to it.", text)
            self.assertIn("description  (not set) -> change", text)

    def test_the_rest_of_the_profile_is_pushed_around_managed_policies(self):
        managed = agent("hosted", "Elastic Cloud agent policy", is_managed=True)
        client = FakeFleet([agent(), managed], [integration(is_managed=True)])
        client.installed = {}  # a skipped integration policy needs nothing installed
        plan = fleet.plan_push(client, profile(
            [agent(description="change"), agent("hosted", "Elastic Cloud agent policy", description="change")],
            [integration(description="change"), integration("pkg-2", "Cloud system", ["hosted"])],
        ))
        self.assertEqual([change.target_id for change in plan.changes], ["agent-1"])
        self.assertEqual([(change.target_id, change.refused) for change in plan.skipped], [
            ("hosted", "it is managed (hosted), and Fleet refuses changes to it"),
            ("pkg-1", "it is managed (hosted), and Fleet refuses changes to it"),
            ("pkg-2", "agent policy 'Elastic Cloud agent policy' is managed (hosted), and Fleet refuses new "
                      "integrations in it"),
        ])
        self.assertEqual(plan.installs, [])
        self.apply(client, plan)
        self.assertEqual([(action, kind) for action, kind, _ in client.writes], [("update", "agent")])
        self.assertEqual(client.agents["agent-1"]["description"], "change")
        self.assertNotIn("description", client.agents["hosted"])

    def test_preconfigured_policy_changes_are_reviewed_and_applied(self):
        # Fleet accepts changes to a preconfigured policy that isn't managed and keeps them.
        client = FakeFleet([agent(is_preconfigured=True)])
        plan = fleet.plan_push(client, profile([agent(description="change")]))
        self.assertEqual([(change.action, change.target_id) for change in plan.changes], [("update", "agent-1")])
        self.apply(client, plan)
        self.assertEqual(client.agents["agent-1"]["description"], "change")

    def test_policy_that_became_managed_after_review_is_not_written(self):
        client = FakeFleet([agent(is_preconfigured=True)])
        plan = fleet.plan_push(client, profile([agent(description="change")]))
        client.agents["agent-1"]["is_managed"] = True
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ToolError, "became managed since review"):
            fleet.apply_plan(client, plan)
        self.assertEqual(client.writes, [])

    def test_named_setting_lists_preserve_remote_only_items(self):
        client = FakeFleet([agent(agent_features=[{"name": "a", "enabled": True}, {"name": "b", "enabled": True}],
                                 global_data_tags=[{"name": "env", "value": "remote"}, {"name": "owner", "value": "ops"}])])
        local = agent(agent_features=[{"name": "a", "enabled": False}], global_data_tags=[{"name": "env", "value": "local"}])
        plan = fleet.plan_push(client, profile([local]))
        body = plan.changes[0].body
        self.assertEqual(body["agent_features"], [{"name": "a", "enabled": False}, {"name": "b", "enabled": True}])
        self.assertEqual(body["global_data_tags"], [{"name": "env", "value": "local"}, {"name": "owner", "value": "ops"}])

    def test_secret_refs_are_redacted_on_build_and_preserved_on_update(self):
        package = integration(vars={"api_key": {"type": "password", "value": {"id": "secret-reference", "isSecretRef": True}}})
        client = FakeFleet([agent()], [package])
        result = self.build(client)
        saved = fleet.load_profile(self.path)
        self.assertTrue(result.secrets)
        self.assertNotIn("secret-reference", self.path.read_text())
        self.assertEqual(saved["package_policies"][0]["vars"]["api_key"]["value"], fleet.SECRET)
        saved["package_policies"][0]["description"] = "changed"
        plan = fleet.plan_push(client, saved)
        self.assertEqual(plan.changes[0].body["vars"]["api_key"]["value"], {"id": "secret-reference", "isSecretRef": True})
        self.assertNotIn("secret-reference", "\n".join(plan.describe()))
        self.apply(client, plan)

    def test_review_shows_each_changed_setting_with_both_values(self):
        remote = integration(vars={"hosts": {"type": "text", "value": ["https://old:9200"]}})
        local = integration(
            vars={"hosts": {"type": "text", "value": ["https://new:9200"]}},
            inputs=[{"type": "logfile", "policy_template": "system", "enabled": False,
                     "streams": [stream(vars={"paths": {"type": "text", "value": ["/var/log/secure"]}})]}],
        )
        plan = fleet.plan_push(FakeFleet([agent()], [remote]), profile(packages=[local]))

        settings = {item.path: (item.before, item.after) for item in plan.changes[0].settings()}
        self.assertEqual(settings, {
            "inputs[logfile/system].enabled": (True, False),
            "inputs[logfile/system].streams[system.auth/logs].vars.paths": (None, ["/var/log/secure"]),
            "vars.hosts": (["https://old:9200"], ["https://new:9200"]),
        })
        text = "\n".join(plan.describe())
        self.assertIn("  Update integration policy 'Linux system' [pkg-1]", text)
        self.assertIn("inputs[logfile/system].enabled", text)
        self.assertIn("true -> false", text)
        self.assertIn("+/var/log/secure", text)
        self.assertIn("+https://new:9200  -https://old:9200", text)
        self.assertEqual(plan.summary(), "agent and integration policies (0 new, 1 updated; 0 unchanged)")

    def test_review_never_shows_secret_values(self):
        remote = integration(vars={
            "api_key": {"type": "text", "value": "remote-api-key"},
            "password": {"type": "password", "value": "remote-password"},
            "stored": {"type": "password", "value": {"id": "secret-reference", "isSecretRef": True}},
            "hosts": {"type": "text", "value": "https://user:remote-url-pass@old:9200"},
            "ssl": {"type": "yaml", "value": "key: remote-private-key"},
        })
        local = integration(vars={
            "api_key": {"type": "text", "value": "local-api-key"},
            "password": {"type": "password", "value": "local-password"},
            "stored": {"type": "password", "value": "new-stored-secret"},
            "hosts": {"type": "text", "value": "https://user:local-url-pass@new:9200"},
            "ssl": {"type": "yaml", "value": "key: local-private-key"},
            "token": {"value": "brand-new-token"},
        })
        client = FakeFleet([agent()], [remote])
        plan = fleet.plan_push(client, profile(packages=[local]))

        secrets = {item.path for item in plan.changes[0].settings() if item.secret}
        self.assertEqual(secrets, {"vars.api_key", "vars.password", "vars.stored", "vars.hosts", "vars.ssl",
                                   "vars.token"})
        for full in (False, True):
            text = "\n".join(plan.describe(full=full))
            for value in ("api-key", "password\n", "remote-password", "local-password", "secret-reference",
                          "new-stored-secret", "url-pass", "private-key", "brand-new-token"):
                self.assertNotIn(value, text)
            self.assertIn("(secret value changed; not shown)", text)
            self.assertIn("(secret value set; not shown)", text)
        # Free-form YAML can embed credentials under its own keys.
        for embedded in ("server.limits:\n  password: yaml-pass\n", "headers:\n  Authorization: Bearer yaml-pass\n",
                         "- add_fields:\n    fields:\n      \"api_key\": yaml-pass\n", "token=yaml-pass",
                         "-----BEGIN RSA PRIVATE KEY-----\nyaml-pass\n"):
            plan = fleet.plan_push(FakeFleet([agent()], [integration()]), profile(packages=[
                integration(vars={"custom": {"type": "yaml", "value": embedded}})]))
            with self.subTest(embedded=embedded):
                self.assertNotIn("yaml-pass", "\n".join(plan.describe(full=True)))
                self.assertTrue(plan.changes[0].settings()[0].secret)
        plain = fleet.plan_push(FakeFleet([agent()], [integration()]), profile(packages=[
            integration(vars={"processors": {"type": "yaml", "value": "- drop_fields:\n    fields: [host.ip]\n"}})]))
        self.assertIn("drop_fields", "\n".join(plain.describe(full=True)))
        # Fleet's generated stream configuration repeats variable values.
        compiled = integration(inputs=[{"type": "logfile", "policy_template": "system", "enabled": True,
                                        "streams": [stream(compiled_stream={"password": "compiled-secret"})]}])
        plan = fleet.plan_push(FakeFleet([agent()], [compiled]), profile(packages=[integration(description="x")]))
        self.assertNotIn("compiled-secret", "\n".join(plan.describe(full=True)))

    def test_review_lists_the_settings_of_new_policies(self):
        plan = fleet.plan_push(FakeFleet(), profile([agent(description="Linux servers")]))

        text = "\n".join(plan.describe())
        self.assertIn("  Create agent policy 'Linux' [agent-1]", text)
        self.assertIn("description", text)
        self.assertIn("Linux servers", text)
        self.assertIn("monitoring_enabled  logs, metrics", text)
        self.assertNotIn("(not set)", text)

    def test_long_reviews_are_truncated_unless_full(self):
        many = {f"setting_{index:02}": {"type": "text", "value": f"value-{index}"} for index in range(20)}
        plan = fleet.plan_push(FakeFleet([agent()], [integration()]), profile(packages=[integration(vars=many)]))

        short = "\n".join(plan.describe())
        self.assertIn("vars.setting_14", short)
        self.assertNotIn("vars.setting_15", short)
        self.assertIn("... and 5 more setting(s) (use --diff to list all)", short)
        full = "\n".join(plan.describe(full=True))
        self.assertIn("vars.setting_19", full)
        self.assertNotIn("more setting(s)", full)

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
