import contextlib
import copy
import io
import itertools
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml
from kibana import Kibana

import sync
from tests.elastic import isolate_cli
from detection_tooling import TOOL_ROOT, ToolError, config as config_module, elastic, exceptions
from detection_tooling.config import Config, load_config
from detection_tooling.workspace import Workspace
from detection_tooling.elastic import BulkResult, ImportResult
from detection_tooling.rules import LocalRule, comparable

LIST_ID = "00000000-0000-4000-8000-000000000001"
KEY = (LIST_ID, "single")

# The request fields Kibana's exception APIs accept; anything else is rejected.
ALLOWED = {
    "create list": {"list_id", "namespace_type", "name", "description", "type", "os_types", "tags", "meta", "version"},
    "update list": {"_version", "id", "list_id", "namespace_type", "name", "description", "type", "os_types", "tags",
                    "meta", "version"},
    "create item": {"item_id", "list_id", "namespace_type", "name", "description", "type", "entries", "os_types",
                    "tags", "comments", "expire_time", "meta"},
    "update item": {"_version", "id", "item_id", "namespace_type", "name", "description", "type", "entries",
                    "os_types", "tags", "comments", "expire_time", "meta"},
}


class FakeKibana:
    """Kibana's exception list and rule APIs, with Kibana's bookkeeping."""

    def __init__(self):
        self.lists: dict[tuple, dict] = {}
        self.items: dict[tuple, dict[str, dict]] = {}
        self.rules: dict[str, dict] = {}
        self.writes: list[str] = []
        self._clock = itertools.count(1)
        self._ids = itertools.count(1)

    def _stamp(self) -> str:
        return f"2026-10-21T09:{next(self._clock):05d}Z"

    def _id(self, prefix) -> str:
        return f"{prefix}-{next(self._ids)}"

    @staticmethod
    def _check(action, body):
        unknown = set(body) - ALLOWED[action]
        if unknown:
            raise ToolError(f"400 invalid keys {sorted(unknown)}")

    # -- setup helpers, as if done by an analyst in the Kibana UI ------------
    def add_list(self, list_id=LIST_ID, name="Exceptions for rule - Git download", type_="rule_default",
                 namespace="single", user="analyst"):
        stamp = self._stamp()
        container = {
            "id": self._id("list"), "_version": self._id("v"), "tie_breaker_id": "t", "version": 1,
            "immutable": False, "list_id": list_id, "name": name, "type": type_, "namespace_type": namespace,
            "description": "Exception list", "os_types": [], "tags": [], "created_at": stamp, "created_by": user,
            "updated_at": stamp, "updated_by": user,
        }
        self.lists[(list_id, namespace)] = container
        self.items[(list_id, namespace)] = {}
        return container

    def add_item(self, item_id, name="Git on test host", key=KEY, value="/usr/bin/git", user="analyst"):
        stamp = self._stamp()
        item = {
            "id": self._id("item"), "_version": self._id("v"), "tie_breaker_id": "t", "item_id": item_id,
            "list_id": key[0], "namespace_type": key[1], "type": "simple", "name": name,
            "description": "Exception list item", "os_types": [], "tags": [],
            "entries": [{"type": "match", "field": "process.executable", "value": value, "operator": "included"}],
            "comments": [{"id": self._id("c"), "comment": "From an alert", "created_at": stamp, "created_by": user}],
            "created_at": stamp, "created_by": user, "updated_at": stamp, "updated_by": user,
        }
        self.items[key][item_id] = item
        return item

    def edit_item(self, item_id, key=KEY, **changes):
        item = self.items[key][item_id]
        item.update(changes, updated_at=self._stamp(), updated_by="analyst", _version=self._id("v"))

    def add_rule(self, rule_id, name, *keys):
        self.rules[rule_id] = {"rule_id": rule_id, "name": name, "enabled": True, "exceptions_list": [
            {"id": self.lists[key]["id"], "list_id": key[0], "type": self.lists[key]["type"], "namespace_type": key[1]}
            for key in keys
        ]}

    # -- the API, as used through detection_tooling.elastic ------------------
    def fetch_exception_list(self, _kibana, list_id, namespace):
        key = (list_id, namespace)
        if key not in self.lists:
            return None
        return copy.deepcopy({"list": self.lists[key], "items": list(self.items[key].values())})

    def fetch_rules(self, _kibana=None):
        return copy.deepcopy(self.rules)

    def create_exception_list(self, _kibana, body):
        self._check("create list", body)
        key = (body["list_id"], body.get("namespace_type", "single"))
        if key in self.lists:
            raise ToolError("409 list already exists")
        self.writes.append(f"create list {key[0]}")
        stamp = self._stamp()
        container = {**body, "id": self._id("list"), "_version": self._id("v"), "tie_breaker_id": "t",
                     "version": 1, "immutable": False, "created_at": stamp, "created_by": "pusher",
                     "updated_at": stamp, "updated_by": "pusher"}
        self.lists[key] = container
        self.items[key] = {}
        return copy.deepcopy(container)

    def update_exception_list(self, _kibana, body):
        self._check("update list", body)
        key = (body["list_id"], body.get("namespace_type", "single"))
        current = self.lists[key]
        if body.get("_version") not in (None, current["_version"]):
            raise ToolError("409 version conflict")
        self.writes.append(f"update list {key[0]}")
        current.update({k: v for k, v in body.items() if k != "_version"},
                       updated_at=self._stamp(), updated_by="pusher", _version=self._id("v"))
        return copy.deepcopy(current)

    def _comments(self, incoming, existing):
        if len(incoming) < len(existing):
            raise ToolError("403 Comments cannot be deleted, only new comments may be added")
        result = []
        for index, comment in enumerate(incoming):
            if set(comment) - {"comment", "id"}:
                raise ToolError(f"400 invalid comment keys {sorted(comment)}")
            if index < len(existing):
                if comment.get("id") != existing[index]["id"] or comment["comment"] != existing[index]["comment"]:
                    raise ToolError("403 existing comments must be passed unchanged")
                result.append(existing[index])
            else:
                result.append({"id": self._id("c"), "comment": comment["comment"],
                               "created_at": self._stamp(), "created_by": "pusher"})
        return result

    def create_exception_item(self, _kibana, body):
        self._check("create item", body)
        key = (body["list_id"], body.get("namespace_type", "single"))
        if key not in self.lists:
            raise ToolError("404 list not found")
        if body["item_id"] in self.items[key]:
            raise ToolError("409 item already exists")
        self.writes.append(f"create item {body['item_id']}")
        stamp = self._stamp()
        item = {**body, "namespace_type": key[1], "id": self._id("item"), "_version": self._id("v"),
                "tie_breaker_id": "t", "comments": self._comments(body.get("comments", []), []),
                "created_at": stamp, "created_by": "pusher", "updated_at": stamp, "updated_by": "pusher"}
        self.items[key][body["item_id"]] = item
        return copy.deepcopy(item)

    def update_exception_item(self, _kibana, body):
        self._check("update item", body)
        key = next(key for key, items in self.items.items() if body["item_id"] in items and key[1] == body["namespace_type"])
        current = self.items[key][body["item_id"]]
        if body.get("_version") not in (None, current["_version"]):
            raise ToolError("409 version conflict")
        self.writes.append(f"update item {body['item_id']}")
        replaced = {k: v for k, v in body.items() if k != "_version"}
        replaced["comments"] = self._comments(body.get("comments", []), current["comments"])
        keep = {k: current[k] for k in ("id", "tie_breaker_id", "list_id", "created_at", "created_by")}
        self.items[key][body["item_id"]] = {**replaced, **keep, "_version": self._id("v"),
                                            "updated_at": self._stamp(), "updated_by": "pusher"}
        return copy.deepcopy(self.items[key][body["item_id"]])

    def set_rule_exceptions(self, _kibana, rule_id, references):
        if rule_id not in self.rules:
            raise ToolError("404 rule not found")
        for reference in references:
            if (reference["list_id"], reference["namespace_type"]) not in self.lists:
                raise ToolError("400 references a non existent exception list")
        self.writes.append(f"attach {rule_id}")
        self.rules[rule_id]["exceptions_list"] = copy.deepcopy(references)

    @contextlib.contextmanager
    def serving(self):
        with contextlib.ExitStack() as stack:
            for name in ("fetch_exception_list", "create_exception_list", "update_exception_list",
                         "create_exception_item", "update_exception_item", "set_rule_exceptions"):
                stack.enter_context(patch.object(elastic, name, getattr(self, name)))
            yield self


class SyncTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        isolate_cli(self, self.root)
        self.directory = self.root / "exceptions"
        self.kibana = FakeKibana()
        # Where sync.py keeps this Kibana's sync state (KIBANA_URL in the command tests).
        self.state_path = self.root / "state" / "exceptions" / "kibana.example" / "default.yml"

    def state(self):
        return exceptions.SyncState.load(self.state_path)

    def pull(self):
        with self.kibana.serving():
            return exceptions.pull_exception_lists(None, self.kibana.fetch_rules(), self.directory, self.state())

    def plan(self, created_rules=None, *, recreate=False):
        with self.kibana.serving():
            local = exceptions.load_local_lists(self.directory)
            return exceptions.plan_exception_push(
                None, local, self.directory, self.kibana.fetch_rules(), created_rules or {},
                state=self.state(), recreate_missing=recreate,
            )

    def push(self, created_rules=None, *, recreate=False):
        """Plan and apply like sync.py push does; returns the plan."""
        plan = self.plan(created_rules, recreate=recreate)
        with self.kibana.serving(), contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(io.StringIO()) as errors:
            done, ok = exceptions.apply_exception_changes(None, plan)
            if plan.attach:
                ok = exceptions.attach_exception_lists(None, plan, self.kibana.fetch_rules()) and ok
            if done:
                exceptions.record_pushed(None, plan, done)
        self.assertTrue(ok, errors.getvalue())
        return plan

    def file(self, name=f"{LIST_ID}.yml") -> Path:
        return self.directory / name

    def data(self, name=f"{LIST_ID}.yml") -> dict:
        return yaml.safe_load(self.file(name).read_text(encoding="utf-8"))

    def write(self, data, name=f"{LIST_ID}.yml"):
        self.directory.mkdir(parents=True, exist_ok=True)
        self.file(name).write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")

    def files(self):
        paths = [*self.directory.glob("*.yml"), self.state_path]
        return {path: path.read_text() for path in paths if path.is_file()}

    def assert_in_sync(self, *, recreate=False):
        """Nothing left to push or pull, and no file or sync state is rewritten."""
        before = self.files()
        writes = list(self.kibana.writes)
        plan = self.plan(recreate=recreate)
        self.assertTrue(plan.is_empty, exceptions.describe_plan(plan))
        self.assertEqual(plan.skipped, [])
        result = self.pull()
        self.assertEqual((result.created, result.updated, result.kept_local), ([], [], []))
        self.assertEqual(self.files(), before)
        self.assertEqual(self.kibana.writes, writes)


class RoundTripTests(SyncTestCase):
    def setUp(self):
        super().setUp()
        self.kibana.add_list()
        self.kibana.add_item("feed0001")
        self.kibana.add_rule("rule-git", "Git download", KEY)

    def test_pull_then_push_changes_nothing(self):
        result = self.pull()
        self.assertEqual(len(result.created), 1)
        plan = self.plan()
        self.assertTrue(plan.is_empty)
        self.assertEqual(plan.unchanged, 1)
        self.assert_in_sync()

    def test_local_edit_is_pushed_once(self):
        self.pull()
        data = self.data()
        data["items"][0]["entries"][0]["value"] = "/usr/local/bin/git"
        data["items"][0]["comments"].append({"comment": "Also the local build"})
        self.write(data)

        plan = self.push()

        self.assertEqual([(change.action, change.fields) for change in plan.changes],
                         [("update item", ("entries", "comments"))])
        item = self.kibana.items[KEY]["feed0001"]
        self.assertEqual(item["entries"][0]["value"], "/usr/local/bin/git")
        self.assertEqual([c["comment"] for c in item["comments"]], ["From an alert", "Also the local build"])
        self.assertEqual(item["comments"][0]["created_by"], "analyst")  # existing comment untouched
        # The sync state records Kibana's new timestamp; the file only the comment text.
        self.assertEqual(self.state().lists[KEY]["items"]["feed0001"], item["updated_at"])
        self.assertEqual(self.data()["items"][0]["comments"],
                         [{"comment": "From an alert"}, {"comment": "Also the local build"}])
        self.assert_in_sync()

    def test_changes_made_in_kibana_are_never_overwritten(self):
        self.pull()
        self.kibana.edit_item("feed0001", name="Git (reviewed)")
        data = self.data()
        data["items"][0]["description"] = "Edited locally too"
        self.write(data)

        plan = self.plan()
        self.assertEqual(plan.changes, [])
        self.assertEqual(plan.skipped, [
            "Exceptions for rule - Git download / Git on test host: changed in Kibana since it was last synced; "
            "pull to get Kibana's version",
        ])
        # Pull takes Kibana's version when both sides changed.
        self.pull()
        self.assertEqual(self.data()["items"][0]["name"], "Git (reviewed)")
        self.assert_in_sync()

    def test_items_deleted_in_kibana_are_not_recreated(self):
        self.pull()
        del self.kibana.items[KEY]["feed0001"]
        self.kibana.add_item("other", name="Other")

        plan = self.plan()
        self.assertEqual(plan.changes, [])
        self.assertIn("deleted in Kibana since it was last synced; not recreated "
                      "(recreate_exceptions: true recreates it)", plan.skipped[0])
        self.assertEqual(plan.kibana_only, 1)

        result = self.pull()
        self.assertEqual(result.dropped, 1)
        self.assertEqual([item["item_id"] for item in self.data()["items"]], ["other"])
        self.assert_in_sync()

    def test_pull_keeps_local_changes_that_were_not_pushed(self):
        self.pull()
        data = self.data()
        data["items"][0]["name"] = "Renamed locally"
        data["items"].append({"item_id": "new-local", "name": "Local only", "description": "d",
                              "entries": [{"type": "exists", "field": "user.name", "operator": "excluded"}]})
        self.write(data)
        self.kibana.add_item("from-kibana", name="Added in Kibana")

        result = self.pull()

        self.assertEqual(result.kept_local, [
            "Exceptions for rule - Git download / Renamed locally",
            "Exceptions for rule - Git download / Local only (new)",
        ])
        names = [item["name"] for item in self.data()["items"]]
        self.assertEqual(names, ["Renamed locally", "Local only", "Added in Kibana"])  # the file's order first
        self.push()
        self.assertEqual(self.kibana.items[KEY]["feed0001"]["name"], "Renamed locally")
        self.assertIn("new-local", self.kibana.items[KEY])
        self.assert_in_sync()

    def test_lists_deleted_in_kibana_are_not_recreated(self):
        self.pull()
        del self.kibana.lists[KEY], self.kibana.items[KEY]
        plan = self.plan()
        self.assertEqual(plan.changes, [])
        self.assertIn("deleted in Kibana since it was last synced; not recreated", plan.skipped[0])
        result = self.pull()
        self.assertEqual(result.missing, [(LIST_ID, [{"rule_id": "rule-git", "name": "Git download"}], self.file())])
        self.assertTrue(self.file().exists())  # files are never deleted
        warning = f"  WARNING: {self.file().name}: list {LIST_ID} was deleted in Kibana; file kept"
        self.assertIn(warning, exceptions.describe(result, self.directory))
        self.assertIn(warning + ", so push recreates the list; delete the file to keep it out of Kibana",
                      exceptions.describe(result, self.directory, recreate=True))

    def test_recreating_restores_missing_items_and_lists_once(self):
        self.pull()
        del self.kibana.items[KEY]["feed0001"]
        plan = self.push(recreate=True)
        self.assertEqual([(change.action, change.recreated) for change in plan.changes], [("create item", True)])
        self.assertEqual(exceptions.describe_plan(plan)[0], "  + item    Exceptions for rule - Git download / "
                         "Git on test host  (recreated: deleted in Kibana since the last sync)")
        self.assertEqual(exceptions.summary(plan), "exception list changes: 1 recreated item(s)")
        self.assertEqual(self.kibana.items[KEY]["feed0001"]["entries"][0]["value"], "/usr/bin/git")
        self.assert_in_sync(recreate=True)

        del self.kibana.lists[KEY], self.kibana.items[KEY]
        plan = self.push(recreate=True)
        self.assertEqual([(change.action, change.recreated) for change in plan.changes],
                         [("create list", True), ("create item", True)])
        self.assertEqual(exceptions.summary(plan), "exception list changes: 1 recreated list(s), 1 recreated item(s)")
        self.assert_in_sync(recreate=True)

    def use(self, kibana, state_path):
        """Switch to another installation; the exception directory stays the same."""
        self.kibana, self.state_path = kibana, state_path

    def test_one_directory_serves_several_installations(self):
        self.pull()
        data = self.data()
        self.assertNotIn("updated_at", data["list"])
        self.assertEqual(data["items"][0]["comments"], [{"comment": "From an alert"}])
        first, second = (self.kibana, self.state_path), (FakeKibana(), self.root / "state" / "second.yml")
        second[0].rules["rule-git"] = {"rule_id": "rule-git", "name": "Git download", "enabled": True,
                                       "exceptions_list": []}

        # Never synced with the second installation: created, not recreated.
        self.use(*second)
        plan = self.push()
        self.assertEqual([(change.action, change.recreated) for change in plan.changes],
                         [("create list", False), ("create item", False)])
        self.assertEqual([attachment.rule_id for attachment in plan.attach], ["rule-git"])
        self.assertEqual(second[0].rules["rule-git"]["exceptions_list"][0]["list_id"], LIST_ID)
        self.assertEqual(second[0].items[KEY]["feed0001"]["entries"], first[0].items[KEY]["feed0001"]["entries"])
        self.assertEqual(self.data(), data)  # the files keep no trace of either installation
        self.assert_in_sync()
        self.use(*first)
        self.assert_in_sync()

        # A local edit reaches both, each judged against its own last sync.
        data["items"][0]["entries"][0]["value"] = "/opt/git/bin/git"
        self.write(data)
        for installation in (first, second):
            self.use(*installation)
            plan = self.push()
            self.assertEqual([change.action for change in plan.changes], ["update item"])
            self.assertEqual(self.kibana.items[KEY]["feed0001"]["entries"][0]["value"], "/opt/git/bin/git")
        for installation in (first, second):
            self.use(*installation)
            self.assert_in_sync()

        # An item deleted in one installation counts as deleted there only.
        del second[0].items[KEY]["feed0001"]
        self.use(*second)
        self.assertIn("deleted in Kibana since it was last synced; not recreated", self.plan().skipped[0])
        self.use(*first)
        self.assert_in_sync()

    def test_a_list_detached_in_kibana_is_not_attached_again(self):
        self.pull()
        self.kibana.rules["rule-git"]["exceptions_list"] = []
        self.pull()
        self.assertEqual(self.data()["rules"], [])
        self.assert_in_sync()


class LegacyFileTests(SyncTestCase):
    """Files written before sync states existed carry Kibana's timestamps themselves."""

    def setUp(self):
        super().setUp()
        self.kibana.add_list()
        self.kibana.add_item("feed0001")
        self.kibana.add_item("second", name="Second")
        self.kibana.add_rule("rule-git", "Git download", KEY)

    def write_legacy(self):
        def legacy(data):
            return {key: value for key, value in data.items() if key not in exceptions.INTERNAL_FIELDS}

        self.write({"list": legacy(self.kibana.lists[KEY]), "rules": [{"rule_id": "rule-git", "name": "Git download"}],
                    "items": [legacy(item) for item in self.kibana.items[KEY].values()]})

    def test_pull_moves_matching_timestamps_into_the_sync_state(self):
        self.write_legacy()
        self.pull()
        self.assertNotIn("updated_at", self.data()["items"][0])
        self.assertEqual(self.state().lists[KEY]["items"]["feed0001"], self.kibana.items[KEY]["feed0001"]["updated_at"])
        self.assert_in_sync()

    def test_push_keeps_protecting_what_the_old_timestamps_recorded(self):
        self.write_legacy()
        data = self.data()
        data["items"][0]["name"] = "Edited locally"
        self.write(data)
        del self.kibana.items[KEY]["second"]  # deleted in Kibana since the last sync
        plan = self.push()
        self.assertEqual([change.action for change in plan.changes], ["update item"])
        self.assertEqual(plan.skipped, [f"Exceptions for rule - Git download / Second: {exceptions.NOT_RECREATED}"])
        self.assertNotIn("updated_at", self.data()["items"][1])  # rewritten without them
        self.assertIn("second", self.state().lists[KEY]["items"])  # still known as deleted
        self.pull()
        self.assertEqual([item["item_id"] for item in self.data()["items"]], ["feed0001"])
        self.assert_in_sync()

    def test_timestamps_of_another_installation_count_as_never_synced(self):
        self.write_legacy()
        other = FakeKibana()
        other._clock = itertools.count(500)  # its own timestamps
        other.add_list()
        other.add_item("feed0001", value="/usr/local/bin/git")
        other.add_rule("rule-git", "Git download", KEY)
        self.kibana, self.state_path = other, self.root / "state" / "other.yml"
        plan = self.plan()
        self.assertEqual([(change.action, change.item_id, change.recreated) for change in plan.changes],
                         [("create item", "second", False)])
        self.assertEqual(plan.skipped, ["Exceptions for rule - Git download / Git on test host: exists in Kibana with "
                                        "different content and was never synced with it; pull first"])

    def test_old_files_in_the_default_directory_are_that_spaces_own(self):
        self.write_legacy()
        del self.kibana.lists[KEY], self.kibana.items[KEY]
        # Nothing in Kibana can confirm the timestamps of a deleted list, so elsewhere it looks new.
        self.assertEqual([change.action for change in self.plan().changes],
                         ["create list", "create item", "create item"])
        with self.kibana.serving():
            plan = exceptions.plan_exception_push(
                None, exceptions.load_local_lists(self.directory), self.directory, self.kibana.fetch_rules(), {},
                state=exceptions.SyncState(legacy_home=True),
            )
        self.assertEqual(plan.changes, [])
        self.assertEqual(plan.skipped, [f"Exceptions for rule - Git download: {exceptions.NOT_RECREATED}"])

        config = Config(workspace=Workspace(self.root), kibana_url="https://kibana.example")
        self.assertTrue(exceptions.state_for(config, exceptions.default_directory(config)).legacy_home)
        state = exceptions.state_for(config, self.directory)
        self.assertFalse(state.legacy_home)
        self.assertEqual(state.path, self.state_path)


class NewListTests(SyncTestCase):
    def local_list(self, *rule_ids):
        return {
            "list": {"list_id": "tuning-shared", "name": "Shared tuning", "type": "detection",
                     "description": "Exceptions shared by several rules"},
            "rules": [{"rule_id": rule_id, "name": rule_id} for rule_id in rule_ids],
            "items": [{"item_id": "backup-host", "name": "Backup server", "description": "Nightly backups",
                       "entries": [{"type": "match", "field": "host.name", "value": "backup01",
                                    "operator": "included"}],
                       "comments": [{"comment": "Approved by the SOC"}]}],
        }

    def test_locally_written_lists_are_created_attached_and_recorded(self):
        self.kibana.add_list("endpoint_list", "Endpoint list", "endpoint", "agnostic")
        self.kibana.add_rule("rule-a", "Rule A", ("endpoint_list", "agnostic"))
        self.kibana.add_rule("rule-b", "Rule B")
        self.write(self.local_list("rule-a", "rule-b", "rule-missing"), "shared.yml")

        plan = self.push()

        self.assertEqual([change.action for change in plan.changes], ["create list", "create item"])
        self.assertEqual([(a.rule_id, a.key) for a in plan.attach],
                         [("rule-a", ("tuning-shared", "single")), ("rule-b", ("tuning-shared", "single"))])
        self.assertEqual(plan.skipped, ["Shared tuning: rule rule-missing is not in Kibana and not pushed; not attached"])
        # Existing references are kept; the new one uses the list's Kibana id.
        references = self.kibana.rules["rule-a"]["exceptions_list"]
        self.assertEqual([r["list_id"] for r in references], ["endpoint_list", "tuning-shared"])
        self.assertEqual(references[1]["id"], self.kibana.lists[("tuning-shared", "single")]["id"])
        recorded = self.data("shared.yml")
        self.assertNotIn("created_by", recorded["list"])
        self.assertEqual(recorded["items"][0]["comments"], [{"comment": "Approved by the SOC"}])
        state = self.state().lists[("tuning-shared", "single")]
        self.assertEqual(state["updated_at"], self.kibana.lists[("tuning-shared", "single")]["updated_at"])
        self.assertEqual(state["items"], {"backup-host": self.kibana.items[("tuning-shared", "single")]
                                          ["backup-host"]["updated_at"]})

        writes = list(self.kibana.writes)
        plan = self.plan()
        self.assertTrue(plan.is_empty)
        self.assertEqual(self.kibana.writes, writes)

    def test_lists_can_be_attached_to_rules_created_by_the_same_push(self):
        self.write(self.local_list("rule-new"), "shared.yml")
        plan = self.plan(created_rules={"rule-new": {"rule_id": "rule-new", "exceptions_list": []}})
        self.assertEqual([a.rule_id for a in plan.attach], ["rule-new"])
        self.assertEqual(plan.skipped, [])

    def test_invalid_files_stop_the_sync(self):
        data = self.local_list()
        del data["items"][0]["item_id"]
        data["items"].append({"item_id": "x", "name": "X", "entries": [], "list_id": "other"})
        self.write(data, "shared.yml")
        with self.assertRaises(ToolError) as raised:
            exceptions.load_local_lists(self.directory)
        message = str(raised.exception)
        self.assertIn("shared.yml: item 1 needs an item_id", message)
        self.assertIn("shared.yml: item 2 needs at least one entry", message)
        self.assertIn("shared.yml: item 2: list_id 'other' does not match the list", message)


class PushCommandTests(SyncTestCase):
    """The whole push command, twice."""

    def run_push(self, *arguments, config_text=None):
        rules_dir = self.root / "rules"
        rules_dir.mkdir(exist_ok=True)
        local_rule = {"rule_id": "rule-git", "name": "Git download", "type": "eql", "query": "q", "tags": []}
        arguments = ["push", "elastic", "--rules-dir", str(rules_dir), "--exceptions-directory", str(self.directory),
                     "--force", *arguments]
        if config_text is not None:
            config = self.root / "env.yml"
            config.write_text(config_text, encoding="utf-8")
            arguments += ["--config", str(config)]
        output = io.StringIO()
        with (
            patch.object(config_module, "DEFAULT_CONFIG", self.root / "absent.yml"),
            patch.object(sync, "DEFAULT_CHANGELOG_DIR", self.root / "changelogs"),
            patch.dict(os.environ, {"KIBANA_URL": "https://kibana.example", "ELASTIC_API_KEY": "key"}, clear=True),
            patch.object(sync, "load_rules", return_value=[LocalRule("rule-git", "Git download", rules_dir / "r.toml",
                                                                     local_rule)]),
            patch.object(sync, "kibana_client", return_value=object()),
            patch.object(sync, "fetch_rules", side_effect=self.kibana.fetch_rules),
            patch.object(sync, "import_rules", return_value=ImportResult()) as importer,
            patch.object(sync, "set_enabled", return_value=BulkResult()),
            self.kibana.serving(),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            code = sync.main(arguments)
        return code, output.getvalue(), importer

    def setUp(self):
        super().setUp()
        self.kibana.add_list()
        self.kibana.add_item("feed0001")
        self.kibana.rules["rule-git"] = {"rule_id": "rule-git", "name": "Git download", "type": "eql", "query": "q",
                                         "tags": [], "enabled": True, "exceptions_list": []}

    def test_push_twice_changes_kibana_once(self):
        self.write({
            "list": {"list_id": LIST_ID, "name": "Exceptions for rule - Git download", "type": "rule_default",
                     "description": "Exception list"},
            "rules": [{"rule_id": "rule-git", "name": "Git download"}],
            "items": [{"item_id": "local-item", "name": "Local", "description": "d",
                       "entries": [{"type": "match", "field": "user.name", "value": "svc", "operator": "included"}]}],
        })
        # The list exists in Kibana but this file was never synced: push may add
        # items and attachments, not overwrite the list.
        code, text, _ = self.run_push()
        self.assertEqual(code, 0, text)
        self.assertIn("  Exceptions     2  exception list changes: 1 new item(s), 1 attachment(s)", text)
        self.assertIn("Attached 1 exception list reference, 0 failed", text)
        self.assertEqual(self.kibana.writes, ["create item local-item", "attach rule-git"])

        code, text, importer = self.run_push()
        self.assertEqual(code, 0, text)
        self.assertIn("Kibana already matches; nothing to push.", text)
        self.assertEqual(self.kibana.writes, ["create item local-item", "attach rule-git"])
        importer.assert_not_called()

    def test_skipped_changes_are_reported_instead_of_already_matching(self):
        self.kibana.rules["rule-git"]["exceptions_list"] = [
            {"id": self.kibana.lists[KEY]["id"], "list_id": LIST_ID, "type": "rule_default", "namespace_type": "single"},
        ]
        self.pull()
        data = self.data()
        data["items"][0]["name"] = "Local rename"
        self.write(data)
        self.kibana.edit_item("feed0001", name="Kibana rename")

        code, text, _ = self.run_push()

        self.assertEqual(code, 0)
        self.assertIn("skipped   Exceptions for rule - Git download / Local rename: changed in Kibana", text)
        self.assertIn("Nothing to push; 1 exception change(s) were skipped (see above).", text)
        self.assertNotIn("Kibana already matches", text)
        self.assertEqual(self.kibana.writes, [])

    def test_push_recreates_deleted_exceptions_only_when_asked(self):
        self.kibana.rules["rule-git"]["exceptions_list"] = [
            {"id": self.kibana.lists[KEY]["id"], "list_id": LIST_ID, "type": "rule_default", "namespace_type": "single"},
        ]
        self.pull()
        del self.kibana.items[KEY]["feed0001"]
        for config_text, arguments in ((None, ()), ("recreate_exceptions: true\n", ("--no-recreate-exceptions",))):
            with self.subTest(config=config_text, arguments=arguments):
                code, text, _ = self.run_push(*arguments, config_text=config_text)
                self.assertEqual(code, 0, text)
                self.assertIn("deleted in Kibana since it was last synced; not recreated "
                              "(recreate_exceptions: true recreates it)", text)
                self.assertEqual(self.kibana.writes, [])

        for config_text, arguments in (("recreate_exceptions: true\n", ()), (None, ("--recreate-exceptions",))):
            self.kibana.items[KEY].pop("feed0001", None)
            self.kibana.writes.clear()
            with self.subTest(config=config_text, arguments=arguments):
                code, text, _ = self.run_push(*arguments, config_text=config_text)
                self.assertEqual(code, 0, text)
                self.assertIn("  Exceptions     1  exception list changes: 1 recreated item(s)", text)
                self.assertIn("(recreated: deleted in Kibana since the last sync)", text)
                self.assertEqual(self.kibana.writes, ["create item feed0001"])
                changelog = sorted((self.root / "changelogs").glob("push-*.log"))[-1].read_text()
                self.assertIn("(recreated: deleted in Kibana since the last sync)", changelog)
                code, text, _ = self.run_push(*arguments, config_text=config_text)
                self.assertIn("Kibana already matches; nothing to push.", text)
                self.assertEqual(self.kibana.writes, ["create item feed0001"])

    def test_sync_settings_and_flag_turn_pushing_off(self):
        self.write({"list": {"list_id": "new", "name": "New", "type": "detection", "description": "d"},
                    "rules": [], "items": []})
        for config_text, arguments in (("sync_exceptions: false\n", ()), ("push_exceptions: false\n", ()),
                                       (None, ("--no-exceptions",))):
            with self.subTest(config=config_text, arguments=arguments):
                code, text, _ = self.run_push(*arguments, config_text=config_text)
                self.assertIn("Kibana already matches", text)
                self.assertIn("Exception lists: not pushed", text)
        self.assertEqual(self.kibana.writes, [])
        code, text, _ = self.run_push(config_text="sync_exceptions: false\npush_exceptions: true\n")
        self.assertEqual(self.kibana.writes, ["create list new"])


class AttachmentPayloadTests(unittest.TestCase):
    def test_rule_comparison_ignores_reference_object_ids_and_order(self):
        local = {"rule_id": "r", "exceptions_list": [
            {"id": "id-from-another-kibana", "list_id": "b", "type": "detection", "namespace_type": "single"},
            {"id": "x", "list_id": "a", "type": "rule_default", "namespace_type": "single"},
        ]}
        remote = {"rule_id": "r", "exceptions_list": [
            {"id": "real-a", "list_id": "a", "type": "rule_default", "namespace_type": "single"},
            {"id": "real-b", "list_id": "b", "type": "detection", "namespace_type": "single"},
        ]}
        self.assertEqual(comparable(local), comparable(remote))

    def test_file_attachments_survive_when_preservation_is_off(self):
        remote = {"r": {"rule_id": "r", "exceptions_list": [
            {"id": "1", "list_id": "from-file", "type": "detection", "namespace_type": "single"},
            {"id": "2", "list_id": "kibana-only", "type": "detection", "namespace_type": "single"},
        ]}}
        local = [{"rule_id": "r", "exceptions_list": []}]
        [prepared] = sync.prepare_push_payloads(
            local, remote, preserve_exceptions=False, file_attachments={"r": {("from-file", "single")}},
        )
        self.assertEqual([r["list_id"] for r in prepared["exceptions_list"]], ["from-file"])
        [preserved] = sync.prepare_push_payloads(local, remote, preserve_exceptions=True)
        self.assertEqual(len(preserved["exceptions_list"]), 2)


class SettingsTests(unittest.TestCase):
    def test_sync_exceptions_sets_both_directions_unless_overridden(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(config_module, "DEFAULT_CONFIG", Path(directory) / "absent.yml"):
            path = Path(directory) / "env.yml"
            cases = [
                ("{}\n", (True, True, True)),
                ("sync_exceptions: false\n", (False, False, False)),
                ("sync_exceptions: false\npull_exceptions: true\n", (False, True, False)),
                ("push_exceptions: false\n", (True, True, False)),
            ]
            for text, expected in cases:
                with self.subTest(text=text):
                    path.write_text(text, encoding="utf-8")
                    config = load_config(str(path))
                    self.assertEqual((config.sync_exceptions, config.pull_exceptions, config.push_exceptions),
                                     expected)
            path.write_text("sync_exceptions: yes please\n", encoding="utf-8")
            with self.assertRaisesRegex(ToolError, "sync_exceptions must be true or false"):
                load_config(str(path))


class RenderTests(unittest.TestCase):
    def test_files_drop_kibana_internals_and_installation_bookkeeping(self):
        kibana = FakeKibana()
        kibana.add_list()
        first = kibana.add_item("b-item", name="Later")
        second = kibana.add_item("a-item")
        document = {"list": kibana.lists[KEY], "rules": [{"rule_id": "r", "name": "Rule"}], "items": [second, first]}
        text = exceptions.render(document)
        data = yaml.safe_load(text)
        self.assertTrue(text.startswith(exceptions.HEADER))
        for internal in ("id", "_version", "tie_breaker_id", "version", "immutable",
                         "created_at", "created_by", "updated_at", "updated_by"):
            self.assertNotIn(internal, data["list"])
            self.assertNotIn(internal, data["items"][0])
        self.assertEqual(data["items"][0]["comments"], [{"comment": "From an alert"}])
        self.assertEqual([item["item_id"] for item in data["items"]], ["a-item", "b-item"])  # the document's order
        self.assertEqual(text, exceptions.render(yaml.safe_load(text)))

    def test_state_path_is_per_kibana_host_port_and_space(self):
        workspace = Workspace(TOOL_ROOT)
        cases = (
            (Config(workspace=workspace, kibana_url="https://localhost:15601"), "localhost_15601/default.yml"),
            (Config(workspace=workspace, kibana_url="https://kibana.test"), "kibana.test/default.yml"),
            (Config(workspace=workspace, cloud_id="acme-prod:ZXhhbXBsZQ==", kibana_space="SOC team"),
             "acme-prod/SOC_team.yml"),
        )
        for config, expected in cases:
            self.assertEqual(exceptions.state_path(config), TOOL_ROOT / "state" / "exceptions" / expected)

    def test_invalid_state_stops_the_sync(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.yml"
            path.write_text("lists:\n- list_id: x\n  namespace_type: other\n  items: {}\n", encoding="utf-8")
            with self.assertRaisesRegex(ToolError, "invalid exception sync state"):
                exceptions.SyncState.load(path)

    def test_default_directory_is_per_kibana_host_and_space(self):
        self.assertEqual(
            exceptions.default_directory(Config(workspace=Workspace(TOOL_ROOT), kibana_url="https://security.example.test:5601")),
            TOOL_ROOT / "exceptions" / "security.example.test" / "default",
        )
        self.assertEqual(
            exceptions.default_directory(Config(workspace=Workspace(TOOL_ROOT), cloud_id="acme-prod:ZXhhbXBsZQ==", kibana_space="SOC team")),
            TOOL_ROOT / "exceptions" / "acme-prod" / "SOC_team",
        )


class FetchExceptionListTests(unittest.TestCase):
    def setUp(self):
        self.kibana = Kibana(kibana_url="https://kibana.example", api_key="key")

    def test_reads_the_list_and_every_page_of_items(self):
        items = [{"item_id": f"i{index}"} for index in range(3)]

        def get(uri, params=None, error=True):
            if uri == "/api/exception_lists":
                return {"list_id": LIST_ID, "id": "x"}
            page = params["page"]
            return {"data": items[page - 1:page], "page": page, "per_page": 1, "total": len(items)}

        with patch.object(self.kibana, "get", side_effect=get):
            exported = elastic.fetch_exception_list(self.kibana, LIST_ID, "single")
        self.assertEqual([item["item_id"] for item in exported["items"]], ["i0", "i1", "i2"])

    def test_missing_list_returns_none_and_other_errors_fail(self):
        with patch.object(self.kibana, "get", return_value={"status_code": 404, "message": "does not exist"}):
            self.assertIsNone(elastic.fetch_exception_list(self.kibana, "gone", "single"))
        with patch.object(self.kibana, "get", return_value={"statusCode": 403, "message": "Forbidden"}):
            with self.assertRaisesRegex(ToolError, "could not read exception list x: Forbidden"):
                elastic.fetch_exception_list(self.kibana, "x", "single")


class PullCommandTests(SyncTestCase):
    def run_pull(self, *arguments):
        (self.root / "rules").mkdir(exist_ok=True)
        output = io.StringIO()
        with (
            patch.object(config_module, "DEFAULT_CONFIG", self.root / "absent.yml"),
            patch.dict(os.environ, {"KIBANA_URL": "https://kibana.example", "ELASTIC_API_KEY": "key"}, clear=True),
            patch.object(sync, "load_rules", return_value=[]),
            patch.object(sync, "kibana_client", return_value=object()),
            patch.object(sync, "export_custom_rules", return_value=[]),
            patch.object(sync, "fetch_rules", side_effect=self.kibana.fetch_rules) as fetch_rules,
            self.kibana.serving(),
            contextlib.redirect_stdout(output),
        ):
            code = sync.main(["pull", "--rules-dir", str(self.root / "rules"), *arguments])
        return code, output.getvalue(), fetch_rules

    def test_pull_saves_exceptions_of_any_rule(self):
        self.kibana.add_list()
        self.kibana.add_item("feed0001")
        self.kibana.add_list("endpoint_list", "Endpoint list", "endpoint", "agnostic")
        self.kibana.add_rule("prebuilt", "Git download", KEY, ("endpoint_list", "agnostic"))

        code, text, _ = self.run_pull("--exceptions-directory", str(self.directory))

        self.assertEqual(code, 0)
        self.assertEqual(self.data()["rules"], [{"rule_id": "prebuilt", "name": "Git download"}])
        self.assertIn(f"+ {LIST_ID}.yml  Exceptions for rule - Git download (1 item; 1 rule: Git download)", text)
        self.assertIn("Not saved: 1 attached list(s) without items (Endpoint list)", text)
        _, text, _ = self.run_pull("--exceptions-directory", str(self.directory))
        self.assertIn("0 new, 0 updated, 1 unchanged", text)

    def test_settings_turn_pulling_off(self):
        config = self.root / "env.yml"
        for text in ("sync_exceptions: false\n", "pull_exceptions: false\n"):
            config.write_text(text, encoding="utf-8")
            _, output, fetch_rules = self.run_pull("--config", str(config))
            self.assertNotIn("Pulling exception lists", output)
            self.assertFalse(self.directory.exists())
        _, output, fetch_rules = self.run_pull("--no-exceptions")
        self.assertNotIn("Pulling exception lists", output)
        fetch_rules.assert_called_once()  # for the rule settings, not the exceptions


if __name__ == "__main__":
    unittest.main()
