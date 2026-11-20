"""Push sets up and starts the jobs of enabled machine learning rules."""

import contextlib
import copy
import io
import unittest
from unittest.mock import patch

from detection_tooling import ToolError, ml_jobs
from detection_tooling.connection import ConnectionFailed, ElasticConnection
from detection_tooling.ml_client import INTERNAL_HEADERS, MlClient


def ml_rule(name, *jobs, enabled=True, related=("endpoint",)):
    return {"rule_id": name.lower().replace(" ", "-"), "name": name, "type": "machine_learning", "enabled": enabled,
            "machine_learning_job_id": list(jobs),
            "related_integrations": [{"package": package, "version": "^1.0.0"} for package in related]}


def module(module_id, *jobs):
    return {"id": module_id, "defaultIndexPattern": "auditbeat-*,logs-*",
            "jobs": [{"id": job, "config": {}} for job in jobs]}


class FakeMl:
    def __init__(self):
        self.modules = {"security_linux_v3": module("security_linux_v3", "v3_sudo", "v3_user", "v3_other")}
        self.package_modules = {"pad": module("pad-ml", "pad_rare", "pad_spike")}
        self.jobs = {}  # job_id -> summary
        self.installed = {"endpoint": {"version": "9.5.0"}}
        self.packages = {"pad": {"version": "2.4.1", "assets": {"kibana": {"ml_module": [{}]}}},
                         "network_traffic": {"version": "1.0.0", "assets": {"kibana": {"dashboard": [{}]}}}}
        self.calls = []
        self.start_errors = {}

    def job_summaries(self, job_ids):
        return {job: copy.deepcopy(self.jobs[job]) for job in job_ids if job in self.jobs}

    def ml_modules(self):
        return copy.deepcopy(self.modules)

    def installed_packages(self):
        return copy.deepcopy(self.installed)

    def package_info(self, name):
        return copy.deepcopy(self.packages[name])

    def install_package(self, name, version):
        self.calls.append(("install", name))
        self.installed[name] = {"version": version}
        self.modules[self.package_modules[name]["id"]] = self.package_modules[name]

    def package_status(self, name, version):
        return "installed" if name in self.installed else "not_installed"

    def setup_module(self, module_id, pattern):
        self.calls.append(("setup", module_id, pattern))
        results = []
        for job in self.modules[module_id]["jobs"]:
            exists = job["id"] in self.jobs
            if not exists:
                self.jobs[job["id"]] = {"id": job["id"], "jobState": "closed", "datafeedState": "stopped",
                                        "datafeedId": f"datafeed-{job['id']}"}
            results.append({"id": job["id"], "success": not exists,
                            **({"error": {"msg": "job already exists"}} if exists else {})})
        return {"jobs": results}

    def start_datafeeds(self, datafeeds, start_ms):
        self.calls.append(("start", tuple(datafeeds)))
        results = {}
        for datafeed in datafeeds:
            job = datafeed.removeprefix("datafeed-")
            if job in self.start_errors:
                results[datafeed] = {"started": False, "error": self.start_errors[job]}
            else:
                self.jobs[job].update(jobState="opened", datafeedState="started")
                results[datafeed] = {"started": True}
        return results


class PlanTests(unittest.TestCase):
    def test_only_enabled_machine_learning_rules_count(self):
        rules = [ml_rule("Sudo", "v3_sudo"), ml_rule("Off", "v3_user", enabled=False),
                 {"rule_id": "q", "name": "Query", "type": "query", "enabled": True}]
        self.assertEqual([rule["name"] for rule in ml_jobs.ml_rules(rules)], ["Sudo"])

    def test_jobs_are_set_up_from_modules_and_started(self):
        client = FakeMl()
        client.jobs["v3_user"] = {"id": "v3_user", "jobState": "closed", "datafeedState": "stopped"}
        client.jobs["shared"] = {"id": "shared", "jobState": "opened", "datafeedState": "started"}
        plan = ml_jobs.plan_ml_jobs(client, [ml_rule("Sudo", "v3_sudo"), ml_rule("User", "v3_user"),
                                             ml_rule("A", "shared"), ml_rule("B", "shared")])
        self.assertEqual([(start.job_id, start.module) for start in plan.starts],
                         [("v3_sudo", "security_linux_v3"), ("v3_user", None)])
        self.assertEqual((plan.running, plan.setups, plan.installs), (1, ["security_linux_v3"], []))
        self.assertEqual(plan.summary(), "jobs of enabled machine learning rules: 2 to start, "
                                         "1 module(s) to set up; 1 running")
        self.assertEqual(plan.describe(), [
            "  Set up module security_linux_v3: creates its 3 jobs, closed",
            "  Start v3_sudo  (set up from module security_linux_v3; for 'Sudo')",
            "  Start v3_user  (job closed, datafeed stopped; for 'User')",
        ])
        self.assertEqual(client.calls, [])

    def test_jobs_of_integrations_with_ml_modules_install_them(self):
        client = FakeMl()
        rules = [ml_rule("Rare", "pad_rare", related=("pad", "endpoint", "network_traffic")),
                 ml_rule("Spike", "pad_spike", related=("pad",))]
        plan = ml_jobs.plan_ml_jobs(client, rules, install_missing=True)
        self.assertEqual([(package.name, package.version, package.policies) for package in plan.installs],
                         [("pad", "2.4.1", ("Rare", "Spike"))])
        self.assertEqual([start.job_id for start in plan.starts], ["pad_rare", "pad_spike"])
        self.assertIn("  Install integration pad 2.4.1  (brings the ML jobs of 2 rule(s))", plan.describe())

        plan = ml_jobs.plan_ml_jobs(client, rules, install_missing=False)
        self.assertEqual(plan.starts, [])
        self.assertIn("comes with integration pad; install_integrations: true installs it", plan.problems[0])

    def test_jobs_nothing_defines_and_failed_jobs_are_reported(self):
        client = FakeMl()
        client.jobs["broken"] = {"id": "broken", "jobState": "failed", "datafeedState": "stopped"}
        plan = ml_jobs.plan_ml_jobs(client, [ml_rule("Unknown", "nowhere", related=("network_traffic",)),
                                             ml_rule("Broken", "broken")], install_missing=True)
        self.assertEqual(plan.starts, [])
        self.assertEqual(plan.problems, [
            "broken has failed; close it in Kibana's Machine Learning app, then push again",
            "nowhere (for 'Unknown'): no Kibana ML module or integration package defines it",
        ])
        self.assertTrue(plan.is_empty)

    def test_no_machine_learning_rules_need_no_requests(self):
        self.assertTrue(ml_jobs.plan_ml_jobs(object(), []).is_empty)


class ApplyTests(unittest.TestCase):
    def apply(self, client, plan):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            ok = ml_jobs.apply_ml_jobs(client, plan)
        return ok, output.getvalue()

    def test_set_up_then_start_only_the_needed_jobs(self):
        client = FakeMl()
        plan = ml_jobs.plan_ml_jobs(client, [ml_rule("Sudo", "v3_sudo"), ml_rule("User", "v3_user")])
        ok, output = self.apply(client, plan)
        self.assertTrue(ok, output)
        self.assertEqual(client.calls, [("setup", "security_linux_v3", "auditbeat-*,logs-*"),
                                        ("start", ("datafeed-v3_sudo",)), ("start", ("datafeed-v3_user",))])
        self.assertEqual(client.jobs["v3_other"]["jobState"], "closed")  # created, not started
        self.assertIn("ML jobs: 2 of 2 running", output)
        self.assertTrue(ml_jobs.plan_ml_jobs(client, [ml_rule("Sudo", "v3_sudo")]).is_empty)

    def test_installed_integration_modules_are_set_up(self):
        client = FakeMl()
        plan = ml_jobs.plan_ml_jobs(client, [ml_rule("Rare", "pad_rare", related=("pad",))], install_missing=True)
        ok, output = self.apply(client, plan)
        self.assertTrue(ok, output)
        self.assertEqual([call[:2] for call in client.calls],
                         [("install", "pad"), ("setup", "pad-ml"), ("start", ("datafeed-pad_rare",))])

    def test_failures_are_reported_and_the_rest_still_starts(self):
        client = FakeMl()
        client.start_errors["v3_sudo"] = {"error": {"reason": "no ML nodes with sufficient capacity",
                                                    "caused_by": {"reason": "insufficient available memory"}}}
        plan = ml_jobs.plan_ml_jobs(client, [ml_rule("Sudo", "v3_sudo"), ml_rule("User", "v3_user")])
        ok, output = self.apply(client, plan)
        self.assertFalse(ok)
        self.assertIn("FAILED to start v3_sudo: insufficient available memory", output)
        self.assertIn("Started ML job v3_user", output)
        self.assertIn("ML jobs: 1 of 2 running", output)

    def test_a_failed_install_skips_its_jobs(self):
        client = FakeMl()
        plan = ml_jobs.plan_ml_jobs(client, [ml_rule("Rare", "pad_rare", related=("pad",)),
                                             ml_rule("Sudo", "v3_sudo")], install_missing=True)

        def fail(name, version):
            raise ConnectionFailed("Kibana request failed (HTTP 503)")

        client.install_package = fail
        with patch("detection_tooling.fleet.INSTALL_POLL", 0):
            ok, output = self.apply(client, plan)
        self.assertFalse(ok)
        self.assertIn("could not install Fleet integration pad 2.4.1", output)
        self.assertIn("Started ML job v3_sudo", output)
        self.assertNotIn("datafeed-pad_rare", str(client.calls))

    def test_start_time_resumes_or_looks_back_14_days(self):
        with patch.object(ml_jobs.time, "time", return_value=100 * 24 * 3600):
            self.assertEqual(ml_jobs._start_time({}), 86 * 24 * 3600 * 1000)
            self.assertEqual(ml_jobs._start_time({"latestTimestampMs": 95 * 24 * 3600 * 1000}), 95 * 24 * 3600 * 1000)
            self.assertEqual(ml_jobs._start_time({"latestTimestampMs": 1}), 86 * 24 * 3600 * 1000)


class Response:
    def __init__(self, body, status=200):
        self.body, self.status_code = body, status

    def json(self):
        return self.body

    def close(self):
        pass


class Session:
    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.responses.pop(0)


class ClientTests(unittest.TestCase):
    def client(self, *responses):
        session = Session(*responses)
        connection = ElasticConnection(kibana_url="https://kibana.test", api_key="key", kibana_space="soc")
        return MlClient(connection, session=session), session

    def test_internal_ml_apis_stay_in_the_space_with_their_headers(self):
        client, session = self.client(
            Response([module("security_linux_v3", "v3_sudo")]),
            Response([{"id": "v3_sudo", "jobState": "opened"}, {"id": "other"}]),
            Response({"jobs": [{"id": "v3_sudo", "success": True}]}),
            Response({"datafeed-v3_sudo": {"started": True}}),
        )
        self.assertEqual(list(client.ml_modules()), ["security_linux_v3"])
        self.assertEqual(client.job_summaries(["v3_sudo"]), {"v3_sudo": {"id": "v3_sudo", "jobState": "opened"}})
        client.setup_module("security_linux_v3", "logs-*")
        self.assertEqual(client.start_datafeeds(["datafeed-v3_sudo"], 5), {"datafeed-v3_sudo": {"started": True}})
        urls = [(method, url) for method, url, _ in session.calls]
        self.assertEqual(urls, [
            ("GET", "https://kibana.test/s/soc/internal/ml/modules/get_module"),
            ("POST", "https://kibana.test/s/soc/internal/ml/jobs/jobs_summary"),
            ("POST", "https://kibana.test/s/soc/internal/ml/modules/setup/security_linux_v3"),
            ("POST", "https://kibana.test/s/soc/internal/ml/jobs/force_start_datafeeds"),
        ])
        for _, _, options in session.calls:
            self.assertLessEqual(INTERNAL_HEADERS.items(), options["headers"].items())
        setup = session.calls[2][2]["json"]
        self.assertEqual((setup["prefix"], setup["startDatafeed"], setup["applyToAllSpaces"]), ("", False, False))
        self.assertEqual(session.calls[3][2]["json"], {"datafeedIds": ["datafeed-v3_sudo"], "start": 5})

    def test_missing_license_or_privileges_are_named(self):
        client, _ = self.client(Response({}, status=403))
        with self.assertRaisesRegex(ToolError, "Machine Learning Read access .* license that includes machine learning"):
            client.ml_modules()


if __name__ == "__main__":
    unittest.main()
