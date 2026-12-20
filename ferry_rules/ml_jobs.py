"""Make the jobs of enabled machine learning rules exist and run.

A machine learning rule only names its anomaly detection jobs
(``machine_learning_job_id``); whether they run is Elasticsearch ML state,
not part of the rule. With ``start_ml_jobs``, push plans, and lists in the
review and changelog before applying:

* **Set up** a job that doesn't exist from the Kibana ML module that defines
  it, such as ``security_linux_v3``. Setting up a module creates all of its
  jobs closed; push only starts the ones enabled rules use.
* **Install** the integration package that brings a job's module, such as
  ``pad`` (Privileged Access Detection), when the rule names it in
  ``related_integrations`` and Fleet lists ML modules among its assets. Push
  installs the package's latest version, like Kibana's Integrations page.
* **Start** a job that isn't running: open it and start its datafeed, from
  where it stopped or at most 14 days back, as Kibana's Security app does.

Push never stops, closes or deletes jobs, so disabling a rule leaves its job
as it is; other rules may share it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from . import ToolError
from .fleet import PackageInstall, _install, _version

# How far back a job that has never run starts, like Kibana's Security app.
START_LOOKBACK_DAYS = 14


@dataclass(frozen=True)
class JobStart:
    job_id: str
    rules: tuple[str, ...]  # the enabled rules that use it
    state: str  # missing, or the job and datafeed states
    module: str | None = None  # set up first from this module
    package: PackageInstall | None = None  # install first; it brings the job's module

    def describe(self) -> str:
        if self.package is not None:
            source = f"from integration {self.package.name}"
        elif self.module is not None:
            source = f"set up from module {self.module}"
        else:
            source = self.state
        return f"  Start {self.job_id}  ({source}; for {', '.join(repr(name) for name in self.rules)})"


@dataclass
class MlPlan:
    starts: list[JobStart] = field(default_factory=list)
    running: int = 0  # needed jobs that already run
    problems: list[str] = field(default_factory=list)
    module_sizes: dict[str, int] = field(default_factory=dict)  # jobs each module to set up creates

    @property
    def is_empty(self) -> bool:
        return not self.starts

    @property
    def installs(self) -> list[PackageInstall]:
        return list(dict.fromkeys(start.package for start in self.starts if start.package is not None))

    @property
    def setups(self) -> list[str]:
        return list(dict.fromkeys(start.module for start in self.starts if start.module is not None))

    def summary(self) -> str:
        parts = [f"{len(self.starts)} to start"]
        if self.setups or self.installs:
            parts.append(f"{len(self.setups) + len(self.installs)} module(s) to set up")
        if self.problems:
            parts.append(f"{len(self.problems)} can't be started")
        return f"jobs of enabled machine learning rules: {', '.join(parts)}; {self.running} running"

    def describe(self, *, color: bool = False) -> list[str]:
        from .review import GREEN, paint

        lines = []
        for package in self.installs:
            lines.append(paint(f"  Install integration {package.name} {package.version}  (brings the ML jobs of "
                               f"{len(package.policies)} rule(s))", GREEN, color))
        for module in self.setups:
            size = self.module_sizes.get(module)
            jobs = f"its {size} jobs" if size else "its jobs"
            lines.append(paint(f"  Set up module {module}: creates {jobs}, closed", GREEN, color))
        lines += [paint(start.describe(), GREEN, color) for start in self.starts]
        lines += [f"  Not started: {problem}" for problem in self.problems]
        return lines


def ml_rules(payloads: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The machine learning rules among these payloads that are enabled."""
    from .profiles import is_enabled

    return [payload for payload in payloads if payload.get("type") == "machine_learning" and is_enabled(payload)]


def _job_ids(rule: dict[str, Any]) -> list[str]:
    value = rule.get("machine_learning_job_id")
    values = [value] if isinstance(value, str) else value if isinstance(value, list) else []
    return [job for job in values if isinstance(job, str) and job]


def _running(summary: dict[str, Any]) -> bool:
    return summary.get("jobState") == "opened" and summary.get("datafeedState") == "started"


def _has_ml_module(info: dict[str, Any]) -> bool:
    assets = info.get("assets")
    return isinstance(assets, dict) and isinstance(assets.get("kibana"), dict) and bool(assets["kibana"].get("ml_module"))


def plan_ml_jobs(client: Any, rules: list[dict[str, Any]], *, install_missing: bool = False) -> MlPlan:
    """What push does so every job of these enabled machine learning rules runs."""
    users: dict[str, list[str]] = {}
    related: dict[str, list[str]] = {}
    for rule in rules:
        name = str(rule.get("name") or rule.get("rule_id"))
        packages = [item.get("package") for item in rule.get("related_integrations") or [] if isinstance(item, dict)]
        for job in _job_ids(rule):
            users.setdefault(job, []).append(name)
            related.setdefault(job, [])
            related[job] += [package for package in packages if isinstance(package, str) and package not in related[job]]
    plan = MlPlan()
    if not users:
        return plan
    summaries = client.job_summaries(sorted(users))
    modules: dict[str, dict[str, Any]] | None = None
    installed: dict[str, Any] | None = None
    infos: dict[str, dict[str, Any]] = {}
    package_jobs: dict[str, list[tuple[str, tuple[str, ...]]]] = {}  # package -> (job, rules)
    for job in sorted(users):
        names = tuple(users[job])
        summary = summaries.get(job)
        if summary is not None:
            if _running(summary):
                plan.running += 1
            elif summary.get("jobState") == "failed" or summary.get("datafeedState") == "failed":
                plan.problems.append(f"{job} has failed; close it in Kibana's Machine Learning app, then push again")
            else:
                state = f"job {summary.get('jobState') or 'unknown'}, datafeed {summary.get('datafeedState') or 'none'}"
                plan.starts.append(JobStart(job, names, state))
            continue
        if modules is None:
            modules = client.ml_modules()
        module = next((module_id for module_id, module in sorted(modules.items())
                       if any(item.get("id") == job for item in module["jobs"] if isinstance(item, dict))), None)
        if module is not None:
            plan.module_sizes[module] = len(modules[module]["jobs"])
            plan.starts.append(JobStart(job, names, "missing", module=module))
            continue
        if installed is None:
            installed = client.installed_packages()
        package = None
        for name in related[job]:
            if _version(installed.get(name)):
                continue  # installed, yet no module defines the job
            if name not in infos:
                infos[name] = client.package_info(name)
            if _has_ml_module(infos[name]):
                package = name
                break
        rules = ", ".join(repr(name) for name in names)
        if package is None:
            plan.problems.append(f"{job} (for {rules}): no Kibana ML module or integration package defines it")
        elif not install_missing:
            plan.problems.append(f"{job} (for {rules}) comes with integration {package}; "
                                 "install_integrations: true installs it")
        else:
            package_jobs.setdefault(package, []).append((job, names))
    for name, jobs in package_jobs.items():
        package = PackageInstall(name, infos[name]["version"],
                                 tuple(dict.fromkeys(rule for _, names in jobs for rule in names)))
        plan.starts += [JobStart(job, names, "missing", package=package) for job, names in jobs]
    return plan


def _start_time(summary: dict[str, Any]) -> int:
    lookback = int(time.time() * 1000) - START_LOOKBACK_DAYS * 24 * 3600 * 1000
    latest = summary.get("latestTimestampMs")
    return max(int(latest), lookback) if isinstance(latest, (int, float)) and latest > 0 else lookback


def apply_ml_jobs(client: Any, plan: MlPlan) -> bool:
    """Install, set up and start what the plan lists. Returns whether every job now runs."""
    ok = True
    failed: set[str] = set()  # jobs that can't be started
    for package in plan.installs:
        print(f"Installing integration {package.name} {package.version} for ML jobs ...", flush=True)
        try:
            _install(client, package)
            print(f"Installed integration {package.name} {package.version}")
        except ToolError as exc:
            print(f"  FAILED: {exc}")
            ok = False
            failed |= {start.job_id for start in plan.starts if start.package == package}
    to_set_up = list(plan.setups)
    if any(start.package is not None and start.job_id not in failed for start in plan.starts):
        modules = client.ml_modules()  # now with the installed packages' modules
        for start in plan.starts:
            if start.package is None or start.job_id in failed:
                continue
            module = next((module_id for module_id, module in sorted(modules.items())
                           if any(item.get("id") == start.job_id for item in module["jobs"] if isinstance(item, dict))),
                          None)
            if module is None:
                print(f"  FAILED: integration {start.package.name} brought no ML module with job {start.job_id}")
                failed.add(start.job_id)
                ok = False
            elif module not in to_set_up:
                to_set_up.append(module)
    else:
        modules = client.ml_modules() if to_set_up else {}
    for module_id in to_set_up:
        module = modules.get(module_id) or {}
        pattern = module.get("defaultIndexPattern") or "logs-*"
        print(f"Setting up ML module {module_id} ...", flush=True)
        try:
            result = client.setup_module(module_id, pattern)
        except ToolError as exc:
            print(f"  FAILED: {exc}")
            ok = False
            failed |= {item.get("id") for item in module.get("jobs", []) if isinstance(item, dict)}
            continue
        created = 0
        for job in result["jobs"]:
            if not isinstance(job, dict):
                continue
            if job.get("success"):
                created += 1
            elif "already exists" not in str(job.get("error") or ""):
                print(f"  FAILED to create job {job.get('id')}: {_error_text(job.get('error'))}")
                failed.add(job.get("id"))
        print(f"  {created} job(s) created")

    pending = [start for start in plan.starts if start.job_id not in failed]
    summaries = client.job_summaries([start.job_id for start in pending]) if pending else {}
    started = 0
    for start in pending:
        summary = summaries.get(start.job_id)
        if summary is None:
            print(f"  FAILED to start {start.job_id}: the job doesn't exist")
            ok = False
            continue
        if _running(summary):
            started += 1
            continue
        datafeed = summary.get("datafeedId") or f"datafeed-{start.job_id}"
        try:
            result = client.start_datafeeds([datafeed], _start_time(summary)).get(datafeed) or {}
        except ToolError as exc:
            result = {"started": False, "error": str(exc)}
        if result.get("started"):
            started += 1
            print(f"Started ML job {start.job_id}")
        else:
            print(f"  FAILED to start {start.job_id}: {_error_text(result.get('error')) or 'Kibana gave no reason'}")
            ok = False
    if failed:
        ok = False
    print(f"ML jobs: {started} of {len(plan.starts)} running")
    return ok


def _error_text(error: Any) -> str:
    """Kibana's ML errors arrive as text or as an Elasticsearch error body, sometimes wrapped."""
    for _ in range(4):
        if not isinstance(error, dict):
            break
        inner = error.get("body") if isinstance(error.get("body"), dict) else error.get("error")
        if isinstance(error.get("caused_by"), dict) and error["caused_by"].get("reason"):
            return str(error["caused_by"]["reason"])
        if not isinstance(inner, dict):
            return str(error.get("reason") or error.get("message") or inner or error)
        error = inner
    return str(error or "")
