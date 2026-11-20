# Machine learning jobs

A machine learning rule only names the anomaly detection jobs it reads
(`machine_learning_job_id`). Whether those jobs run is Elasticsearch machine
learning state, not part of the rule, so enabling the rule doesn't start them,
and an enabled rule whose jobs don't run produces no alerts. Push can take
care of the jobs:

```yaml
start_ml_jobs: true  # default: false
```

`--start-ml-jobs` and `--no-start-ml-jobs` override the setting for one push.

## What push does

For every machine learning rule push leaves enabled, push makes each of its
jobs exist and run:

- **Sets up** a job that doesn't exist from the Kibana ML module that defines
  it, such as `security_linux_v3` or `security_windows_v3`. Setting up a module
  creates all of its jobs, closed; push starts only the ones enabled rules use.
- **Installs** the integration package that brings a job's module, such as
  `pad` (Privileged Access Detection) or `problemchild`, when the rule names it
  in its related integrations and Fleet lists ML modules among its assets.
  Push installs the package's latest version, as Kibana's Integrations page
  does, and only with `install_integrations: true`, the default; see
  [Integration packages](fleet.md#integration-packages).
- **Starts** a job that isn't running: it opens the job and starts its
  datafeed, from where the job stopped or at most 14 days back, as Kibana's
  Security app does.

Push does this before it pushes the rules, so the rules find their jobs
running. It never stops, closes or deletes a job: disabling a rule leaves its
jobs as they are, as other rules may use them.

The review and the changelog list each step before it's applied:

```text
  ML jobs        4  jobs of enabled machine learning rules: 4 to start, 2 module(s) to set up; 12 running

Machine learning jobs (4): push sets up and starts the jobs enabled machine learning rules use, before it pushes rules. It never stops a job.
  Install integration pad 2.4.1  (brings the ML jobs of 1 rule(s))
  Set up module security_linux_v3: creates its 14 jobs, closed
  Start v3_linux_rare_sudo_user_ea  (set up from module security_linux_v3; for 'Unusual Sudo Activity')
  Start v3_linux_anomalous_user_name_ea  (job closed, datafeed stopped; for 'Unusual Linux Username')
  Start pad_linux_rare_process_executed_by_user_ea  (from integration pad; for 'Unusual Process Detected for Privileged Commands by a User')
  Start v3_rare_process_by_host_linux_ea  (set up from module security_linux_v3; for 'Unusual Process For a Linux Host')
```

Jobs that can't be started are listed too: a job no module or integration
defines, a job that failed (close it in Kibana's Machine Learning app first),
or one whose integration isn't installed while `install_integrations` is off.

## Requirements

- **License:** anomaly detection needs a Platinum or Enterprise license, or a
  trial.
- **Memory:** each job needs machine learning memory on a node; a job that
  doesn't fit isn't opened, and push reports Elasticsearch's reason, such as
  `This node has insufficient available memory`. Integrations with
  documentation also need the ELSER model while Fleet installs them; see
  [Integration packages](fleet.md#integration-packages).
- **Privileges:** Machine Learning `All` in the Kibana space, and Fleet and
  Integrations `All` to install packages.

Push uses the same Kibana connection as for rules. Module setup and job
control go through the internal Kibana APIs that Kibana's Security app uses,
as Kibana documents no public ones; they were checked with Kibana 9.5 and may
change in other versions. Jobs are set up in the configured space.

Pull and `build_profile.py` don't record jobs: which jobs should run follows
from which machine learning rules are enabled.
