# Kibana authentication

Kibana commands automatically select an authentication method:

- With no API key, use a browser session. Sign in normally, including any
  Keycloak login or MFA. No service account or client secret is required.
- With an API key, try it first. A redirect to a login/SSO endpoint or a login
  HTML response switches the Kibana connection to browser authentication.
- A normal JSON 401 or 403 response remains an API-key or permission error.
  It does not trigger an unrelated browser login.

The authenticated user must have the permissions required by the operation.
Completing the identity-provider login alone is insufficient: the tooling
verifies access to Security rules or Fleet in the selected Kibana space before
continuing. This also supports native Kibana OIDC/SAML sessions.

## Browser login

Set `kibana.url` and optionally `kibana.space` in the config. Leave the variable
named by `api_key_env` empty or unset, then run the usual command:

```bash
python sync.py pull
python sync.py push --dry-run
```

When needed, a dedicated Chromium window opens at Kibana. Complete the normal
login there. The command continues after a read-only API probe succeeds and
closes that browser window. Passwords and MFA codes are entered into the
browser, not the terminal. Opening your ordinary browser separately does not
transfer its cookies into the tooling.

Browser sessions are reused by the rule, exception, Fleet and profile-building
clients. On a proxy fallback, the authenticated browser session replaces the
Kibana API key for that connection. Browser login does not change credentials
for direct Elasticsearch requests.

An explicit browser path overrides automatic discovery:

```yaml
browser:
  executable: /usr/bin/chromium
  timeout: 300
```

`executable` is relative to the config file when it is not absolute. The
default timeout is 300 seconds. Without an explicit path, the tooling first
looks for bundled Chromium, then system Chromium/Chrome, then Playwright's
installed Chromium. Installing the CLI dependencies provides Playwright:

```bash
python -m pip install -r requirements.txt
```

On a connected machine without Chromium/Chrome, `python -m playwright install
chromium` installs Playwright's browser. For offline machines use
[`airgap.py prep`](air-gapped.md), which includes Chromium by default.
Chromium still needs a graphical desktop and its normal OS shared libraries.

For local development, the optional browser integration test starts a fake SSO
server on localhost and uses headless Chromium with fixture credentials:

```bash
RUN_BROWSER_TESTS=1 python -m unittest discover -s tests/browser -t .
```

Set `CHROMIUM_EXECUTABLE` if Chromium/Chrome is not on `PATH`. Run this in the
environment with the installed dependencies for the available Elastic checkout.

## Session storage and expiry

The dedicated browser profile and cookies live under
`.cache/browser-auth/<endpoint hash>/`. The endpoint-specific directory has
mode 700 and the cookie file has mode 600. This directory is ignored by Git and
excluded from offline bundles. Session data is scoped to the configured
Kibana endpoint; cookies and API keys are not forwarded to an identity-provider
URL by API requests.

Read-only requests may log in again and retry once after session expiry.
Writes are never automatically replayed after an authentication failure. If a
session expires while applying a push, the command stops; rerun it to log in
and review the remaining changes. If the first request is a write and meets
the proxy login, login completes but the original write is not repeated.
`--force` skips push review; it does not skip authentication.

To sign in as another user, close any login window and remove this
application's `.cache/browser-auth/` directory before the next command.

## Elasticsearch telemetry

Telemetry validation searches Elasticsearch directly. A Kibana session cannot
authenticate those requests, so `validate.py telemetry` still requires the
configured Elastic API key. This requirement is checked before starting a
Kibana browser login.

The browser implementation uses Playwright's documented
[browser-cookie APIs](https://playwright.dev/python/docs/api/class-browsercontext#browser-context-cookies).
Kibana's native SSO session behavior is described in
[Elastic's authentication documentation](https://www.elastic.co/docs/deploy-manage/users-roles/cluster-or-deployment-auth/kibana-authentication).
