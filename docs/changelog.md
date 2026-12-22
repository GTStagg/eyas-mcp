<!-- meta:title Changelog -->
<!-- meta:description Release history for eyas-mcp. -->

# Changelog

## 0.25.0 (2026-12-22)

One-call investigations, and a safer, easier start for AI clients. Triage a detection or see what changed on a host with a single tool, let a client run reads without approving changes, and check which tenant and API scopes the server has. Every new tool is read-only, and nothing was removed or renamed.

### Features

* **dynamic mode:** new `falcon_call_read_only_tool` runs read-only tools and refuses every other, so a client can approve reads once without also approving changes. `falcon_execute_tool` still runs any tool
* **server:** new `falcon_get_guide` returns the filter and query guides that were only available as MCP resources, for clients that don't let the model open resources
* **server:** new read-only `falcon_check_access` shows which tenant, region and API client the server is using, and whether it is read-only. On request it also reports which read scopes work and which are denied. Tenant and client IDs are shortened. Naming the tenant needs `Sensor Download:read`, or `Hosts:read` in a tenant with hosts
* **detections:** new read-only `falcon_triage_detection` gathers what an analyst needs to triage one detection in a single call: Falcon's automated triage and comments, the process with its parents, children and activity, the host's current containment and online state, how many hosts ran the file, and related alerts by process tree, host, file and user. Lookups run in parallel, long text is clipped, and a failed or denied lookup is listed under `gaps` so it can't be mistaken for a clean result. Needs `Alerts:read`; `Hosts:read`, `Threatgraph:read` and `IOC Management:read` each fill in one section
* **hosts:** new read-only `falcon_get_host_changes` shows what changed on one host in a time window, as a single timeline: logins, new software, services, scheduled tasks, autoruns, accounts, firewall, USB devices, restarts, OS and sensor versions, policy assignments, network addresses, detections, quarantined files, remote response sessions and monitored files. Sensor events are compared with the 14 days before the window, so only what is new is listed and routine activity is counted. A source that can't answer is listed under `gaps`. Needs `Hosts:read`; `NGSIEM:read` and `NGSIEM:write` (to run searches), `Alerts:read`, `Assets:read`, `Vulnerabilities:read` and `Quarantined Files:read` each fill in part of it

## 0.24.0 (2026-12-19)

Cloud compliance and container image tools, the move to the MCP Python SDK 2.x, and safer HTTP and filter handling. Before upgrading an HTTP deployment, check that `FALCON_MCP_API_KEY` isn't set to an empty value, because the server now refuses to start with one.

### Features

* **cloud:** new read-only `falcon_search_container_images` lists assessed container images by registry, repository, tag, digest, severity or CVE, with vulnerability, detection, package and container counts (`Falcon Container Image:read`)
* **cloud:** new read-only compliance tools. `falcon_search_compliance_frameworks` and `falcon_search_compliance_controls` list the frameworks Falcon assesses against, such as CIS, NIST and PCI DSS, and what they require (`Cloud Security Policies:read`). `falcon_get_compliance_posture` scores up to 20 frameworks by section and, on request, by requirement, optionally for one account, region or resource type (`Cloud Security API Assets:read`)

### Dependencies

* **mcp:** moves to the MCP Python SDK 2.x (`mcp>=2.3.0,<3`). Clients see the same tools, resources, annotations and results, and 2025-era clients keep connecting over stdio and Streamable HTTP. Unknown JSON-RPC methods now return -32601 (method not found), an unknown resource returns -32602 instead of 0, and the empty `experimental` capability is no longer sent. The SDK now pulls in `httpx2`, `mcp-types`, `opentelemetry-api` and `truststore` and no longer needs `httpx`, `httpx-sse` or `pydantic-settings`

### Bug Fixes

* **http:** an API key that is set but empty (`--api-key ""` or `FALCON_MCP_API_KEY=`) now stops the `sse` and `streamable-http` transports from starting. Before, it was treated as no key and the server started without authentication. stdio isn't affected
* **http:** a server bound beyond loopback without an API key rejects requests from unknown web origins with HTTP 403, so a web page can't drive it, including through DNS rebinding. Loopback origins and clients that send no `Origin` header are accepted as before. `--allowed-origins` (or `FALCON_MCP_ALLOWED_ORIGINS`) lists other origins to accept. Servers with a key are unchanged
* **discover:** `falcon_search_assets` keeps an OR in `filter` inside the requested `entity_type`. Before, `entity_type='unmanaged'` with a filter such as `hostname:'a',hostname:'b'` could return assets of other types
* **discover, cases:** tools that combine their own scope with `filter` reject a filter with an unclosed quote or unmatched parentheses, which could have reached records outside the scope
* **http:** the API key check compares the `x-api-key` header's raw bytes with the UTF-8 encoded key, so a key with non-ASCII characters is accepted when a client sends it as UTF-8. Before, Starlette's latin-1 decoding made the correct key fail and the same characters sent as latin-1 pass. A key that can't be encoded now fails when the server starts
* **http:** a `Content-Type` header that isn't valid UTF-8 is passed through instead of returning HTTP 500
* **http:** requests up to 48 MiB are accepted over Streamable HTTP and SSE. The SDK's 4 MiB limit rejected `falcon_upload_sandbox_sample` and Message Center attachments above about 3 MB with HTTP 413, because tool calls carry files base64-encoded

### Documentation

* the Python client sample in [Building Your Own Integration](usage/building-integrations.md) works with the MCP Python SDK 2.x, and the CLI and transport pages cover `--allowed-origins` and the request size limit

## 0.23.0 (2026-11-18)

A new module for Seraphic Enterprise Browser: browser agents and response tasks, policy rules, extension risk analysis, destination groups and sensitive data profiles.

### Features

* **browser:** new Seraphic Enterprise Browser module. Reads (`Secure Access:read`): `falcon_search_browser_agents` (agents by hostname, user, browser, status, protection type, OS and first or last seen), `falcon_get_browser_agents`, `falcon_search_browser_rules` (policy rules in one of 11 categories) and `falcon_get_browser_rules`, `falcon_get_browser_extension_analysis` (an extension's risk score, reputation, permissions and code findings, trimmed from records of several megabytes) and `falcon_get_browser_tenant_settings`. Writes (`Secure Access:write`, hidden by `--read-only`): `falcon_activate_browser_agents`, `falcon_deactivate_browser_agents` and `falcon_run_browser_agent_tasks` (close all windows, refresh all tabs or remove browsing data on one agent). Domain classification, URL lists, the Seraphic audit log and the notification task are left out: classification needs a write scope, and the others need IDs or arguments the API doesn't document
* **browser:** destination groups, sensitive data profiles and rule changes. Reads (`Secure Access:read`): `falcon_search_browser_destination_groups`, `falcon_get_browser_destination_groups`, `falcon_search_browser_data_profiles` and `falcon_get_browser_data_profiles` (each profile with the rules using it). Writes (`Secure Access:write`, hidden by `--read-only`): `falcon_create_browser_destination_group`, `falcon_update_browser_destination_group` and `falcon_delete_browser_destination_group`; `falcon_create_browser_data_profile`, `falcon_update_browser_data_profile` and `falcon_delete_browser_data_profile` (custom regexes, each checked to compile); `falcon_set_browser_rule_status`; and `falcon_update_browser_rule_extensions`, which sends each kind of change in its own call because the API doesn't apply them together. Updates read the record and apply additions and removals, so entries not named are kept. Seraphic's built-in groups aren't changed, and groups or profiles still in use aren't deleted. Rule targets and destinations, URL lists and predefined PII detectors are left out because their formats or IDs aren't documented

### Documentation

* new [What eyas-mcp Adds](capabilities.md) page summarizing the capabilities added since the import from falcon-mcp v0.20.2, linked from the README and the docs overview

## 0.22.0 (2026-11-14)

Security hardening, then new tools for host context, the containment allowlist, the audit log, users and roles, Falcon Sandbox, collecting files from hosts into cases, on-demand scans, CVE and malware intelligence, and installed patches. Requires FalconPy 1.6.7.

### Features

* **hosts:** manage the network containment allowlist, the IP ranges, DNS servers and domains contained hosts can still reach. `falcon_search_containment_allowlist` lists them (`Network Containment Allowlist:read`); `falcon_create_containment_allowlist_rules`, `falcon_update_containment_allowlist_labels` and `falcon_delete_containment_allowlist_rules` change them (`:write`, hidden by `--read-only`). Domain rules need a DNS server rule, which the tools check before writing
* **intel:** new read-only tools: `falcon_search_intel_vulnerabilities` (CrowdStrike's CVE intelligence: exploitation status, severity, CVSS, linked actors and reports), `falcon_search_malware_families` (profiles with ATT&CK techniques and whether the family was seen in the tenant) and `falcon_search_intel_rules` (YARA and Snort/Suricata rule sets)
* **spotlight:** new read-only `falcon_get_installed_patches` lists each host's installed and pending patches and whether it needs a reboot
* **ods:** new On-Demand Scans module. Reads (`On-demand scans (ODS):read`): `falcon_search_ods_scans`, `falcon_search_ods_scan_hosts`, `falcon_search_ods_malicious_files` and `falcon_search_ods_scheduled_scans`. Writes (`:write`, hidden by `--read-only`): `falcon_start_ods_scan` (Windows, Linux and macOS paths on hosts or host groups, quarantine off by default), `falcon_cancel_ods_scans` and `falcon_delete_ods_scheduled_scans` (by ID only)
* **cases:** collect files from hosts into cases. `falcon_search_case_files` lists a case's files with their SHA256 (`Cases:read`); `falcon_get_rtr_file_metadata` reads a file's metadata on a host over RTR; `falcon_retrieve_rtr_file_to_case` pulls a file from a host straight into a case, and `falcon_add_rtr_session_file_to_case` attaches a file an RTR session already collected. File content never passes through the server
* **sandbox:** report summaries and `falcon_get_sandbox_report` explain `origin` (endpoint quarantine, Fusion workflow, manual console submission and others), which can be filtered on; manual submissions keep the submitter's `user_name` and `user_uuid`; the tools explain how to find the endpoint a file came from; and `falcon_submit_to_sandbox` takes an optional `device_id` recorded with the submission
* **rtr:** new `falcon_delete_rtr_session_file` removes a collected file from RTR session storage
* **sandbox:** new Falcon Sandbox module. Reads (`Sandbox (Falcon Intelligence):read`): `falcon_search_sandbox_reports` (summaries), `falcon_get_sandbox_report` (a full report trimmed to verdict, signatures, MITRE techniques, processes, network and extracted files), `falcon_search_sandbox_submissions` and `falcon_check_sandbox_samples`. Writes (`:write`, hidden by `--read-only`): `falcon_submit_to_sandbox`, `falcon_upload_sandbox_sample` (base64 content, always confidential), `falcon_delete_sandbox_report` and `falcon_delete_sandbox_sample`. Samples, memory dumps and other binary artifacts are not downloadable
* **users:** new Users and Roles module. Reads (`User Management:read`): `falcon_search_users`, `falcon_get_user_roles` (one user's roles, or every user holding a role), `falcon_search_roles` and `falcon_get_role_permissions`. Writes (`User Management:write`, hidden by `--read-only`): `falcon_manage_user_roles` (grant or revoke, optionally temporary), `falcon_reset_user_credentials` (2FA or password), `falcon_create_user`, `falcon_update_user` and `falcon_delete_user` (permanent)
* **audit:** new read-only Audit Log module. `falcon_search_audit_log` searches who did what in the tenant (console logins, API client and secret changes, policy, workflow, case and detection changes, API requests) by time window, actor, category, action, target, country and user agent, and `falcon_get_audit_log_results` pages through a query job or picks up one that was still running. Needs `Audit:read`
* **hosts:** new read-only host context tools: `falcon_get_host_online_state` (online, offline or unknown, up to 100 hosts), `falcon_get_host_network_history` (IP and MAC address history, up to 500 hosts), `falcon_get_host_login_history` (recent logins per host, or interactive logins in a time window with `interactive_only`) and `falcon_search_hidden_hosts`. IDs that match no host come back in `not_found` instead of failing the call
* **hosts:** new write tools `falcon_hide_hosts`, `falcon_unhide_hosts` and `falcon_delete_hosts` (permanent). They need `Hosts:write` and are hidden by `--read-only`
* **falcon complete:** new Message Center write tools: `falcon_create_message_center_case`, `falcon_add_message_center_case_comment` and `falcon_add_message_center_case_attachment` open a case with Falcon Complete or Support, reply on one and attach a file. They are write tools, hidden by `--read-only`, and need `Message Center:write` ([#22](https://github.com/GTStagg/eyas-mcp/pull/22))
* **falcon complete:** new read-only Falcon Complete module: search and get Message Center cases, read a case's message thread, and count cases or Falcon Complete dashboard data (escalations, remediations, blocklist and allowlist requests, alerts) ([#21](https://github.com/GTStagg/eyas-mcp/pull/21))
* **host groups:** `falcon_perform_host_group_action` takes `device_ids` as a safer alternative to `filter` (exactly one is required), accepts only `add-hosts` or `remove-hosts`, and refuses dynamic or unknown target groups before changing anything ([#14](https://github.com/GTStagg/eyas-mcp/pull/14))
* **host groups:** new read-only `falcon_get_host_groups` tool returns host groups by ID with an explicit `not_found` list ([#14](https://github.com/GTStagg/eyas-mcp/pull/14))
* **host groups:** `falcon_search_host_groups` takes `exact_name` to find a group by its exact, case-sensitive name, since FQL name matching is unreliable for names with spaces or hyphens ([#14](https://github.com/GTStagg/eyas-mcp/pull/14))
* **policies:** new `falcon_get_policies` returns full policy records by ID, split into `found` and `not_found` ([#15](https://github.com/GTStagg/eyas-mcp/pull/15))
* **policies:** `falcon_set_policy_precedence` can move one policy with `move_id` plus `place_first` or `place_after`, and builds the complete order itself ([#15](https://github.com/GTStagg/eyas-mcp/pull/15))
* **policies:** `falcon_delete_policies` takes `disable_first` to disable the policies before deleting them ([#15](https://github.com/GTStagg/eyas-mcp/pull/15))
* **ngsiem:** `falcon_get_process_tree` takes `time_budget_seconds` and returns the tree found so far with `partial` set when the budget runs out ([#16](https://github.com/GTStagg/eyas-mcp/pull/16))
* **ngsiem:** process tree nodes carry the sensor's raw signing fields in `signing` ([#16](https://github.com/GTStagg/eyas-mcp/pull/16))
* **ngsiem:** `falcon_get_process_tree` builds the pivot from its ProcessBlocked event when the sensor blocked the process before it ran and no ProcessRollup2 exists, then walks its ancestry as usual; every node now has `source_event`, `blocked` and `parent_image` ([#20](https://github.com/GTStagg/eyas-mcp/pull/20))
* **ngsiem:** `check_cql` on `falcon_search_ngsiem` warns about calls to unknown CQL functions and suggests the closest names, without blocking the search ([#16](https://github.com/GTStagg/eyas-mcp/pull/16))
* **custom ioa:** `falcon_update_ioa_rule` takes an optional `rule_updates` list to update up to 100 rules in one rule group in a single call, for example to enable a new group's rules ([#17](https://github.com/GTStagg/eyas-mcp/pull/17))
* **custom ioa:** `falcon_update_ioa_rule` reads the rule group first and sends each rule in full, filling fields the caller left unset from the live rule; a stale `rulegroup_version` or an unknown rule now returns an error without writing ([#17](https://github.com/GTStagg/eyas-mcp/pull/17))
* **exclusions:** `falcon_create_exclusion` defaults an IOA `cl_regex` to `.*` when it is not given ([#17](https://github.com/GTStagg/eyas-mcp/pull/17))
* **exclusions:** `falcon_create_exclusion` takes `skip_if_duplicate` to return an existing IOA exclusion (same `pattern_id`, `ifn_regex` and `cl_regex`) or ML exclusion (same `value`) instead of creating another ([#17](https://github.com/GTStagg/eyas-mcp/pull/17))

### Bug Fixes

* **deps:** require FalconPy 1.6.7, which adds the user permission, case evidence, scheduled report and patch deployment operations
* **idp:** `falcon_idp_investigate_entity` refuses more than 100 `entity_ids` and unknown `investigation_types`, and runs each investigation type once. Timeline and relationship analysis make one call per entity, so one request could fan out into thousands
* **ioc:** `falcon_remove_iocs` refuses `ids` and `filter` together. The API deletes by the filter when both are sent, which can reach far more IOCs than the IDs named
* **rtr:** read-only RTR command strings refuse `;`, `&`, `|`, `<`, `>` and backticks, so a call runs one command. `&` and `;` are legal in Windows file names, so a path such as `C:\R&D` can no longer be read through these tools
* **intel, cases, discover:** `falcon_get_mitre_report` refuses quotes in actor names and `falcon_aggregate_case_file_details` refuses quotes, brackets and commas in case IDs, so neither can add clauses to the filter. The Discover asset searches put the caller's filter in parentheses so it can't widen the managed or unmanaged scope
* **errors:** API error `details` keep `status_code` and `body` and leave out the response headers. Each API error is logged once instead of twice
* **logging:** `--debug` no longer writes proxy credentials to the log, and logs and startup errors show only the last four characters of the member CID
* **http:** a non-ASCII `x-api-key` header gets a 401 instead of a server error
* **dynamic:** `falcon_execute_tool` is annotated read-only when every tool it can reach is read-only, as under `--read-only`
* **ngsiem:** repository names can't contain `?` or `#`
* **host groups:** the host group listing behind the membership check stops after 200 pages
* **host groups:** `falcon_get_host_group_membership` lists a host group that no longer exists under `unresolved_group_ids` instead of failing the whole call ([#14](https://github.com/GTStagg/eyas-mcp/pull/14))
* **policies:** `falcon_update_policy` and `falcon_create_policy` flatten prevention settings in the grouped shape a policy read returns into the `[{id, value}]` list the API accepts ([#15](https://github.com/GTStagg/eyas-mcp/pull/15))
* **policies:** `platform_name` is sent in the API's case (`Windows`, `Mac`, `Linux`), so `windows` or `MAC` no longer fail with HTTP 400 ([#15](https://github.com/GTStagg/eyas-mcp/pull/15))
* **detections:** `falcon_search_detections` and `falcon_get_detection_details` fetch alerts in batches of at most 1000 ids ([#16](https://github.com/GTStagg/eyas-mcp/pull/16))
* **custom ioa:** write tools replace control characters in `comment` with spaces, which Falcon otherwise rejects with HTTP 400 ([#17](https://github.com/GTStagg/eyas-mcp/pull/17))
* **exclusions:** IOA regexes are checked for the `\B` zero-width assertion too, and ML `excluded_from` values other than `blocking` and `extraction` are rejected before any API call ([#17](https://github.com/GTStagg/eyas-mcp/pull/17))
* **data security:** `falcon_create_data_security_entity` replaces en and em dashes in `name` and `description` with hyphens, rejects the `global` region before calling the API, and returns full records for entity types whose create call answers with IDs only (previously a list of ID strings) ([#17](https://github.com/GTStagg/eyas-mcp/pull/17))
* **host groups:** `falcon_search_host_groups` caps `limit` at 500, the largest page size Falcon accepts; larger values used to fail with HTTP 400
* tool and resource lists, and the `examples` in tool schemas, come out in the same order in every server process, so clients' prompt caches stay valid across restarts

### Performance Improvements

* **guardian:** the `fleet_summary` report of `falcon_generate_guardian_report` fetches the agent inventory and the skill inventory at the same time instead of one after the other
* **docker:** the image build no longer resolves a lockfile it then discards; it installs from the committed `uv.lock`

### Code Refactoring

* remove helpers that only tests used (`FalconError`, `AuthenticationError`, `APIError`, `is_success_response`, `extract_resources`, `extract_first_resource`), an unused NGSIEM constant and a parameter nothing passed. Batched get-by-ID and alert-update loops share one helper each. Tool schemas and behaviour are unchanged

### Documentation

* **docker:** the HTTP examples publish the port on `127.0.0.1` and use `--require-api-key`, since DNS-rebinding protection is off inside a container
* name eyas-mcp throughout the docs, refresh the README module table, and update `CLAUDE.md` for the public repository and release rules

## 0.21.0 (2026-11-10)

The first eyas-mcp release. eyas-mcp was imported from falcon-mcp v0.20.2 and
has been developed independently since; see [NOTICE.md](https://github.com/GTStagg/eyas-mcp/blob/main/NOTICE.md).

### Features

* **modules:** new MalQuery, ThreatGraph and Hunting modules, plus host containment, Falcon-published and multi-host RTR scripts, process trees, host-identity correlation, user login history and a CQL syntax lookup
* **rtr:** custom RTR script library and runscript tools ([#4](https://github.com/GTStagg/eyas-mcp/pull/4))
* RTR session wait, host detection close and prevention posture tools ([#5](https://github.com/GTStagg/eyas-mcp/pull/5))
* **discover:** list applications without a filter ([#6](https://github.com/GTStagg/eyas-mcp/pull/6))
* asset search across entity types, bounded NGSIEM search with a CQL check, and verified host group membership ([#7](https://github.com/GTStagg/eyas-mcp/pull/7))
* **rtr:** runscript readiness probe for `falcon_wait_for_rtr_sessions` ([#8](https://github.com/GTStagg/eyas-mcp/pull/8))
* Guardian lookups and usage counts, and SaaS AI agent tools ([#9](https://github.com/GTStagg/eyas-mcp/pull/9))

### Bug Fixes

* public release audit findings, including opt-in `--require-api-key` and a dependency audit workflow ([#1](https://github.com/GTStagg/eyas-mcp/pull/1))
* **detections:** `falcon_close_host_detections` closes NGSIEM correlation alerts ([#10](https://github.com/GTStagg/eyas-mcp/pull/10))
* **server:** identify as eyas-mcp in logs, `serverInfo` and CLI help ([#11](https://github.com/GTStagg/eyas-mcp/pull/11))

## falcon-mcp releases

The entries below are falcon-mcp's, from before the import, kept for reference.

## [0.20.2](https://github.com/CrowdStrike/falcon-mcp/compare/v0.20.1...v0.20.2) (2026-11-03)


### Bug Fixes

* **deps:** keep Dependabot on mcp 1.x ([#594](https://github.com/CrowdStrike/falcon-mcp/issues/594)) ([3c367ec](https://github.com/CrowdStrike/falcon-mcp/commit/3c367ec1a0e565f2a9cf7d166e956d6c17ae7b12))
* **modules/cloud:** clarify what cloud risks aggregate ([#572](https://github.com/CrowdStrike/falcon-mcp/issues/572)) ([b7da8e9](https://github.com/CrowdStrike/falcon-mcp/commit/b7da8e9037cae5b92b8538545a7c7b7fa075c7b1))
* **tests:** allow timestamp ties in recon rules sort-order test ([#582](https://github.com/CrowdStrike/falcon-mcp/issues/582)) ([7400585](https://github.com/CrowdStrike/falcon-mcp/commit/74005850160a5633a770de78e40dce9a51e5ba7a))
* **tests:** skip Guardian product assertions when Unclassified ([#583](https://github.com/CrowdStrike/falcon-mcp/issues/583)) ([e89d50b](https://github.com/CrowdStrike/falcon-mcp/commit/e89d50bd444514ce52ae6ae12c10e40d844ace04))

## [0.20.1](https://github.com/CrowdStrike/falcon-mcp/compare/v0.20.0...v0.20.1) (2026-11-03)


### Bug Fixes

* **docs:** announce maintenance mode and point users to CrowdStrike MCP ([#591](https://github.com/CrowdStrike/falcon-mcp/issues/591)) ([285602f](https://github.com/CrowdStrike/falcon-mcp/commit/285602f76dbef07b1c26067cb366722a126445bf))

## [0.20.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.19.0...v0.20.0) (2026-10-22)


### Features

* **modules/data-security:** expand data-protection module's tools. ([#576](https://github.com/CrowdStrike/falcon-mcp/issues/576)) ([ece8575](https://github.com/CrowdStrike/falcon-mcp/commit/ece85750f8c9445850c61315f8cdbdf21dbf2b4f))


### Bug Fixes

* correct destructiveHint on mutating tools and pin mcp-publisher ([#577](https://github.com/CrowdStrike/falcon-mcp/issues/577)) ([82d5031](https://github.com/CrowdStrike/falcon-mcp/commit/82d5031dddca464bb81d74bfec31fcc51a0d5854))
* **deps:** raise certifi floor and refresh Docker base images ([#587](https://github.com/CrowdStrike/falcon-mcp/issues/587)) ([ea8c946](https://github.com/CrowdStrike/falcon-mcp/commit/ea8c9465e480725695f14079f377668aa1ba4ded))
* **dynamic:** live-validate the residual FQL filter-hint findings ([#574](https://github.com/CrowdStrike/falcon-mcp/issues/574)) ([9bc0efe](https://github.com/CrowdStrike/falcon-mcp/commit/9bc0efeb92e38ca0667e5a18847a7cbf09dcd206))

## [0.19.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.18.0...v0.19.0) (2026-09-01)


### Features

* **modules/guardian:** add AI agent activity module ([#566](https://github.com/CrowdStrike/falcon-mcp/issues/566)) ([f96c4d7](https://github.com/CrowdStrike/falcon-mcp/commit/f96c4d7e263da9911e95515a5ee37719f3be8aae))


### Bug Fixes

* **dynamic:** stop generic words deciding which tools are reachable ([#560](https://github.com/CrowdStrike/falcon-mcp/issues/560)) ([5e834aa](https://github.com/CrowdStrike/falcon-mcp/commit/5e834aaa6132ba68c88e6131fd80d943d699cc95))

## [0.18.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.17.0...v0.18.0) (2026-08-28)


### Features

* **modules/cloud:** cloud insights — mixin package, filter-only search, and definitions catalog ([#535](https://github.com/CrowdStrike/falcon-mcp/issues/535)) ([5e0fb29](https://github.com/CrowdStrike/falcon-mcp/commit/5e0fb29dbabfa3410a4aee2feb76461c0c9d25b4))


### Bug Fixes

* **modules:** reject sort expressions the policy APIs cannot serve ([#556](https://github.com/CrowdStrike/falcon-mcp/issues/556)) ([d79421a](https://github.com/CrowdStrike/falcon-mcp/commit/d79421a19ecb36ce96e88442d74ef891435635dd))
* **scripts:** resolve operation names behind constants and helper chains ([#547](https://github.com/CrowdStrike/falcon-mcp/issues/547)) ([7d81837](https://github.com/CrowdStrike/falcon-mcp/commit/7d818372d30c7f60e5431a2c42e54074585b77dd))
* **scripts:** resolve operation names the doc scope scan could not see ([#557](https://github.com/CrowdStrike/falcon-mcp/issues/557)) ([3e3c36a](https://github.com/CrowdStrike/falcon-mcp/commit/3e3c36a73553da23583b72d75a70ac53cf96b0a5))
* **tests:** read search results through the pagination envelope ([#555](https://github.com/CrowdStrike/falcon-mcp/issues/555)) ([a4b325c](https://github.com/CrowdStrike/falcon-mcp/commit/a4b325c7904809f6dff6ab97107aa033802989ee))

## [0.17.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.16.1...v0.17.0) (2026-08-22)


### Features

* **modules/agentworks:** add AgentWorks module for calling and observing Charlotte AI agents ([#538](https://github.com/CrowdStrike/falcon-mcp/issues/538)) ([7919f50](https://github.com/CrowdStrike/falcon-mcp/commit/7919f505384713d3b6b37bd098ef150f544d145c))
* **modules/cases:** add description_format to create/update case ([#531](https://github.com/CrowdStrike/falcon-mcp/issues/531)) ([fa52750](https://github.com/CrowdStrike/falcon-mcp/commit/fa52750dcc403dad9ad361d7fa73130757092f13))
* **modules/discover:** add falcon_search_managed_assets ([#537](https://github.com/CrowdStrike/falcon-mcp/issues/537)) ([5148e3c](https://github.com/CrowdStrike/falcon-mcp/commit/5148e3cec25a194216907988c10f941c48de8904))
* **modules/fusion:** add Fusion SOAR module for running and observing workflows ([#543](https://github.com/CrowdStrike/falcon-mcp/issues/543)) ([1b76e26](https://github.com/CrowdStrike/falcon-mcp/commit/1b76e26521f672b5f4f5efe6cfc04ee404a4fcab))
* **modules/recon:** add aggregation and rule-preview tools ([#527](https://github.com/CrowdStrike/falcon-mcp/issues/527)) ([ecf8813](https://github.com/CrowdStrike/falcon-mcp/commit/ecf8813cc62655f29dcc9386d40e44c744bd6daa))
* **modules/zero-trust-assessment:** add Zero Trust Assessment module ([#542](https://github.com/CrowdStrike/falcon-mcp/issues/542)) ([a3267e6](https://github.com/CrowdStrike/falcon-mcp/commit/a3267e6da4692b2ec1727e90f8628df5d50d6c21))


### Bug Fixes

* **modules/firewall:** drop ignored q param and fix name-glob filter docs ([#528](https://github.com/CrowdStrike/falcon-mcp/issues/528)) ([a9da031](https://github.com/CrowdStrike/falcon-mcp/commit/a9da031de52f13b8606d71c10b64b3f78dcfca89)), closes [#525](https://github.com/CrowdStrike/falcon-mcp/issues/525)
* **modules/ngsiem:** reject repository values that break path construction ([#544](https://github.com/CrowdStrike/falcon-mcp/issues/544)) ([e8b649f](https://github.com/CrowdStrike/falcon-mcp/commit/e8b649f6d1750e38547ab90088bd8a4049fce3eb))
* **modules/ngsiem:** return job metadata so a zero-row result is provably one ([#539](https://github.com/CrowdStrike/falcon-mcp/issues/539)) ([1ff6323](https://github.com/CrowdStrike/falcon-mcp/commit/1ff6323b669d47c885c2ec8eac63f09c30fea6b0))
* **modules/policies:** reject settings for firewall policies ([#529](https://github.com/CrowdStrike/falcon-mcp/issues/529)) ([c92c69f](https://github.com/CrowdStrike/falcon-mcp/commit/c92c69f46b0c432bb8fe659f09c23a48b9cb9800)), closes [#526](https://github.com/CrowdStrike/falcon-mcp/issues/526)
* **modules/policies:** send rule_group_id for rule-group actions ([#540](https://github.com/CrowdStrike/falcon-mcp/issues/540)) ([42aafb1](https://github.com/CrowdStrike/falcon-mcp/commit/42aafb162a3ad2749723370725c8e8b0d9e4beee))

## [0.16.1](https://github.com/CrowdStrike/falcon-mcp/compare/v0.16.0...v0.16.1) (2026-08-10)


### Bug Fixes

* **modules/detections:** chunk update_detections requests over 1000 ids ([#513](https://github.com/CrowdStrike/falcon-mcp/issues/513)) ([a9757b3](https://github.com/CrowdStrike/falcon-mcp/commit/a9757b39fe419bba5d318e0843d488bd1f55f533))
* **modules/exclusions:** reject IOA regex zero-width assertions pre-flight ([#512](https://github.com/CrowdStrike/falcon-mcp/issues/512)) ([7f774e2](https://github.com/CrowdStrike/falcon-mcp/commit/7f774e21a130c09938c9e1584d6110838343cd82))
* **modules:** return FQL guide on filter errors for hosts, spotlight, and intel searches ([#507](https://github.com/CrowdStrike/falcon-mcp/issues/507)) ([d59d4b1](https://github.com/CrowdStrike/falcon-mcp/commit/d59d4b141f9db76d2569208a8d1c9b03f2aa7b65)), closes [#501](https://github.com/CrowdStrike/falcon-mcp/issues/501)


### Refactoring

* **common:** remove dead dict-to-FQL branch in prepare_api_parameters ([#508](https://github.com/CrowdStrike/falcon-mcp/issues/508)) ([3741c76](https://github.com/CrowdStrike/falcon-mcp/commit/3741c76b4375ce24c24d1f8f68f30e4da1531ed7)), closes [#502](https://github.com/CrowdStrike/falcon-mcp/issues/502)

## [0.16.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.15.0...v0.16.0) (2026-08-05)


### Features

* **dynamic:** rank and broaden tool search, and teach the server once via MCP instructions ([#493](https://github.com/CrowdStrike/falcon-mcp/issues/493)) ([80d8111](https://github.com/CrowdStrike/falcon-mcp/commit/80d8111dafe801e2481b750f8066132b5dfbdd21))
* **modules/base:** add shared aggregate-query foundation ([#480](https://github.com/CrowdStrike/falcon-mcp/issues/480)) ([903254f](https://github.com/CrowdStrike/falcon-mcp/commit/903254f3479abf9f98ad6eb3aa03c8cb10e8fd9c))
* **modules/cases:** add aggregate tools for case configuration and files ([#495](https://github.com/CrowdStrike/falcon-mcp/issues/495)) ([a533f58](https://github.com/CrowdStrike/falcon-mcp/commit/a533f58d6796e328c5b2cd28ae4fbb6cf4f17c6e))
* **modules/detections:** add alert aggregation tool ([#483](https://github.com/CrowdStrike/falcon-mcp/issues/483)) ([ab97afd](https://github.com/CrowdStrike/falcon-mcp/commit/ab97afde87261552b70599561852df1d62d92aff))
* **modules/hosts:** add Falcon Grouping Tag management tool ([#487](https://github.com/CrowdStrike/falcon-mcp/issues/487)) ([cc2cd6a](https://github.com/CrowdStrike/falcon-mcp/commit/cc2cd6af0a6e4b03bb5bbcde222bb1433779b756))
* **modules/ngsiem:** add CQL authoring guidance to search tool ([#475](https://github.com/CrowdStrike/falcon-mcp/issues/475)) ([bb600ca](https://github.com/CrowdStrike/falcon-mcp/commit/bb600ca766fb6df2472c395a6f17dfa43325e083))
* **server:** add concurrent request handling ([#478](https://github.com/CrowdStrike/falcon-mcp/issues/478)) ([356d2b5](https://github.com/CrowdStrike/falcon-mcp/commit/356d2b55bc765cc69aef6330cbfee0b00a72a776))
* **server:** add tool-level filtering with --read-only, --tools, and --exclude-tools ([#490](https://github.com/CrowdStrike/falcon-mcp/issues/490)) ([3b76a6b](https://github.com/CrowdStrike/falcon-mcp/commit/3b76a6b631f3020f570a0ac7612ab51ff392a3fb))


### Bug Fixes

* **modules/detections:** rename falcon_aggregate_alerts to falcon_aggregate_detections ([#488](https://github.com/CrowdStrike/falcon-mcp/issues/488)) ([6a6f19e](https://github.com/CrowdStrike/falcon-mcp/commit/6a6f19ebf8db8380245b523c26fc1a43f955a7e5)), closes [#485](https://github.com/CrowdStrike/falcon-mcp/issues/485)
* **modules/detections:** send include_hidden as a query parameter ([#491](https://github.com/CrowdStrike/falcon-mcp/issues/491)) ([0ad7fff](https://github.com/CrowdStrike/falcon-mcp/commit/0ad7fff089c805543a0d43b3b4d4865eb6663944))
* **modules:** drop redundant offset input from dual-pagination search tools ([#474](https://github.com/CrowdStrike/falcon-mcp/issues/474)) ([778d360](https://github.com/CrowdStrike/falcon-mcp/commit/778d360fb0831c05e64c8d4f8f457131789e87d6))
* **tests:** unwrap the search envelope in three modules' integration guards ([#492](https://github.com/CrowdStrike/falcon-mcp/issues/492)) ([e9e2175](https://github.com/CrowdStrike/falcon-mcp/commit/e9e2175626a6bbed13d72b0923ae51b769ee8e63))

## [0.15.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.14.0...v0.15.0) (2026-07-20)


### Features

* **modules:** add pagination envelope to search tools ([#470](https://github.com/CrowdStrike/falcon-mcp/issues/470)) ([df8b191](https://github.com/CrowdStrike/falcon-mcp/commit/df8b19182a0833ac9d800937fc5661595d87aa5d))

## [0.14.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.13.0...v0.14.0) (2026-07-16)


### Features

* **cloud:** add falcon_search_cloud_risks, falcon_search_cloud_groups, and falcon_get_cloud_groups tools ([#467](https://github.com/CrowdStrike/falcon-mcp/issues/467)) ([79f4a18](https://github.com/CrowdStrike/falcon-mcp/commit/79f4a18cba3e4b8208be0c903c09f0083ef6a30b))


### Bug Fixes

* **deps:** add cryptography floor constraint for CVE-2026-34180 ([3e43ecb](https://github.com/CrowdStrike/falcon-mcp/commit/3e43ecb9890a501830564f0a88193452f491a4d3))
* **deps:** bump cryptography minimum version ([#458](https://github.com/CrowdStrike/falcon-mcp/issues/458)) ([3e43ecb](https://github.com/CrowdStrike/falcon-mcp/commit/3e43ecb9890a501830564f0a88193452f491a4d3))
* **modules/spotlight:** allow facet to accept a list of values ([#460](https://github.com/CrowdStrike/falcon-mcp/issues/460)) ([31cd989](https://github.com/CrowdStrike/falcon-mcp/commit/31cd989877a9f1bc69927c127c627b73f2ab7895))
* **modules:** restore sort order in two-step search tools ([#463](https://github.com/CrowdStrike/falcon-mcp/issues/463)) ([eff6a6c](https://github.com/CrowdStrike/falcon-mcp/commit/eff6a6c2b9be45d5b9ec67e1cb4cbe8160588819))
* **scheduled_reports:** send body as array in launch_scheduled_report ([#464](https://github.com/CrowdStrike/falcon-mcp/issues/464)) ([3a5d1c9](https://github.com/CrowdStrike/falcon-mcp/commit/3a5d1c97d0fdad24441e34d234c378f527419db6))
* **scheduled_reports:** send request body as array in launch_scheduled_report ([#464](https://github.com/CrowdStrike/falcon-mcp/issues/464)) ([#466](https://github.com/CrowdStrike/falcon-mcp/issues/466)) ([3a5d1c9](https://github.com/CrowdStrike/falcon-mcp/commit/3a5d1c97d0fdad24441e34d234c378f527419db6))

## [0.13.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.12.0...v0.13.0) (2026-06-25)


### Features

* **dynamic:** add dynamic mode to reduce context window usage ([#441](https://github.com/CrowdStrike/falcon-mcp/issues/441)) ([807d3db](https://github.com/CrowdStrike/falcon-mcp/commit/807d3db203dd0d9cd2c04dfa5f8455d971b0a97e))
* **modules/recon:** add Falcon Intelligence Recon module ([#446](https://github.com/CrowdStrike/falcon-mcp/issues/446)) ([f8d4839](https://github.com/CrowdStrike/falcon-mcp/commit/f8d4839de6224e6c052f53238e83257bed3f3a84))


### Bug Fixes

* **deps:** add version floor constraints for pyjwt, idna, requests ([#455](https://github.com/CrowdStrike/falcon-mcp/issues/455)) ([a9536ea](https://github.com/CrowdStrike/falcon-mcp/commit/a9536eadb6c39f7d66d2128251bcbd5fe2280744))
* **modules/detections:** replace verdict param with tags to be inline with ui experience ([#450](https://github.com/CrowdStrike/falcon-mcp/issues/450)) ([c1aee37](https://github.com/CrowdStrike/falcon-mcp/commit/c1aee371b4d9e92aa246b0074b64d1aa7a440faf))
* **modules/ioc:** return delete summary ([#444](https://github.com/CrowdStrike/falcon-mcp/issues/444)) ([df2995a](https://github.com/CrowdStrike/falcon-mcp/commit/df2995a4e2e6948a57738fb8bb3660e0a23d0318))
* **tests/integration:** correct platform field assertion in firewall tests ([#449](https://github.com/CrowdStrike/falcon-mcp/issues/449)) ([3d5a2bb](https://github.com/CrowdStrike/falcon-mcp/commit/3d5a2bb1b1052b026933937ee2bdc30bf846a289)), closes [#448](https://github.com/CrowdStrike/falcon-mcp/issues/448)

## [0.12.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.11.0...v0.12.0) (2026-06-11)


### Features

* **modules/detections:** add update_detections tool ([#439](https://github.com/CrowdStrike/falcon-mcp/issues/439)) ([477c47e](https://github.com/CrowdStrike/falcon-mcp/commit/477c47e4c88d6002642fc9e718a4238939d12322))
* **modules/exclusions:** add unified Exclusions module ([#437](https://github.com/CrowdStrike/falcon-mcp/issues/437)) ([b9b7ea6](https://github.com/CrowdStrike/falcon-mcp/commit/b9b7ea611f7f18be4c2e5e8e29db1578a7d2c84d))
* **modules/host-groups:** add Host Groups module ([#431](https://github.com/CrowdStrike/falcon-mcp/issues/431)) ([5b6e2af](https://github.com/CrowdStrike/falcon-mcp/commit/5b6e2afdfc5dddd032130870e84bce41e23ba234))
* **modules/policies:** add unified Policies module ([#438](https://github.com/CrowdStrike/falcon-mcp/issues/438)) ([7975fa3](https://github.com/CrowdStrike/falcon-mcp/commit/7975fa36e6ab561a49e67bbe64996fbf907d8119))

## [0.11.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.10.0...v0.11.0) (2026-06-03)


### Features

* **client:** add proxy configuration for outbound Falcon API connections ([#408](https://github.com/CrowdStrike/falcon-mcp/issues/408)) ([5ebafe1](https://github.com/CrowdStrike/falcon-mcp/commit/5ebafe1ed417acfd31684929800f23cbd57608af)), closes [#405](https://github.com/CrowdStrike/falcon-mcp/issues/405)
* **modules/correlation-rules:** add NG-SIEM Correlation Rules module ([#391](https://github.com/CrowdStrike/falcon-mcp/issues/391)) ([afd0a88](https://github.com/CrowdStrike/falcon-mcp/commit/afd0a885238dd75823066aeb4fd6dc82f501d218))
* **modules/data-protection:** add Data Protection module ([#428](https://github.com/CrowdStrike/falcon-mcp/issues/428)) ([fff356c](https://github.com/CrowdStrike/falcon-mcp/commit/fff356ca32558be20cdd36488f718aaf1eb65262))
* **modules/quarantine:** add quarantine workflows ([#352](https://github.com/CrowdStrike/falcon-mcp/issues/352)) ([0e66344](https://github.com/CrowdStrike/falcon-mcp/commit/0e66344356eca035b2fb2e53a2a5e6f3eab5c6b5))
* **modules/rtr:** add audit and command wait workflows ([#356](https://github.com/CrowdStrike/falcon-mcp/issues/356)) ([14b1007](https://github.com/CrowdStrike/falcon-mcp/commit/14b1007acfa655a01b05ee1a5fc6a78cc56531ba))


### Bug Fixes

* **docker:** use multi-stage COPY pattern for uv binary ([#411](https://github.com/CrowdStrike/falcon-mcp/issues/411)) ([a1f0628](https://github.com/CrowdStrike/falcon-mcp/commit/a1f062873ec0e8906ee665a7035e921b8ed05142))
* **modules/cloud:** return int count from count_kubernetes_containers ([#397](https://github.com/CrowdStrike/falcon-mcp/issues/397)) ([42d1172](https://github.com/CrowdStrike/falcon-mcp/commit/42d1172aea7ddbebbe8c9ba86dd106c3e8c58cf7))
* **modules/correlation-rules:** align API fields with live behavior ([#407](https://github.com/CrowdStrike/falcon-mcp/issues/407)) ([0199222](https://github.com/CrowdStrike/falcon-mcp/commit/019922262303dfd43398879ea82e7e5ee9620455))
* **modules/idp:** resolve FieldInfo defaults before building search_criteria ([#396](https://github.com/CrowdStrike/falcon-mcp/issues/396)) ([47205d1](https://github.com/CrowdStrike/falcon-mcp/commit/47205d12b6d74227139bf99c4e935e4e0b60dffa))
* **modules/intel:** parse JSON format in get_mitre_report ([#429](https://github.com/CrowdStrike/falcon-mcp/issues/429)) ([62e698c](https://github.com/CrowdStrike/falcon-mcp/commit/62e698ccbff38f384a6cd76b3a93dfa2dc648da9)), closes [#383](https://github.com/CrowdStrike/falcon-mcp/issues/383)

## [0.10.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.9.0...v0.10.0) (2026-05-18)


### Features

* **modules/cases:** add Case Management module ([#388](https://github.com/CrowdStrike/falcon-mcp/issues/388)) ([58d8460](https://github.com/CrowdStrike/falcon-mcp/commit/58d84606368fdff82eb5415388c45c56e654c35d))
* **modules/cloud:** add CSPM findings query and suppression tools ([#378](https://github.com/CrowdStrike/falcon-mcp/issues/378)) ([c76dce5](https://github.com/CrowdStrike/falcon-mcp/commit/c76dce55ef634a5cf33cb56d084546aaf99d4887))
* **modules/shield:** add Falcon Shield (SaaS Security) module ([#355](https://github.com/CrowdStrike/falcon-mcp/issues/355)) ([3218176](https://github.com/CrowdStrike/falcon-mcp/commit/3218176eb356f3dc6d4125f467d8b1b376b36051))
* **modules:** remove deprecated incidents module ([#368](https://github.com/CrowdStrike/falcon-mcp/issues/368)) ([54c4948](https://github.com/CrowdStrike/falcon-mcp/commit/54c494838106e93691c4b1c22c85fc7a2a92de79)), closes [#330](https://github.com/CrowdStrike/falcon-mcp/issues/330)
* publish falcon mcp to the mcp registry ([#357](https://github.com/CrowdStrike/falcon-mcp/issues/357)) ([47acb05](https://github.com/CrowdStrike/falcon-mcp/commit/47acb0503f3ad875ea7076cd4f393dcdefb16b5c))


### Bug Fixes

* **server:** falcon_check_connectivity will try auth once before reporting no connectivity to Falcon API ([#363](https://github.com/CrowdStrike/falcon-mcp/issues/363)) ([cea77ef](https://github.com/CrowdStrike/falcon-mcp/commit/cea77ef2f30f9f3339337df8fe69535868c99368))
* **server:** surface diagnostic details on auth failure at startup ([#379](https://github.com/CrowdStrike/falcon-mcp/issues/379)) ([50a8c95](https://github.com/CrowdStrike/falcon-mcp/commit/50a8c95a1dc67e1ef78dfb9cb8f67a151a23686c)), closes [#351](https://github.com/CrowdStrike/falcon-mcp/issues/351)
* **tests:** make NGSIEM async tests actually execute ([#381](https://github.com/CrowdStrike/falcon-mcp/issues/381)) ([64ecd27](https://github.com/CrowdStrike/falcon-mcp/commit/64ecd27e4a8359da2f2dcd93619d86d56dba2343)), closes [#375](https://github.com/CrowdStrike/falcon-mcp/issues/375)
* **tools:** omit outputSchema from tools/list to fit client context budgets ([#376](https://github.com/CrowdStrike/falcon-mcp/issues/376)) ([943fe55](https://github.com/CrowdStrike/falcon-mcp/commit/943fe55952fa023a017ec769d237989d957f5740))


### Refactoring

* **modules:** standardize tool descriptions across all modules ([#385](https://github.com/CrowdStrike/falcon-mcp/issues/385)) ([939d62e](https://github.com/CrowdStrike/falcon-mcp/commit/939d62e4beaa8226d2b3e0ddcf4e8444b65abbab)), closes [#380](https://github.com/CrowdStrike/falcon-mcp/issues/380)

## [0.9.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.8.0...v0.9.0) (2026-04-10)


### Features

* add Flight Control (MSSP) support with member_cid parameter ([#317](https://github.com/CrowdStrike/falcon-mcp/issues/317)) ([d15b1c8](https://github.com/CrowdStrike/falcon-mcp/commit/d15b1c8ea7dcb8739e0a41a6eb9e8f1a823d1973)), closes [#283](https://github.com/CrowdStrike/falcon-mcp/issues/283)
* add version reporting via startup log, CLI flag, and MCP metadata ([#334](https://github.com/CrowdStrike/falcon-mcp/issues/334)) ([27acc45](https://github.com/CrowdStrike/falcon-mcp/commit/27acc450109ea447330d61985656f6d91137dfc4))
* **modules/cloud:** add CSPM asset inventory search ([#319](https://github.com/CrowdStrike/falcon-mcp/issues/319)) ([cbf2614](https://github.com/CrowdStrike/falcon-mcp/commit/cbf2614cc75a550f20170fef97b99e2d992ac50e))
* **modules/rtr:** add real time response support ([#327](https://github.com/CrowdStrike/falcon-mcp/issues/327)) ([d975534](https://github.com/CrowdStrike/falcon-mcp/commit/d975534ff7027d40744d51f3b5594641dbad7b80))


### Bug Fixes

* **modules/cloud:** correct CSPM asset FQL tag filter syntax ([#320](https://github.com/CrowdStrike/falcon-mcp/issues/320)) ([95fd9bd](https://github.com/CrowdStrike/falcon-mcp/commit/95fd9bd1b086b67f0c6b5c92f18334df24034d83))

## [0.8.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.7.0...v0.8.0) (2026-03-09)


### Features

* **modules:** add Custom IOA behavioral rules module ([#307](https://github.com/CrowdStrike/falcon-mcp/issues/307)) ([1c10c1d](https://github.com/CrowdStrike/falcon-mcp/commit/1c10c1d113101f1f596663be90ca067af89407b2))
* **modules:** add firewall management module and tests ([#306](https://github.com/CrowdStrike/falcon-mcp/issues/306)) ([eedd89c](https://github.com/CrowdStrike/falcon-mcp/commit/eedd89ce4aa11db1012143e76b4acd1135d8d4a6))
* **modules:** add MCP tool annotations for all tools ([#303](https://github.com/CrowdStrike/falcon-mcp/issues/303)) ([339e7c4](https://github.com/CrowdStrike/falcon-mcp/commit/339e7c4b723bed7b5759a9f9a5c2ae07d2094d5b)), closes [#229](https://github.com/CrowdStrike/falcon-mcp/issues/229)


### Bug Fixes

* handle trailing-slash redirects and json-rpc content-type in HTTP transports ([#308](https://github.com/CrowdStrike/falcon-mcp/issues/308)) ([b4260b7](https://github.com/CrowdStrike/falcon-mcp/commit/b4260b7c862c0e98e5683f0b1d5f643e63f43e14))


### Refactoring

* **examples/adk:** simplify agent.py and clean up documentation ([#304](https://github.com/CrowdStrike/falcon-mcp/issues/304)) ([4baef37](https://github.com/CrowdStrike/falcon-mcp/commit/4baef37686abe74595f10dc08358de7030baa67b))

## [0.7.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.6.0...v0.7.0) (2026-02-26)


### Features

* **ioc:** add IOC Service Collection search/create/delete module ([#292](https://github.com/CrowdStrike/falcon-mcp/issues/292)) ([ef1b502](https://github.com/CrowdStrike/falcon-mcp/commit/ef1b502e17efb9065777d2f9dcf2014866013a70))
* **server:** pass host/port to FastMCP to prevent HTTP 421 in proxied deployments ([#293](https://github.com/CrowdStrike/falcon-mcp/issues/293)) ([7aff692](https://github.com/CrowdStrike/falcon-mcp/commit/7aff69254f6e505d8b7449108ebf8f02bdeece86)), closes [#291](https://github.com/CrowdStrike/falcon-mcp/issues/291)

## [0.6.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.5.0...v0.6.0) (2026-02-09)


### Features

* **modules/ngsiem:** add NGSIEM module for Next-Gen SIEM search ([#281](https://github.com/CrowdStrike/falcon-mcp/issues/281)) ([00b8385](https://github.com/CrowdStrike/falcon-mcp/commit/00b8385b9c5a404a97fff1a4544a7dc91706b213))

## [0.5.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.4.1...v0.5.0) (2026-02-02)


### Features

* add x-api-key authentication for HTTP transports ([#269](https://github.com/CrowdStrike/falcon-mcp/issues/269)) ([82a594f](https://github.com/CrowdStrike/falcon-mcp/commit/82a594f74fe1359a8585132052c15334f6536f28))
* **modules/detections:** improve FQL filter UX and tool descriptions ([#259](https://github.com/CrowdStrike/falcon-mcp/issues/259)) ([80f0639](https://github.com/CrowdStrike/falcon-mcp/commit/80f0639a30b2c34c41559b4af36884824b5217ba))
* **modules/scheduled-reports:** add scheduled reports and executions module ([#252](https://github.com/CrowdStrike/falcon-mcp/issues/252)) ([8b54b7f](https://github.com/CrowdStrike/falcon-mcp/commit/8b54b7fa2a5f8ab81566e5b58049c66812bcd895))
* **tests:** add integration tests with real API calls ([#263](https://github.com/CrowdStrike/falcon-mcp/issues/263)) ([01b8c97](https://github.com/CrowdStrike/falcon-mcp/commit/01b8c97a432e83e13467e3664518cdb6a7da8a71))


### Bug Fixes

* **modules/scheduled-reports:** return full details from search tools ([#254](https://github.com/CrowdStrike/falcon-mcp/issues/254)) ([c6c39ba](https://github.com/CrowdStrike/falcon-mcp/commit/c6c39babdb701e267b14d598b4e2ebd575475125))
* sync gemini-extension.json version and remove harden-runner ([#274](https://github.com/CrowdStrike/falcon-mcp/issues/274)) ([e152edb](https://github.com/CrowdStrike/falcon-mcp/commit/e152edb4edc35895ddebc5e53b27127f0adbff55))

## [0.4.1](https://github.com/CrowdStrike/falcon-mcp/compare/v0.4.0...v0.4.1) (2026-01-08)


### Bug Fixes

* **docs:** updated docs but more for testing release pipeline ([c7106f9](https://github.com/CrowdStrike/falcon-mcp/commit/c7106f9632112eeccb77ac4a18b7620c113fd143))

## [0.4.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.3.0...v0.4.0) (2026-01-08)


### Features

* **client:** allow credential setting through __init__ parameters ([#245](https://github.com/CrowdStrike/falcon-mcp/issues/245)) ([120e56f](https://github.com/CrowdStrike/falcon-mcp/commit/120e56ffc8640535694dc162f08fa9d9d97efc65))
* **modules/intel:** provide the ability to get the mitre report in json or csv format ([#227](https://github.com/CrowdStrike/falcon-mcp/issues/227)) ([04e4411](https://github.com/CrowdStrike/falcon-mcp/commit/04e441121e86b5468f7abaa4a7e644d58ddda8ee))
* **server:** add stateless HTTP mode for scalable deployments ([#242](https://github.com/CrowdStrike/falcon-mcp/issues/242)) ([8c39de1](https://github.com/CrowdStrike/falcon-mcp/commit/8c39de1035e07fd0827d643ca21901b1ad213b6b))


### Bug Fixes

* **tests/intel:** correct test expectations for get_mitre_report ([#241](https://github.com/CrowdStrike/falcon-mcp/issues/241)) ([c1e8b6b](https://github.com/CrowdStrike/falcon-mcp/commit/c1e8b6bc18e53f29fdc6b553ada1c7cda9bde0b6))


### Refactoring

* reduce repeated API code patterns in modules ([2d5debd](https://github.com/CrowdStrike/falcon-mcp/commit/2d5debd6264dc7db9796085f25b8ec10d616cbbe))
* **utils:** simplify generate_md_table function ([#214](https://github.com/CrowdStrike/falcon-mcp/issues/214)) ([792e128](https://github.com/CrowdStrike/falcon-mcp/commit/792e128315c65cdc1d82586a168a71082cec869b))

## [0.3.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.2.0...v0.3.0) (2025-09-08)


### Features

* **module/discover:** Add unmanaged assets search tool to Discover module ([#132](https://github.com/CrowdStrike/falcon-mcp/issues/132)) ([1c7a798](https://github.com/CrowdStrike/falcon-mcp/commit/1c7a7985637fe81c789ac7b0912f748d135238a3))
* **modules/discover:** add new discover module ([#131](https://github.com/CrowdStrike/falcon-mcp/issues/131)) ([2862361](https://github.com/CrowdStrike/falcon-mcp/commit/2862361b8d0402ab7db4458794eb2b9bf62ef829))
* **modules/idp:** Add geolocation info to entities and timeline in i… ([#124](https://github.com/CrowdStrike/falcon-mcp/issues/124)) ([31bb268](https://github.com/CrowdStrike/falcon-mcp/commit/31bb268070a55cd9a0dc52cc3eab566a65dd5ac3))
* **modules/idp:** Add geolocation info to entities and timeline in idp module ([#121](https://github.com/CrowdStrike/falcon-mcp/issues/121)) ([31bb268](https://github.com/CrowdStrike/falcon-mcp/commit/31bb268070a55cd9a0dc52cc3eab566a65dd5ac3))
* **modules/serverless:** add serverless module ([#127](https://github.com/CrowdStrike/falcon-mcp/issues/127)) ([0d7b7b3](https://github.com/CrowdStrike/falcon-mcp/commit/0d7b7b3e33b05541a9507278861d37621d32dfaa))


### Bug Fixes

* fix incorrect module registration assumptions ([#153](https://github.com/CrowdStrike/falcon-mcp/issues/153)) ([bd3aa95](https://github.com/CrowdStrike/falcon-mcp/commit/bd3aa95706a2a35004d6c3c95dbbddd9e8fcffcf))
* **modules/identity:** add missing scope for Identity Protection module ([#148](https://github.com/CrowdStrike/falcon-mcp/issues/148)) ([791a262](https://github.com/CrowdStrike/falcon-mcp/commit/791a2621ed97d20553c0b0d98c6e0690a165208a))

## [0.2.0](https://github.com/CrowdStrike/falcon-mcp/compare/v0.1.0...v0.2.0) (2025-08-07)


### Features

* add origins to intel fql guide ([#89](https://github.com/CrowdStrike/falcon-mcp/issues/89)) ([c9a147e](https://github.com/CrowdStrike/falcon-mcp/commit/c9a147eef3f1c991eebc5c2e63781f8ab0eda311))
* disable telemetry ([#102](https://github.com/CrowdStrike/falcon-mcp/issues/102)) ([feb4507](https://github.com/CrowdStrike/falcon-mcp/commit/feb450797b981f9b9dd768e54cb7419f42cdfc90))
* **modules/sensorusage:** add new sensor usage module ([#101](https://github.com/CrowdStrike/falcon-mcp/issues/101)) ([ad97eb8](https://github.com/CrowdStrike/falcon-mcp/commit/ad97eb853f45b3d37af1a9b447531eb859201a0d))
* **resources/spotlight:** FQL filter as tuples ([#91](https://github.com/CrowdStrike/falcon-mcp/issues/91)) ([d9664a6](https://github.com/CrowdStrike/falcon-mcp/commit/d9664a6e37bafa102e1fea1ff109843c4ba9437d))
* **server:** add distinct tools for active vs available modules ([#103](https://github.com/CrowdStrike/falcon-mcp/issues/103)) ([f5f941a](https://github.com/CrowdStrike/falcon-mcp/commit/f5f941a28e9f2e6765d9de0fd060580274d7baab))


### Bug Fixes

* **resources/detections:** added severity_name over severity level and cleaned up example filters ([#93](https://github.com/CrowdStrike/falcon-mcp/issues/93)) ([5f4b775](https://github.com/CrowdStrike/falcon-mcp/commit/5f4b7750ad87475a3ec59f2b493db82193b7358d))


### Refactoring

* remove all return statements from tool docstrings ([#117](https://github.com/CrowdStrike/falcon-mcp/issues/117)) ([80250bb](https://github.com/CrowdStrike/falcon-mcp/commit/80250bb23da4029f0c8bb812cc6334aa7b36673d))
* remove mention to Host from FQL guide ([cf82392](https://github.com/CrowdStrike/falcon-mcp/commit/cf82392cc9f299334ae5cf7a07bd42a81b01f607))
* **resources/cloud:** remove mention to Host from FQL guide ([#76](https://github.com/CrowdStrike/falcon-mcp/issues/76)) ([81ec4de](https://github.com/CrowdStrike/falcon-mcp/commit/81ec4de3c121d407290dde6965942da26478f652))
* **resources/cloud:** use new tuple methodology to create filters ([#95](https://github.com/CrowdStrike/falcon-mcp/issues/95)) ([fd5cce7](https://github.com/CrowdStrike/falcon-mcp/commit/fd5cce7ed458b99f6aa89c4f9cfed0823e51290f))
* **resources/detections:** update guide to be more accurate ([#83](https://github.com/CrowdStrike/falcon-mcp/issues/83)) ([4ff2144](https://github.com/CrowdStrike/falcon-mcp/commit/4ff2144bbf2af3c2db3d2d8e5351c075cee7f610))
* **resources/detections:** use new tuple method for fql detections table ([#97](https://github.com/CrowdStrike/falcon-mcp/issues/97)) ([f328b79](https://github.com/CrowdStrike/falcon-mcp/commit/f328b79cbdcac9e5a1e29cbf11fc517c19e24606))
* **resources/hosts:** tested and updated fql filters and operator support for hosts module ([#63](https://github.com/CrowdStrike/falcon-mcp/issues/63)) ([e0b971c](https://github.com/CrowdStrike/falcon-mcp/commit/e0b971c6b4e4dcda693ea7f8407a21a3e847a1dc))
* **resources/hosts:** use new tuple methodology to create filters ([#96](https://github.com/CrowdStrike/falcon-mcp/issues/96)) ([da38d69](https://github.com/CrowdStrike/falcon-mcp/commit/da38d6904d25ccf8fcdfc8aef62a762acc89507d))
* **resources/incidents:** use new tuple methodology to create filters ([#98](https://github.com/CrowdStrike/falcon-mcp/issues/98)) ([a9ba2f7](https://github.com/CrowdStrike/falcon-mcp/commit/a9ba2f7ba94fe1b7b6108d5e89e4c767afad5657))
* **resources/intel:** use new tuple methodology to create filters ([#99](https://github.com/CrowdStrike/falcon-mcp/issues/99)) ([cf0c19e](https://github.com/CrowdStrike/falcon-mcp/commit/cf0c19ea77b21b8e1590c5642a6aa3de6dbd1a14))
* standardize parameter consistency across all modules ([#106](https://github.com/CrowdStrike/falcon-mcp/issues/106)) ([3c9c299](https://github.com/CrowdStrike/falcon-mcp/commit/3c9c29946942941b50d1fbcf9d640329ea8bc84a))

## 0.1.0 (2025-07-16)


### Features

* add Docker support ([#19](https://github.com/crowdstrike/falcon-mcp/issues/19)) ([f60adc1](https://github.com/crowdstrike/falcon-mcp/commit/f60adc1c1e7e0a441a57d671fa44bb430b66280d))
* add E2E testing ([#16](https://github.com/crowdstrike/falcon-mcp/issues/16)) ([c8a1d18](https://github.com/crowdstrike/falcon-mcp/commit/c8a1d18400fc5d89ef26c7cbe01fe4d46628fdff))
* add filter guide for all tools which have filter param ([#46](https://github.com/crowdstrike/falcon-mcp/issues/46)) ([61ffde9](https://github.com/crowdstrike/falcon-mcp/commit/61ffde90062644bb6014bb89c8b50ec904c728d5))
* add hosts module ([#42](https://github.com/crowdstrike/falcon-mcp/issues/42)) ([9375f4b](https://github.com/crowdstrike/falcon-mcp/commit/9375f4b2399b3ed793d548a498dc132e69ef6081))
* add intel module ([#22](https://github.com/crowdstrike/falcon-mcp/issues/22)) ([6da3359](https://github.com/crowdstrike/falcon-mcp/commit/6da3359e3890d6ee218b105f4342a1ae13690e79))
* add resources infrastructure ([#39](https://github.com/crowdstrike/falcon-mcp/issues/39)) ([2629eae](https://github.com/crowdstrike/falcon-mcp/commit/2629eaef671f75d244f355d43c3e18cad47ee488))
* add spotlight module ([#58](https://github.com/crowdstrike/falcon-mcp/issues/58)) ([713b551](https://github.com/crowdstrike/falcon-mcp/commit/713b55193141fc5d71f3bdc273d960c20e99bff8))
* add streamable-http transport with Docker support and testing ([#24](https://github.com/crowdstrike/falcon-mcp/issues/24)) ([5e44e97](https://github.com/crowdstrike/falcon-mcp/commit/5e44e9708bcccd2580444ffcaf27b03fb6716c9d))
* add user agent ([#68](https://github.com/crowdstrike/falcon-mcp/issues/68)) ([824a69f](https://github.com/crowdstrike/falcon-mcp/commit/824a69f23211cb1e0699332fa07b453bbf0401b4))
* average CrowdScore ([#20](https://github.com/crowdstrike/falcon-mcp/issues/20)) ([6580663](https://github.com/crowdstrike/falcon-mcp/commit/65806634d49248c6b59ef509eadbf4d2b64145f1))
* cloud module ([#56](https://github.com/crowdstrike/falcon-mcp/issues/56)) ([7f563c2](https://github.com/crowdstrike/falcon-mcp/commit/7f563c2e0b5afa35af3d9dbfb778f07b014812ab))
* convert fql guides to resources ([#62](https://github.com/crowdstrike/falcon-mcp/issues/62)) ([63bff7d](https://github.com/crowdstrike/falcon-mcp/commit/63bff7d3a87ea6c07b290f0c610e95e3a4c8423d))
* create _is_error method ([ee7bd01](https://github.com/crowdstrike/falcon-mcp/commit/ee7bd01d691a2cd6a74c2a9c50f406f3bd6e09de))
* flexible tool input parsing ([#41](https://github.com/crowdstrike/falcon-mcp/issues/41)) ([06287fe](https://github.com/crowdstrike/falcon-mcp/commit/06287feaccf41f4c41d587c9ab2f0a874382455b))
* idp support domain lookup and input sanitization ([#73](https://github.com/crowdstrike/falcon-mcp/issues/73)) ([9d6858c](https://github.com/crowdstrike/falcon-mcp/commit/9d6858cd7d0f97a1fbcca3858cafccf688e73da6))
* implement lazy module discovery ([#37](https://github.com/crowdstrike/falcon-mcp/issues/37)) ([a38c949](https://github.com/crowdstrike/falcon-mcp/commit/a38c94973aae3ebdc5b5f51f0980b0266c287680))
* implement lazy module discovery approach ([a38c949](https://github.com/crowdstrike/falcon-mcp/commit/a38c94973aae3ebdc5b5f51f0980b0266c287680))
* initial implementation for the falcon-mcp server ([#4](https://github.com/crowdstrike/falcon-mcp/issues/4)) ([773ecb5](https://github.com/crowdstrike/falcon-mcp/commit/773ecb54f5c7ef7760933a5c12b473df953ca85c))
* refactor to use falcon_mcp name and absolute imports ([#52](https://github.com/crowdstrike/falcon-mcp/issues/52)) ([8fe3f2d](https://github.com/crowdstrike/falcon-mcp/commit/8fe3f2d28573258a620c50270cd23c56aaf4d5fb))


### Bug Fixes

* conversational incidents ([#21](https://github.com/crowdstrike/falcon-mcp/issues/21)) ([ee7bd01](https://github.com/crowdstrike/falcon-mcp/commit/ee7bd01d691a2cd6a74c2a9c50f406f3bd6e09de))
* count number of tools correctly ([#72](https://github.com/crowdstrike/falcon-mcp/issues/72)) ([6c2284e](https://github.com/crowdstrike/falcon-mcp/commit/6c2284e2bac220bfc55b9aea1b416300dbceffb6))
* discover modules in examples ([#31](https://github.com/crowdstrike/falcon-mcp/issues/31)) ([e443fc8](https://github.com/crowdstrike/falcon-mcp/commit/e443fc8348b8aa8c79c17733833b0cb3509d7451))
* ensures proper lists are passed to module arg + ENV VAR support for args ([#54](https://github.com/crowdstrike/falcon-mcp/issues/54)) ([9820310](https://github.com/crowdstrike/falcon-mcp/commit/982031012184b4fe5d5054ace41a4abcac0ff86b))
* freshen up e2e tests ([#40](https://github.com/crowdstrike/falcon-mcp/issues/40)) ([7ba3d86](https://github.com/crowdstrike/falcon-mcp/commit/7ba3d86faed06b4033074bbed0eb5410d87f117f))
* improve error handling and fix lint issue ([#69](https://github.com/crowdstrike/falcon-mcp/issues/69)) ([31672ad](https://github.com/crowdstrike/falcon-mcp/commit/31672ad20a7a78f9edb5e7d5f7e5d610bf8aafb6))
* lock version for mcp-use to 1.3.1 ([#47](https://github.com/crowdstrike/falcon-mcp/issues/47)) ([475fe0a](https://github.com/crowdstrike/falcon-mcp/commit/475fe0a59879a5c53198ebd5e9b548d2fdfd9538))
* make api scope names the UI name to prevent confusion ([#67](https://github.com/crowdstrike/falcon-mcp/issues/67)) ([0089fec](https://github.com/crowdstrike/falcon-mcp/commit/0089fec425c5d1a58e15ebb3d6262cfa21b61931))
* return types for incidents ([ee7bd01](https://github.com/crowdstrike/falcon-mcp/commit/ee7bd01d691a2cd6a74c2a9c50f406f3bd6e09de))


### Documentation

* major refinements to README  ([#55](https://github.com/crowdstrike/falcon-mcp/issues/55)) ([c98dde4](https://github.com/crowdstrike/falcon-mcp/commit/c98dde4a35491806a27bc1ef3ec53e184810b7b9))
* minor readme updates ([7ad3285](https://github.com/crowdstrike/falcon-mcp/commit/7ad3285a942917502cebd8bf1bf067db12a0d6c6))
* provide better clarity around using .env ([#71](https://github.com/crowdstrike/falcon-mcp/issues/71)) ([2e5ec0c](https://github.com/crowdstrike/falcon-mcp/commit/2e5ec0cfd5ba918625481b0c4ea75bf161a3a606))
* update descriptions for better clarity ([#49](https://github.com/crowdstrike/falcon-mcp/issues/49)) ([1fceee1](https://github.com/crowdstrike/falcon-mcp/commit/1fceee1070d04da20fea8e1c19c0c4e286e67828))
* update readme ([#64](https://github.com/crowdstrike/falcon-mcp/issues/64)) ([7b21c1b](https://github.com/crowdstrike/falcon-mcp/commit/7b21c1b8f42a33c3704e116a56e13af6108609aa))
