# The zsazsa API

The API lets other tools work with zsazsa.

zsazsa describes the API in OpenAPI at `/api/v1/openapi.json`, and `/api/v1/docs` shows that description in Swagger UI.

## Switching it on

The API is off until a site admin switches it on, under Settings > Connections > API (`API_ENABLED`).

The same card sets the most restrictive TLP it hands out (`API_MAX_TLP`), TLP:AMBER+STRICT by default. A product, or a collected event a PIR or GIR matches, above it is left out of a list and counted in `withheld_above_tlp`, and is a `404` when it is asked for. No request or profile can be created or changed to a TLP above it. PIRs, GIRs and stakeholders have no TLP and count as TLP:AMBER, so below that their calls are a `403`, and the MCP server's tools for them, which go through the API, stop working too. RFIs count as TLP:AMBER as well, and an RFI has the strictest TLP of its output formats when that is stricter.

## Signing in

A tool sends the MISP API key of its own user in the `Authorization` header. zsazsa asks MISP who the key belongs to on every call, and makes each MISP call for it with that key: MISP decides what the tool may see and change, and the audit log names its user. That user has to be in the organisation of the key zsazsa stores its records with (`MISP_WEBAPP_KEY`).

Give the tool a MISP user of its own. To create, change and delete, its role needs **Add**, **Modify Org** and **Tagger**, and the key must not be read-only. Modify Org is there because the records made on zsazsa's pages were saved by the user of `MISP_WEBAPP_KEY`, and Tagger because zsazsa finds its records by their tags. The tool needs no site admin, and publish rights only to switch a stakeholder's product to automated delivery, to raise a stakeholder's TLP clearance or to send the response to an RFI. A role without those three permissions can still list and read.

## Errors

An error comes back as JSON, with a code and a message that names the field when there is one:

```json
{"error": {"code": "unprocessable-entity", "message": "The priority has to be one of: Low, Medium, High, Critical, or none."}}
```

| Status | When |
|---|---|
| `400` | The body is not a JSON object |
| `401` | No key, or one MISP refuses |
| `403` | The key's user is in another organisation, its role lacks a permission above, the key is read-only, or the API hands out less than TLP:AMBER for a PIR, GIR, RFI or stakeholder |
| `404` | The record is not there, the key cannot see it, or it is above `API_MAX_TLP` |
| `409` | The record cannot be changed as asked, such as a published request, a PIR that is rejected, an RFI that is not triaged yet or a stakeholder that owns a requirement |
| `422` | A field that cannot be set, or a value that is not valid, in the body or in a filter, such as a TLP above `API_MAX_TLP` |
| `500` | Something went wrong in zsazsa; its log has the details |
| `502` | MISP did not take the change, or not all of it, with its reason |
| `503` | MISP cannot be reached |

## Detection engineering requests

| Call | Does |
|---|---|
| `POST /detection-engineering/requests` | Creates a request, `201` with its `Location`. If MISP cannot read it back straight away, the reply has only `uuid` and `der_id` |
| `GET /detection-engineering/requests` | Lists them, newest first. Filters: `review_state`, `status`, `priority`, `tlp` and `audience`, as on zsazsa's list. Pages: `page` and `limit`, 100 at most |
| `GET /detection-engineering/requests/<uuid>` | Returns one. Anything but a UUID is a `404`, MISP's numeric event id included |
| `PATCH /detection-engineering/requests/<uuid>` | Changes the fields given and keeps the others, so `{}` changes nothing. A published request is a `409` |

A tool sets `title` (required), `technique`, `cve_ids`, `hypothesis`, `log_sources`, `expected_output`, `existing_coverage`, `test_cases`, `priority`, `tlp`, `audience`, `author` and `review_state`. A new request is TLP:AMBER and a draft unless the tool says otherwise. `review_state` can be `draft` or `pending-review`, as approving is done in zsazsa; setting it on a rejected request sends it back and clears the rejection reason. `format` and `draft_rule` can only be set when a request is created. After that they change on zsazsa's detail page, which checks the rule with Rulezet.

`title` cannot be empty, while `priority` and `format` can be, as on zsazsa's form. A field is cleared with an empty string or list, not with `null`. An entry of a list is one line, as the form stores them.

A technique is given as its ATT&CK ID, `T1190`, or as the galaxy value, `Exploit Public-Facing Application - T1190`, and is stored as the galaxy value, as zsazsa's form stores it. A tactic in the galaxy, such as `Collection - TA0009`, is given by its value. `technique_ids` returns the IDs. `audience` is a list of stakeholder roles.

A request also returns `uuid`, `der_id`, `status`, `rejection_reason`, `creator`, `approved_by`, `published`, `published_at`, `created_at`, `misp_url`, `source_event_uuids` and `linked_pir_uuid`, which a tool cannot set. Approving, publishing and delivering a request, its engineering status, its source events and its linked PIR stay with zsazsa's pages.

## PIRs and GIRs

Everything the PIR and GIR pages do. The calls are the same for both, except for triage.

| Call | Does |
|---|---|
| `POST /pirs`, `POST /girs` | Creates one, `201` with its `Location`. It is always Pending. If MISP cannot read it back straight away, the reply has only `uuid` and `pir_id` or `gir_id` |
| `GET /pirs`, `GET /girs` | Lists them. Filters: `status`, `intel_level`, and `priority` for PIRs or `review_cycle` for GIRs. Rejected PIRs and retired GIRs are left out unless you ask for that status, or add `rejected=1` or `retired=1`. `sort` is `id`, `text`, `status` or `next_review`, `dir` is `asc` or `desc`. Pages: `page` and `limit`, 100 at most |
| `GET /pirs/<uuid>` | Returns one |
| `PATCH /pirs/<uuid>` | Changes the fields given and keeps the others. A list replaces the stored one, and an empty string or list clears a field |
| `DELETE /pirs/<uuid>` | Deletes it, `204`. MISP cannot bring it back |
| `POST /pirs/<uuid>/triage` | PIRs only: takes a `decision`, with a `reason` to reject or defer, a `linked_pir_uuid` to merge, and the `triage_checklist`. The owner and the distribution are told in their chat channels |
| `GET /pirs/markdown`, `GET /pirs/<uuid>/markdown` | Exports them, with the filters of the list, or one of them |
| `POST /pirs/markdown` | Creates those in a Markdown text |
| `POST /pirs/<uuid>/scope-items` | Adds one scope item, a `category` and a `value` |
| `DELETE /pirs/<uuid>/scope-items/<uuid>` | Removes one, by its `uuid` in `scope_items` |
| `GET /pirs/<uuid>/scope-matches` | The collected events the scope matches, 50 at most, each with its `tlp`. `timeframe` is `all`, `24h`, `48h` or `7d` |
| `GET /pirs/<uuid>/notification` | The notification to its distribution and who would get it |
| `POST /pirs/<uuid>/notification` | Sends it in the background, `202`. The body is `{}`, or has a `markdown` to replace the text |
| `GET /requirements/options` | What the fields can be given, with the UUIDs of the stakeholders |
| `GET /requirements/scope-values` | The galaxy values of a scope `field`, with a `search` to narrow them |

A PIR needs a `question` and a GIR a `topic`, and both need at least one `intel_level`. `/api/v1/docs` has the other fields. `geographic_scope`, `sectors` and `threat_actors` take values of their MISP galaxy in any case, `mitre_attack_techniques` takes the ATT&CK ID or the galaxy value, and the rest of the scope is free text. An owner is a registered stakeholder, `owner_uuid`, or only a name, `owner_name`. `distribution` has the UUIDs of registered stakeholders, and `linked_gir_uuids` those of active GIRs. For `output_format` a few words are enough when they fit one product type: "flash alerts" is Flash intel alert. It records which products are wanted; whether the analyser makes them is in `analyser` under `/requirements/options`, with the lowest priority of a PIR that gives an alert. A value that does not exist is a `422`, unless the requirement already has it.

Only active requirements are matched against events. A GIR becomes active with `PATCH` and `{"status": "Active"}`. A PIR leaves Pending through triage, where `approved` makes it active; after that `PATCH` changes its `status`, but not back to Pending. A rejected PIR is listed with the status `Rejected` and cannot be changed, only deleted.

### Markdown

The export is the one of the PIR and GIR pages. The import takes that format, as `{"markdown": "..."}`, and text written by hand that looks like it:

```markdown
## PIR

**Question:** Which new ransomware gangs target critical infrastructure in Belgium?
**Intelligence level:** Operational, Tactical
**Priority:** Must have

- Threat types: Ransomware, Extortion
- Geography: Belgium
- Sectors: Energy, Water, "Government, Administration"
- Format: flash alerts, threat briefings
- Distribution: SOC lead
```

A label can be bold, plain, a bullet or a heading, and a list can be on one line or in bullets, with quotes around an entry that has a comma in it. The question or topic needs no label when it comes first. Stakeholders, GIRs, sources and galaxy values go by name.

Each requirement gets a new id and is Pending, whatever the text says. It needs a question or topic and an intelligence level: when one of them has none, nothing is created. A text with GIRs in it is refused for `/pirs/markdown`, and the other way round. One whose question or topic zsazsa has already is skipped, so the same text can be sent again. The reply has a `result` for each, `created`, `exists` or `read`, the `fields` as they were read and `notes` on what was left out, such as a sector that is not in the galaxy. Add `"dry_run": true` to see that without creating anything.

## RFIs

What the RFI pages do, from the intake to the response and the feedback.

| Call | Does |
|---|---|
| `POST /rfis` | Creates one, `201` with its `Location`. It is always New. If MISP cannot read it back straight away, the reply has only `uuid` and `rfi_id` |
| `GET /rfis` | Lists them, newest first. Filters: `status`, `priority` and `sla`, as on the RFI page. Closed RFIs are left out unless you ask for that status or add `closed=1`. `sort` is `id`, `question`, `status`, `requester` or `sla`, `dir` is `asc` or `desc`. Pages: `page` and `limit`, 100 at most |
| `GET /rfis/<uuid>` | Returns one, with its notes and the names of its attachments |
| `PATCH /rfis/<uuid>` | Changes the fields given and keeps the others. A list replaces the stored one |
| `DELETE /rfis/<uuid>` | Deletes it, `204`. MISP cannot bring it back |
| `POST /rfis/<uuid>/triage` | Takes a `decision`, `acknowledge` or `reject`, with a `reason` to reject and the `triage_checklist`. A rejected RFI is closed, with the reason as a note |
| `GET /rfis/markdown`, `GET /rfis/<uuid>/markdown` | Exports them, with the filters of the list, or one of them, as the export on the RFI page |
| `GET /rfis/<uuid>/notification` | The notification to its owner and whether they get it |
| `POST /rfis/<uuid>/notification` | Sends it in the background, `202`. The body is `{}`, or has a `markdown` to replace the text |
| `GET /rfis/options` | What the fields can be given, with the stakeholders, the active PIRs and the GIRs |

An RFI needs a `question`. The other fields are `context`, `requester_name`, `requester_team`, `owner_uuid` or `owner_name`, `priority`, `assigned_analyst`, `due_date`, `linked_pir_uuid`, `linked_gir_uuid` and `output_format_list`. A new one has the priority Medium unless given, and the due date of the SLA of its priority. `output_format_list` has the products the answer should come in, each with its TLP: `[{"format": "Flash intel alert", "tlp": "amber"}]`. The strictest of them is the TLP of the RFI, which comes back as `tlp`.

A new RFI is New and leaves it through triage only. After that, `PATCH` records the `response` and its `response_confidence`, moves the `status` on to In Progress, Delivered or Closed, but not back to New, and corrects the `triage_checklist`. The feedback of its owner goes in `feedback_requirement_met`, `feedback_on_time`, `feedback_usefulness` and `feedback_suggestions`. The notification goes to the owner. Once the RFI has a response, the notification includes it, sending it takes MISP's publish right, and an owner who is not cleared for the TLP of the RFI does not get it. Notes and attachments are added on the RFI page.

## Stakeholders

What the stakeholder list and form do, and the export.

| Call | Does |
|---|---|
| `POST /stakeholders` | Creates one, `201` with its `Location`. If MISP cannot read it back straight away, the reply has only `uuid` and `name` |
| `GET /stakeholders` | Lists them by name. Filters: `type`, `role`, `organization` and `product`, as on the stakeholder page. `sort` is `name` or `role`, `dir` is `asc` or `desc`. Pages: `page` and `limit`, 100 at most |
| `GET /stakeholders/<uuid>` | Returns one |
| `PATCH /stakeholders/<uuid>` | Changes the fields given and keeps the others. A list or the subscriptions replace what is stored |
| `DELETE /stakeholders/<uuid>` | Deletes it, `204`. One that owns a PIR, GIR or RFI is a `409`. MISP cannot bring it back |
| `GET /stakeholders/markdown`, `GET /stakeholders/<uuid>/markdown` | Exports them, with the filters of the list, or one of them, as the export on the stakeholder page |
| `GET /stakeholders/options` | What the fields can be given, with the organisations and the notification channels that are switched on |

A stakeholder needs a `name`. The other fields are `stakeholder_type`, `role`, `organization`, `contacts`, `tlp_clearance`, `subscriptions`, `notification_channels`, `influence`, `interest`, `engagement_strategy` and `notes`. A new one is External, with TLP:AMBER, an influence and interest of 5 and no subscriptions, unless given. `organization` is the UUID of an organisation under Community, and `notification_channels` has the ids of channels that are switched on. A contact has a `type`, a `value` and can be `preferred`; when none is, the first one is.

`subscriptions` has the product types and how each is delivered, `after-approval` or `automated`: `{"Flash intel alert": "automated"}`. Automated delivery publishes a product to the stakeholder with nobody reviewing it, so switching a product to it takes MISP's publish right, as on the form. A product that is automated already stays so for anyone. A channel that is switched off keeps its subscribers, even when a change leaves it out.

A value that does not exist is a `422`, unless the stakeholder already has it. A stakeholder that comes back also has `uuid`, `organization_name`, its `quadrant` on the stakeholder matrix, the ids of the records it `owns`, `created_at` and `misp_url`.

## Products

The daily briefings, flash intel alerts, vulnerability advisories, threat actor profiles, campaign profiles and indicator feeds can be listed and read one by one. Each list is in the order of its page in zsazsa: newest first, except the threat actor profiles, by their id, and the indicator feeds, by name. It filters as that page does and pages with `page` and `limit`, 100 at most. A key that cannot write can list and read.

| List | Filters | Each has |
|---|---|---|
| `GET /daily-briefings` | `review_state`, `tlp` | `date`, `story_count`, `summary` |
| `GET /flash-intel-alerts` | `review_state`, `tlp`, `audience` | `fia_id`, `summary`, `audience` |
| `GET /vulnerability-advisories` | `review_state`, `exploitation`, `tlp`, `audience` | `vea_id`, `cve_id`, `cvss`, `exploitation`, `summary`, `audience` |
| `GET /threat-actor-profiles` | `status`, `tlp`, `audience` | `tap_id`, `status`, `summary`, `threat_actors`, `audience` |
| `GET /campaign-profiles` | `review_state`, `status`, `tlp`, `audience` | `cp_id`, `status`, `attributed_to`, `executive_summary`, `audience` |
| `GET /indicator-feeds` | `caching`, `tlp`, `audience` | `feed_id`, `name`, `description`, `caching`, `audience` |

Each also has `uuid`, `title` (`name` for a feed), `tlp`, `creator`, `created_at` and `misp_url`. All but the feeds have `published` and `published_at`, and all but the feeds and the threat actor profiles `review_state` and `approved_by`. A threat actor profile is `Draft` or `Published` in its `status`, and a campaign's `status` is what the campaign itself is doing.

`GET /<list>/<uuid>` reads one, with what its page shows besides: the stories of a briefing, the notes of a threat actor profile, the sources, context, indicators and vulnerabilities of a campaign profile, and the query of a feed. A campaign profile leaves out the elements and indicators the analyst left out. A feed comes without its token, which opens its public URL to anyone who has it. `/api/v1/docs` lists the fields of each.

zsazsa returns what MISP lets the key see up to `API_MAX_TLP`, drafts and rejected products included, as its pages show them. Each product has its `tlp`, and a tool that passes a product on applies it, as zsazsa does when it delivers one.

### Threat actor profiles

A threat actor profile can be made, changed and deleted as with its form.

| Call | Does |
|---|---|
| `POST /threat-actor-profiles` | Creates a draft, `201` with its `Location`. If MISP cannot read it back straight away, the reply has only `uuid` and `tap_id` |
| `PATCH /threat-actor-profiles/<uuid>` | Changes the fields given and keeps the others, so `{}` changes nothing. A list replaces what is stored |
| `DELETE /threat-actor-profiles/<uuid>` | Deletes it, `204`. MISP cannot bring it back |

A profile needs a `title` and an `audience`, and is TLP:AMBER unless given. The other fields are those of the form, as `/api/v1/docs` lists them. The galaxy values, such as `threat_actors`, `sectors` and `mitre_attack_techniques`, are tagged on the profile, and one MISP does not know is kept without a tag, as on the form. `actor_types` are the names in `THREAT_ACTOR_TYPES`, `indicator_feeds` the uuids of feeds and `linked_pir_uuid` an active PIR. A published profile is a `409`. Publishing, notifying, the notes and the feedback stay with the pages.

### Campaign profiles

A campaign profile can also be made, changed and deleted, as on its pages.

| Call | Does |
|---|---|
| `POST /campaign-profiles` | Creates a draft from a `title` and, if given, the `sources` it starts from, `201` with its `Location`. Their indicators are then read in the background, as on the page |
| `PATCH /campaign-profiles/<uuid>` | Changes the fields given and keeps the others, so `{}` changes nothing |
| `DELETE /campaign-profiles/<uuid>` | Deletes it, `204`. MISP cannot bring it back |
| `POST /campaign-profiles/<uuid>/sources` | Adds the `sources` it does not have yet |
| `DELETE /campaign-profiles/<uuid>/sources/<event_uuid>` | Takes a source out, with its indicators |

A source is an event on Data collection, `{"event_uuid": "...", "source_id": "..."}`: the `uuid` and `source` in the address of its page there. One that is not on Data collection is a `422`. A tool sets `title`, `status`, `analysis`, `tlp`, `audience`, `attribution`, `attribution_confidence`, `linked_pir_uuid`, `author`, `notes`, the parts of the profile (`executive_summary`, `scope_scale`, `primary_threat`, `current_status`, `recommendations` and `targeting`) and `review_state`, which can be `draft` or `pending-review`. A part the AI drafted stays marked as a draft until it is changed.

A profile is never shared wider than its strictest source, so a `tlp` below that keeps the TLP of the source, and adding a source can raise it. A new profile without sources is TLP:AMBER. A call that would make a profile stricter than `API_MAX_TLP` is a `422`. When a source read in the background makes it stricter all the same, the answer to the call has only the profile's `uuid`, `cp_id` and `tlp`, with `withheld_above_tlp`. An approved profile is a `409`: it is reopened on its page first. The elements, the timeline, the AI assessment, approving, publishing and delivering stay with the pages.

## Trying it out

The quickest way is `/api/v1/docs`: select **Authorize**, paste the key, and use **Try it out** on a call. The examples below do the same from a shell. Set the address zsazsa answers on and the key first:

```sh
ZSAZSA=https://misp.example.org/zsazsa
KEY='<MISP API key>'
```

The examples that create something create a real record, which then shows on its page in zsazsa. Delete it when you are done.

Create a request, as a draft:

```sh
curl -s -X POST "$ZSAZSA/api/v1/detection-engineering/requests" \
     -H "Authorization: $KEY" -H "Content-Type: application/json" \
     -d '{"title": "Detect PAN-OS GlobalProtect exploitation",
          "technique": ["T1190"],
          "cve_ids": ["CVE-2024-3400"],
          "hypothesis": "A GlobalProtect session is followed by a shell spawned by the gateway.",
          "priority": "High"}'
```

List the requests waiting for a review, showing their ID and title (with `jq`):

```sh
curl -s -H "Authorization: $KEY" \
     "$ZSAZSA/api/v1/detection-engineering/requests?review_state=pending-review" \
  | jq -r '.requests[] | "\(.der_id)  \(.title)"'
```

Make a campaign profile from an event on Data collection, then send it for review once its summary is written:

```sh
curl -s -X POST "$ZSAZSA/api/v1/campaign-profiles" \
     -H "Authorization: $KEY" -H "Content-Type: application/json" \
     -d '{"title": "ARTEX against cloud tenants",
          "sources": [{"event_uuid": "4d1f2c6e-0b7a-4c39-9f0e-2a6b3c8d5e71", "source_id": "scraper"}]}'

curl -s -X PATCH "$ZSAZSA/api/v1/campaign-profiles/<uuid>" \
     -H "Authorization: $KEY" -H "Content-Type: application/json" \
     -d '{"executive_summary": "Phishing of cloud tenants.", "audience": ["SOC"],
          "review_state": "pending-review"}'
```

Create a PIR and approve it, which makes it active:

```sh
PIR=$(curl -s -X POST "$ZSAZSA/api/v1/pirs" \
     -H "Authorization: $KEY" -H "Content-Type: application/json" \
     -d '{"question": "Which ransomware groups are most active, and how do they get in?",
          "intel_level": ["Operational", "Tactical"],
          "threat_types": ["Ransomware", "Extortion"]}' | jq -r .uuid)

curl -s -X POST "$ZSAZSA/api/v1/pirs/$PIR/triage" \
     -H "Authorization: $KEY" -H "Content-Type: application/json" \
     -d '{"decision": "approved"}' | jq '{pir_id, status}'
```

Create a stakeholder who gets the flash intel alerts once they are approved, then make it the owner of that PIR:

```sh
SH=$(curl -s -X POST "$ZSAZSA/api/v1/stakeholders" \
     -H "Authorization: $KEY" -H "Content-Type: application/json" \
     -d '{"name": "SOC lead", "stakeholder_type": "Internal", "role": "SOC",
          "contacts": [{"type": "Email", "value": "soc@example.org"}],
          "subscriptions": {"Flash intel alert": "after-approval"}}' | jq -r .uuid)

curl -s -X PATCH "$ZSAZSA/api/v1/pirs/$PIR" \
     -H "Authorization: $KEY" -H "Content-Type: application/json" \
     -d "{\"owner_uuid\": \"$SH\"}" | jq '{pir_id, owner_name}'
```

Export the internal stakeholders:

```sh
curl -s -H "Authorization: $KEY" "$ZSAZSA/api/v1/stakeholders/markdown?type=Internal" > stakeholders.md
```

Export the PIRs, and import them in another zsazsa:

```sh
curl -s -H "Authorization: $KEY" "$ZSAZSA/api/v1/pirs/markdown" > pirs.md

jq -Rs '{markdown: .}' pirs.md | curl -s -X POST "$OTHER_ZSAZSA/api/v1/pirs/markdown" \
     -H "Authorization: $OTHER_KEY" -H "Content-Type: application/json" -d @-
```

Read the newest approved flash intel alert:

```sh
FIA=$(curl -s -H "Authorization: $KEY" \
     "$ZSAZSA/api/v1/flash-intel-alerts?review_state=approved&limit=1" | jq -r '.alerts[0].uuid')

curl -s -H "Authorization: $KEY" "$ZSAZSA/api/v1/flash-intel-alerts/$FIA" \
  | jq '{fia_id, title, tlp, action_required, actions_immediate}'
```

List the indicators of a campaign profile that are set for detection, with their type:

```sh
curl -s -H "Authorization: $KEY" "$ZSAZSA/api/v1/campaign-profiles/<uuid>" \
  | jq -r '.indicators[] | select(.to_ids) | "\(.type)  \(.value)"'
```

Create a request in Python, then send it for review:

```python
import requests

ZSAZSA = "https://misp.example.org/zsazsa/api/v1"
session = requests.Session()
session.headers["Authorization"] = "<MISP API key>"


def call(method, path, body):
    reply = session.request(method, f"{ZSAZSA}{path}", json=body, timeout=60)
    if not reply.ok:
        raise SystemExit(f"{reply.status_code}: {reply.text}")
    return reply.json()


created = call("POST", "/detection-engineering/requests", {
    "title": "Detect PAN-OS GlobalProtect exploitation",
    "technique": ["T1190"],
    "cve_ids": ["CVE-2024-3400"],
})
print("Created", created["der_id"], created["misp_url"])

submitted = call("PATCH", f"/detection-engineering/requests/{created['uuid']}",
                 {"review_state": "pending-review"})
print(submitted["der_id"], "is", submitted["review_state"])
```
