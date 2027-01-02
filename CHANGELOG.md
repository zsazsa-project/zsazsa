# Changelog

## 1.0.12 - development

### Added

- New flash intel alerts can start from an editable Markdown template, with Credential leak as an example (#24).
- An article on Data collection can be extracted into a MISP event.
- In the review of an extracted event, observed and reported indicators start with to_ids on, and to_ids can be enabled per type of capability.
- With "Include zsazsa header and source" on for a MISP server, an extracted event pushed there has a line crediting zsazsa above its article and Diamond Model reports, and the tag `curation:source="zsazsa"`.
- Add a filter for events or reports with minimal number of attributes/indicators in data collection.
- On Data collection, a button to set CTI evaluation relevance to high.
- An API, accessible with a MISP key. It is off until enabled under Settings > Connections.
- PIRs and GIRs can be created, listed, changed, triaged and deleted via the API, which can also change their scope items, notify their distribution, and export and import them as Markdown.
- Stakeholders can be created, listed, changed, deleted and exported as Markdown via the API.
- The API can read a daily briefing, flash intel alert or vulnerability advisory, and indicator feeds.
- Campaign profiles can be created, changed and deleted via the API, and their sources added and removed.
- Threat actor profiles can be created, changed and deleted via the API.
- RFIs can be created, listed, triaged, changed, deleted and exported via the API, which can also record their response and feedback and notify their owner.
- The API has a TLP limit.
- A newsletter parser for the Kraven Security weekly post, *Triaging the Week*.
- An MCP server, `run_mcp.py`, to search zsazsa's products and collected stories (#98). With the API on, it can also create and manage PIRs and GIRs. It requires the MISP authkey of a user in zsazsa's organisation, and is switched on and limited to a TLP under Settings, System, MCP server.
- The MCP server can manage stakeholders through the API, and make and change detection engineering requests, campaign profiles and threat actor profiles until they are approved or published.
- The MCP server can manage RFIs through the API, from their triage to their response and feedback.
- The Docker setup can install a second zsazsa on the same host, under a project name of its own.
- Campaign profiles: articles and MISP events about the same activity brought together from Data collection, with context, indicators, vulnerabilities and a timeline. Includes an assessment with AI.
- A source can be added to more than one threat landscape report (#95).
- **Create product** on an event's page has every action of the one on Data collection.
- A campaign profile can be kept as a MISP collection on each MISP server its sources come from. You choose what goes in, and the MISP collections tab creates it and shows whether it is in sync.
- The scraper card on the Pipeline page has "Events per site" next to "Events per feed", counted from the site tag the scraper adds. Each site opens Data collection on its events, and both lists can be exported as CSV.
- A web search collection source: Claude searches the web for recent articles about your focus points and requirements that the scraper's feeds missed, and sends them to the scraper. It is under Collection sources and needs an Anthropic API key.
- Web sources under Collection sources: sites zsazsa reads in a format of their own, each switched on and given a reliability on its own row. The first is Belgian Cyber Watch, whose JSON feed `run_web_sources.py` reads to send each new article to the scraper, with the tags of each item. An article the scraper already has gets the web source tags from zsazsa, and a list of domains to leave out applies to all web sources.
- A second web source, CTO at NCSC, the weekly summary of the NCSC's CTO. Each story in a post goes to the scraper on its own, tagged with its section (#97).
- The user name at the top right opens your account on MISP.

### Changed

- On Collection sources, the Redis settings of "Manual sources pushing to scraper" are part of the MISP scraper card.
- Flash intel alerts keep at least the strictest TLP of their source events, with or without a template. Saving a new or an edited alert raises its TLP when it is lower, and an alert that is still lower cannot be approved.
- Flash intel alerts state their confidence more carefully.
- In the relevance check, focus points no longer narrow one another. An attack on one of your sectors counts wherever it happened, but outside your countries and regions it makes a briefing story rather than an alert. A country that is one of many in a list, or a technology that only resembles one of yours, is no match any more, and the passage quoted for a vendor, a technology or a threat actor has to name it.
- The relevance check asks OpenAI for valid JSON.
- Data collection opens with its filters ready and loads the events after that. A refresh updates the list without reloading the page.
- The relevance of a threat landscape report's sources goes from very high to very low, as on Data collection and for campaigns.
- A threat landscape report is never below the TLP of the strictest source in its analysis.
- **Draft with AI** on a threat landscape report reads its sources as they were triaged, duplicates once, instead of the events' galaxy tags.
- A threat landscape report in review or approved is ongoing in MISP.

### Fixed

- A threat landscape report could be approved and published without a target audience.
- Saving a daily briefing or threat actor profile from a form that was opened before someone else saved it no longer puts the older text and TLP back. The save is refused, and the form keeps what was typed, with a link to the newer version.
- Drafting the stories of a briefing with AI, and changing a threat actor profile through the API, no longer undo what someone saved in the meantime, such as text that was removed or a stricter TLP. A story that was changed or removed while the AI wrote stays as it is, and a summary written from the earlier stories is not saved. The analyser does the same when it adds stories to today's briefing.
- A Kraven Security story went to the scraper as a Substack redirect, so its event was credited to `substack.com` instead of the site of the article, and an article a feed had brought in already was collected again. zsazsa now follows the redirect and sends the article's own address.
- The web search credited an article on a Substack, Blogspot, GitHub Pages or WordPress blog to the feed of the whole platform, if it had one. Each blog is now a site of its own, as in the scraper.
- An alert, advisory or detection engineering request submitted for review when it is written, or from its edit page, is ongoing in MISP instead of staying a draft.
- A published threat landscape report is marked complete in MISP, like the other products.
- Saving an advisory with a feedback date ended in a server error when the save was refused, so the reason was never shown. The form comes back with the message and what you typed.
- A campaign profile whose new title or analysis MISP refused, as it does for an event set to a sharing group in MISP, was left half changed. Its MISP event is now changed first, and when a later step fails the message says what was saved and what was not. Saving a profile that was left with two titles repairs it.
- An approved detection engineering request stays published in MISP when its status or draft rule changes.
- Briefings and advisories the analyser drafts name the analyser as their creator.
- The Products and Statistics pages say when MISP could not be searched, instead of showing no products.
- Two installations served under one address, each behind its own proxy prefix, keep separate sessions. Posting a form in one no longer fails with a 403 after visiting the other.
- Saving a daily briefing with an empty story no longer drops the stories after it, nor rejects their events.
- MISP 3 answers an empty list for the indicator statistics of an instance with no attributes, which is now read as no counts without a warning on every refresh.
- An indicator feed answers 503 when MISP cannot be read and there is no cached copy.
- A pending newsletter that was reviewed stays in the queue when none of its articles reached the scraper.
- A scope tag set on an event from another MISP server publishes that event again.
- Two MISP servers or two mailboxes under Settings can no longer be saved under the same id.
- An imported report with two TLP tags is read at the stricter one.
- The delivery badge on a product's page shows Delivered or Failed instead of Unknown.
- The Docker setup for misp-docker adds the `/zsazsa` proxy rule where MISP's nginx runs: in the `misp-nginx` container of current misp-docker, where it stays when that container is recreated, or in misp-core as before. The setup ends with an error when the rule could not be added, and a second zsazsa on the same MISP gets a rule under its own path.
- Extract again no longer makes a second draft when MISP does not answer in time.
- Events queued for the threat landscape from another MISP server go through that server's tag filters.
- The cached events of a MISP server that was removed or switched off are dropped from the collection cache.
- One event the analyser cannot read from another MISP server no longer stops the rest of that server from being analysed.
- A relevance ground in curly quotation marks is recognised as a quote.
- The source event lookup in the alert and advisory wizards works when zsazsa is served under a path prefix.
- Resend on a daily briefing is disabled for users without publish rights, as on the other products.
- Running the Docker setup again applies a changed answer at once. The containers kept running with the old configuration until they were restarted.
- Installs on one Redis, such as MISP's own, no longer see and clear each other's background jobs. The Docker setup already kept a second install on the same host apart. Now installs on different hosts, and those without Docker, are too.
- A misp-scraper the Docker setup configures gets a Redis channel of its own, so installs on one Redis do not fetch each other's articles.
- On Data collection, "From threat report" on an event opens the report again.
- Rejecting an event on Data collection, one or several together, no longer reports it as rejected when MISP refused the change.
- A threat report whose PDF has a creation date that is no real day can be imported.
- "Continue with AI" on a threat report no longer reads the stories already made into events.
- An indicator lookup asked with a kind that is not text is refused as a bad request instead of failing with a server error.
- The observed facts of a flash intel alert and the immediate actions of a vulnerability advisory saved before 1.0.11 show as a list again, on the page, in the review queue, in the PDF and in the mail, rather than as one paragraph.
- Approving ticked alerts, advisories or briefings together no longer reports a published one as not approved when its delivery does not start. It says so and that Resend delivers it, as approving one does.
- Publishing an alert, an advisory or a detection engineering request from its edit form no longer says the save failed and shows the form again when its delivery does not start. It is published by then, and the page says so and that Resend delivers it.
- A link to one event or tag on Data collection is no longer overruled by a loaded filter preset.
- A background job with a long title no longer widens the page.
- The Markdown export of PIRs and GIRs has every field, and no longer writes decision makers as a Python list.
- A page with source events, such as a new flash intel alert from Data collection, no longer waits for MISP servers that do not answer when its events are on another server.

### Security

- A product PDF only loads images that are part of zsazsa.
- A request more than 1 MB larger than the report import limit is refused before it is read.
- Markdown from articles, models and users no longer shows images, which every reader's browser or mail client would fetch.
- The article text given to the model for summaries, advisory drafts, threat landscape trends and product reviews is marked as untrusted material.
- Every part of a long Mattermost message is headed with the product's TLP, not only the first.
- The MCP server no longer returns error text that names the servers behind zsazsa.
- An IPv6 address that leads to an internal IPv4 address (NAT64) is refused as a URL to fetch.
- Raising a stakeholder's TLP clearance requires MISP's publish right, on the stakeholder form, through the API and through the MCP server, as setting automated delivery already did.
- The MCP server refuses a host name in `ZSAZSA_BIND`. It does not check the certificate of the web application on its own host, so the analyst's key must not go to a name that could resolve to another machine.
- The response to an RFI goes only to an owner cleared for the strictest TLP of its output formats. It used to be the TLP of the first one.
- Pillow is updated to 13.1.0, for the ImageMath advisory against 13.0.0 (GHSA-rr9w-vmjp-9cg9). zsazsa does not use ImageMath.

### Upgrading

- The new prompt `extract_article_event.md` is copied into a Docker installation's `docker/volumes/prompts` when it starts.
- An extracted event has the new `zsazsa-article-extraction` object, and the collection cache has a new table for the extracted articles.
- "Allow pushing extracted events" is a new setting for each MISP server, off by default.
- "Include zsazsa header and source" is a new setting for each MISP server, off by default.
- `flash_intel_generate.md` and `analyser_relevance.md` changed. If you changed them on the Prompts tab, or keep your own copies as a Docker installation does in `docker/volumes/prompts`, take their new versions.
- A flash intel alert saved with a lower TLP than one of its source events cannot be approved until its TLP is raised. Saving its form raises it.
- Starter templates for flash intel alerts are read from `zsazsatemplates/flash_intel/`. A Docker installation keeps them in the new volume `docker/volumes/templates`: run `docker/setup.sh` again, or create that folder writable by uid 1000 before the containers start. Otherwise Docker creates it owned by root, and the example template is not copied into it.
- The MCP server needs the new dependency `mcp`: run `venv/bin/pip install -r requirements.txt`. The new setting `MCP_MAX_TLP` defaults to `amber` when it is not in your configuration. The MCP server is off until you switch it on (`MCP_ENABLED`).
- The new setting `API_MAX_TLP` defaults to `amber+strict` when it is not in your configuration. Saving the settings writes it.
- The background jobs are kept under a new name in Redis, `JOB_REDIS_KEY` followed by a code for the install. Jobs from before the upgrade are no longer shown, and Redis drops them after a day. If a Redis ACL limits zsazsa to one key, allow `zsazsa:jobs*`.
- Campaign profiles are MISP events with the new objects `zsazsa-campaign` and `zsazsa-campaign-source` and the tag `zsazsa:ctiproduct="campaign-profile"`. The new setting `TAG_CAMPAIGN` has that value when it is not in your configuration. The collection cache gets four tables on start. Nothing needs doing.
- For the MISP collections of a campaign on another MISP server, the user of that source's API key needs the MISP permission to modify (`perm_modify`). A key without it keeps working for everything else.
- The new prompts `campaign_draft.md` and `campaign_context.md` are copied into a Docker installation's `docker/volumes/prompts` when it starts.
- A report source rated medium before reads as moderate, and is saved as moderate when its triage changes. A report made again shows moderate where it showed medium; no count changes. `zsazsa-tlr-entry` is at version 4, for the new description of its relevance. Nothing needs doing.
- `zsazsa-tlr-entry` also has the source's TLP, its CVEs and the imported threat report it is from (`tlp`, `cves`, `report-uuid`), as they were when it was added. For a report's older sources these are read from the collection cache while it still has their events. Nothing needs doing.
- A threat landscape report made before whose TLP is below that of a source in its analysis cannot be approved or published until its TLP is raised. Saving its form raises it.
- `threat_landscape_trends.md` reads the triage of a report's sources. If you changed it on the Prompts tab, or keep your own copy as a Docker installation does, take its new version.
- A threat landscape report in review or approved becomes `workflow:state="ongoing"` at its next move.
- An approved detection engineering request left unpublished by a status change is published again at its next change.
- An analyst without the publish right can no longer raise a stakeholder's TLP clearance. Clearances already set stay as they are.
- The web search needs the new dependency `anthropic`: run `venv/bin/pip install -r requirements.txt`. It is off until you switch it on, and its settings take their defaults when they are not in your configuration. Add the cron line for `run_web_search.py` from INSTALL.md, or start Docker's new `web-search` service, which runs with the `scheduled` profile. The database gets the table `web_search_urls` on start, and the new prompt `web_search.md` is copied into a Docker installation's `docker/volumes/prompts` when it starts.
- If the MCP server gets a host name in `ZSAZSA_BIND`, such as the server's own name, set it to the IP address the web application listens on. `localhost` still works.
- `data/ai_features.json`, with the settings of the AI tab, is no longer part of the code. **If you run zsazsa from a git checkout, copy that file somewhere else before you pull**, and put it back afterwards. Otherwise the pull either refuses to run, when you saved the AI tab, or removes the file, and every AI feature falls back to the default provider and model. A Docker installation keeps its own copy in `data/` and needs nothing.
- The new settings `WEB_SOURCES` and `WEB_SOURCES_BLOCKED_DOMAINS` hold which web sources are on, their reliability and the domains they leave out. Nothing needs doing: until the Web sources card is saved, every web source is off.
- To read the web sources, add the cron line for `run_web_sources.py` from INSTALL.md. A Docker installation has the new `web-sources` container, run with the other scheduled ones. A new table, `web_source_urls`, keeps the links they sent or tagged.
- Update misp-scraper to the version with `own_site_subdomains`, so that it gives each blog on Substack, Blogspot, GitHub Pages and WordPress a site of its own, as zsazsa does. Its events from before keep their site tag, such as `substack.com`.

## 1.0.11

### Added

- The threat landscape queue has a "Remove from queue" action.
- A detection engineering request has a CVE field.
- A detection engineering request made from events on Data collection starts with their ATT&CK techniques and CVEs filled in.
- A detection engineering request and a vulnerability advisory can search Rulezet for rules by the CVE IDs in their CVE field.
- Data collection can be filtered on the organisation that created an event, to show only its events.
- A manual entry on Data collection can record the source reliability and the information credibility on the Admiralty scale.
- The scope statistics mark the values that are a focus point and say how many focus points are in scope.
- A stakeholder's page lists the scope items of the PIRs and GIRs it owns or is listed in.
- A story in the daily briefing form has a "Jump to story in data collection" button.
- Vulnerability advisories and daily briefings show their source events on their page, and can queue their source articles for the threat landscape.
- Each feed under "Events per feed" on the Pipeline page opens Data collection filtered on that feed.
- Data collection can import a threat report from a PDF or a URL. zsazsa drafts its stories, the AI can name, classify and read them, and an analyst reviews each one before it becomes a collection event in the threat landscape queue.
- Reporting has a pew-pew map and a collection plan.
- A threat landscape report opens with an executive summary, has a threat ranking, lists the vulnerabilities (CVEs) of its period and ends with an annex of detection coverage. Its methodology can be drafted, and its PDF has charts.
- The threat types of a threat landscape report can be changed under Settings, Products, and "Vulnerability exploitation" is one besides ENISA's prime threats.
- A manual collection source can be marked as the organisation's own, for its incidents and SOC/CSIRT detections. A threat landscape report lists the events from it under "What hit us", and its threat ranking counts them per threat.
- A Markdown field in a product form, and in a manual entry on Data collection, has a bar to switch between Write, Preview and Side by side.
- An indicator in a report or a product can be looked up on the data collection's MISP servers, and a CVE at Vulnerability-Lookup. The answer can be added to the event as a report, or put into a product's text from its Markdown preview (#81).

### Changed

- The interface is reworked throughout, with the same styling, colours, fonts and layout on every page.
- An event that cannot be queued for the threat landscape is named with the reason, in the message and the audit log.
- The threat landscape queue keeps an event older than the collection window of its source.
- The "As it will appear" card of a form stays in place when the page scrolls.
- The dataset page of a threat landscape report opens with a banner that counts the events outside the scope, the events without a threat type and the PIR gaps, and shows how far the triage is. Its events can be filtered.
- The field labels of a product are shown in bold at the size of their text (#80).
- Sending the response to an RFI needs the MISP publish permission.
- Approve & publish and Reject in the preview no longer reload the list.
- The rejected products on the alert, advisory and daily briefing lists are folded.
- Adding, removing or setting the scope items of a PIR or GIR, and "Purge orphaned" on the Pipeline page, are recorded in the audit log.
- The analyser leaves out an event whose article has already been used for an alert or a briefing story, without asking the AI. When the scraper picked up one article through two feeds, it became two alerts.

### Security

- soupsieve is updated to 4.1 for CVE-2026-126190, which affects 3.0.3. Installations on Python older than 3.11.5 keep soupsieve 2.10, the last release that supports them.
- A product PDF that cannot be made no longer shows the error from the PDF library, which could name server paths. The error is in the log.
- The detection coverage annex of a threat landscape report marked "Clear" or "TLP:CLEAR" could list detection engineering requests classified AMBER.

### Upgrading

- Flash intel alerts the analyser drafted before this release keep admin@admin.test as their creator, and those it published as their approver. Nothing needs doing; the alerts read and work as before.
- Importing a threat report needs PyMuPDF, which `pip install -r requirements.txt` installs and the Docker image has after a rebuild. A threat report is stored as a MISP event with the new `zsazsa-report-document` object, and each of its stories has the new `zsazsa-report-story` object. Nothing needs doing in MISP: zsazsa reads these templates from its own copy.
- The new setting `REPORT_STORY_KINDS` holds the kinds a story of a threat report can be. Nothing needs doing: until Settings is saved, zsazsa uses its five built-in kinds.
- The new setting `REPORT_IMPORT_MAX_MB`, under Settings > System > Web server, is the largest PDF a threat report can be: 30 MB until it is changed. MISP receives the PDF base64-encoded, so when you raise it, raise MISP's `post_max_size` and `memory_limit` and its web server's request body size with it.
- Two new prompts, `split_report_stories.md` and `analyse_report_story.md`, are copied into a Docker installation's `docker/volumes/prompts` when it starts. `threat_landscape_trends.md` now also reads the stories of imported threat reports, drafts the executive summary and key judgements, and counts duplicate events once. If you changed it on the Prompts tab, or keep your own copy as a Docker installation does, take its new version.
- `product_qa_review.md` tells the model to leave a product's own ID and date alone. If you changed that prompt on the Prompts tab, or keep your own copy, as a Docker installation does in `docker/volumes/prompts`, add that paragraph to it.
- Product field labels change only in how they are shown. Nothing needs doing: products are stored as before.
- The `zsazsa-threat-landscape-report` template is at version 3, for the executive summary, the key judgements, the threat ranking, the figures left out and what the AI drafted. `zsazsa-tlr-entry` is at version 3, for the incident an event belongs to and an event an analyst found no classification relevant to, and `zsazsa-collection-source` at version 2, for an internal source. Nothing needs doing: zsazsa reads these templates from its own copy, and a record saved before reads without the new values.

## 1.0.10

### Added

- The scheduled analyser can also make vulnerability advisories and the daily briefing.
- Settings has an Analyser tab with all the analyser's settings.
- "Start analyser" can read the last hours again.
- In the Pipeline activity, an event the analyser declined has a Push button, which sets the relevance score that sends it to the briefing or to an alert, and a Review by hand button, which flags it for follow-up and opens it again on Data collection.
- An analyst's `cti-evaluation` relevance score pushes an event to an alert (very high) or the briefing (high), or keeps it out of both (low or lower).
- The alert and advisory lists show under the title why the analyser made a draft: the requirement, focus points or CVE it matched.
- Each product list has a "How ... is made".
- The dashboard shows how many products wait for a review or are drafts.
- Daily briefings, flash intel alerts and vulnerability advisories can be rejected with an optional reason.
- Microsoft Teams as a notification channel.
- PIRs can link to active GIRs, with clickable relationships on detail pages and beneath list titles.
- The focus points have a vendors list, and the geographies, sectors, threat types and threat actors offer the names of their MISP galaxy, marking a name the galaxy does not have.
- The manual entry form has a MITRE ATT&CK picker, and its AI summary ticks the scope items it names.
- Settings for the AI-connector MISP module, with a "Test connection" button. It summarises the events of a MISP server whose new "Allow adding reports to events" switch is on (robot icon).
- The Configuration page warns when `MISP_WEBAPP_KEY` is read-only or its role lacks a permission zsazsa uses.
- The audit log under Reporting > Logs is pruned after `AUDIT_LOG_RETENTION_DAYS`, 365 by default. 0 keeps it for good, which the Logs page then says.

### Changed

- The analyser reads what changed on each source since its previous completed run, instead of yesterday's and today's events, and reads an event again only once it changed.
- The analyser also reads the manual entries that have a report.
- One AI call judges each event for the alerts and the briefing at once. It scores the article on `cti-evaluation` and reads its publication date: an alert needs an article at most three days old, a briefing story one at most a week. A story needs threat information relevant to a focus point or an active PIR or GIR, or a major development; keyword matches, recaps and round-ups no longer qualify, and the publisher of an article is not a match (Unit 42 posts matched "Palo Alto"). The verdict is reused until the focus points, the requirements, the prompt, the model or the article change.
- The alerts from focus points and from PIRs and GIRs are one option. An alert names every PIR and GIR in its grounds and is for all their stakeholders. A "Could have" PIR gives a briefing story but no alert, and a "Won't have" one is not considered. Alerts are drafted with the Build with AI prompt.
- An event gets at most one flash intel alert, whichever run made it. A story that an alert or briefing story of the last 30 days already tells, in any state, gets no second one, and one that adds facts becomes an update naming the earlier product. A new AI feature, "Compare with earlier products", does the comparison.
- The daily briefing keeps at most 15 stories (configurable), the best first, and lists the rest under "Also seen" on the draft, from where an analyst adds one back.
- A CVE named by an advisory of the last 90 days, in any state, gets no new one unless it has since gone on the CISA KEV list or its CVSS score rose by 1.0 or more.
- The title exclusions keep events out of the flash intel alerts as well as the daily briefing, but not out of the advisories.
- The analyser rejects an event only when every product declined it, with the reasons in a report on the event. A summary or relevance check that fails leaves the event open for the next run instead of stopping the run.
- One analyser run goes at a time. The dashboard shows the run that is going and holds its Start buttons, and a scheduled run that finds one going skips its hour.
- The Pipeline page lists what each run decided per event. The Pipeline activity and the audit log filter per day.
- While the analyser writes AI summaries, its job says which product it is on.
- The settings tabs share one layout, with an overview and a menu of their sections. The asset database moved to Connections, Rulezet has its own switch, `RULEZET_ENABLED`, the product types are edited as a list, and the Styling tab previews a product's PDF.
- An indicator feed's results table says how many unique values its rows hold when that is fewer.
- The answers of an RFI's triage are in an Intake card, and they and a PIR's intake checklist can be corrected on the edit form.
- The PIR and GIR distribution picker names a stakeholder's organisation instead of its UUID.
- Scope items of a PIR and GIR no longer have a note, and are stored as `category|value`.
- A detection engineering request tags its source event when it is a manual entry too.
- Webhook errors in the log or a channel test leave out the `sig` parameter of a URL.
- With SSO, working in zsazsa keeps the MISP session alive: every five minutes, zsazsa asks MISP to refresh it.
- In Background jobs, Abandoned and All remove a stalled job that no worker is on, such as a run cut off by a restart. Before, it stayed listed for four hours.
- Newer OpenAI models such as gpt-6-luna work: calls use `max_completion_tokens`, and a temperature or `reasoning_effort` a model refuses is left out.
- A local model on Ollama no longer spends its token budget reasoning and returns an empty summary: thinking is turned off with `reasoning_effort`, which Ollama's OpenAI endpoint reads, instead of `think`, which it ignores.
- zsazsa needs Python 3.11 or later. Python 3.10 reached its end of life on 1 October 2026, and Pillow 13, which fixes the vulnerabilities below, no longer installs on it.

### Fixed

- A manual entry with the same URL twice, as source and external reference or as two external references, failed to save and left a half-written event in MISP. The URL is now saved once, and the form marks the repeat while you type.
- A `cti-evaluation` score set on the data collection page left the earlier value on the event.
- A workflow state MISP refused left the event with none, and no analyser search found it again.
- A story deleted from a daily briefing came back the next day, as its source event stayed open. Saving the briefing now rejects that event.
- Saving a daily briefing rewrote every story report. Only the reports that changed are written now.
- Unreadable AI relevance answers are logged as errors, and relevance checks have a larger token budget.
- Focus point alerts read edited old events: they now go by the MISP event date. No analyser search reads future-dated events.
- The mail, MISP report and chat post of a vulnerability advisory had an "Action required" line, which advisories have no field for (#69).
- A failed MISP report request rejected the source event as empty.
- Analyser products made from manual entries lost their webapp MISP source hint, so later edits and deletion missed the source event.
- An AI summary job from data collection in which every summary failed showed as done, in green. It now fails with the reason, and one with some failures is amber.
- The scope preview of a PIR or GIR, and a PIR's Collection coverage card, counted rejected and dismissed events. The coverage card also left out the ATT&CK techniques, so it counted fewer than the preview.
- Changing a product's TLP left the old TLP tag on its MISP event, except on flash intel alerts, and threat actor profiles and indicator feeds had none. Saving a product now sets it.
- Bulk deletion checks the review state again on each event, so a product that is no longer rejected is kept.
- A stale approval form could publish a rejected briefing. Inline briefing approval also asks for confirmation when its summary is out of date, as the detail page does.
- A PIR or GIR match from another MISP server or a manual source showed "Event not found" from the scope preview or the PIR's recent matches.
- The settings pages refused site admins when `MISP_WEBAPP_KEY` was not a site admin's key (#71). The role is now asked with the user's own session.
- With single sign-on, a short MISP `Session.timeout` or `Session.autoRegenerate` could end the session while working in zsazsa.
- Changing the review state of a vulnerability advisory deleted its summary, CVSS, CWE and context tags (#69). Its mail and MISP report now have the summary, CVSS and CWE.
- An outbound proxy set in `/etc/environment` did not reach zsazsa, as the service template did not read it (#72). docker/README.md says how to give Docker the proxy.
- Saving the settings with single sign-on and a `MISP_WEBAPP_KEY` without sync permission stored the cookie name `MISP--`, after which zsazsa sent every request to MISP.
- AI summaries never tagged MITRE ATT&CK techniques, as zsazsa looked them up in the mitre-malware galaxy.
- Publishing a threat actor profile did not publish its MISP event.
- A product type removed under Settings > Products still showed on the stakeholder list and pages.
- With a MISP key that has sync permission, the analyser took every event for a closed one, as MISP left out the local tags that hold the workflow state.
- A flash intel alert or advisory whose object or report MISP refused was left as an empty event, which counted as the product of its source event.
- The MISP report of a new flash intel alert or advisory was empty until the product was saved again.
- The analyser could file an alert from an empty AI answer, such as a refusal, and send it on automated mode.
- A failure to publish or deliver an alert on automated mode was not reported. It is logged on the event now.
- One vulnerability advisory MISP refused stopped the advisory run, on every run.
- The Pipeline activity hid the manual entries and the other MISP servers' events as orphaned, and Purge orphaned deleted them.
- Deleting an alert, advisory, detection request or briefing left the `zsazsa:product` tag on its source events, which then never got another product. The tag is now removed unless another product of that type uses the event, and the analyser reads those events again on its next run, unless the product was rejected. The delete confirmations say so.
- Saving a daily briefing at TLP:AMBER+STRICT or TLP:RED set it to TLP:CLEAR, as the form only offered clear, green and amber.
- A story added to a daily briefing left the briefing's TLP as it was. It now goes up to the TLP of the story's source event, and the form says so.

### Security

- Pillow is updated to 13.0.0 and certifi to 2026.10.19, for the advisories published against Pillow 12.3.0 and certifi 2026.7.22.
- brotli is updated to 1.2.1, and brotlicffi to 1.2.1.0, for the out-of-bounds write in the Brotli decoder (GHSA-9v8h-qqgm-4m35).

### Upgrading

Check these before updating:

- zsazsa no longer runs on Python 3.10. Upgrade the Python virtual environment. The Docker installation runs its own Python 3.12.
- The first run after the update removes audit log entries older than a year. Add `AUDIT_LOG_RETENTION_DAYS = 0`, or the number of days you want, to `config/__init__.py` before updating.
- The next analyser run reads the manual entries that are still `incomplete` and have a report, and rejects one no product wants, as it does a scraper event. Set an entry to `complete` before updating to keep it out.
- `analyser_relevance.md` and `analyser_major_development.md` replace the prompts `flash_intel_relevance.md` and `daily_briefing_relevance.md`. Make your changes to the old ones again on the Prompts tab, also with Docker. On the AI tab, "Judge article relevance" uses the settings of "Check article relevance" until it is saved, and "Review daily briefing relevance" is gone. `story_similarity.md` is new, and its feature, "Compare with earlier products", starts with the default provider.
- `ANALYSER_FLASH_INTEL_REQUIREMENTS` and `POLL_WINDOW_HOURS` are gone, and saving Settings drops them. If only the alerts from PIRs and GIRs were on, switch on "Flash intel alerts" under Settings > Analyser.
- The analyser reads an additional MISP server only once its "Analyse its events" is switched on under Collection sources. The text of its events then goes to the AI features, whatever their TLP, and to a cloud provider where the AI tab sets one. Each event costs a model call, and the first runs go through the server's whole "Events from last (days)" window, so check its filters first.
- Every event read after the update costs one model call for its verdict.
- An advisory whose review state changed before this release lost its summary, CVSS, CWE and context tags. MISP keeps them as deleted attributes of its object: show the deleted attributes on the event in MISP and restore them.
- Source events of products deleted before this release keep their `zsazsa:product` tag. Remove it in MISP where it is in the way.

## 1.0.9

### Added

- zsazsa runs in Docker, with the compose files in `docker/`.
  `bash docker/setup.sh` asks how MISP, its Redis and misp-scraper run on the
  host, writes `docker/.env` to match, then builds and starts the web app, the
  analyser, the IMAP collector and optionally misp-scraper. It works with MISP
  installed normally or in misp-docker, with or without single sign-on, and
  can add the `/zsazsa` proxy to MISP's Apache or to misp-core's nginx. The
  configuration, data and prompts stay in `docker/volumes/`. See
  docker/README.md. / via @chorsley and @elhoim
- A setup wizard, under Settings, takes a site admin through what a new
  zsazsa needs: the organisation and its logo, the data collection sources
  (MISP servers, mailboxes with their newsletters, manual sources), the AI
  providers, the focus points and the notification channels with the mail
  server. It saves to the same settings as the Settings page, can be run
  again at any time, and the dashboard points to it until zsazsa has sources
  and focus points.
- The web app listens on `ZSAZSA_BIND` and `ZSAZSA_PORT` when its environment
  sets them, so binding it to `127.0.0.1` no longer means editing
  `run_webapp.py`. The service template has the line.
- Indicator health on the pipeline page counts every enabled MISP server, cached and refreshable.

### Changed

- The documentation is reorganised. The quickstart moved to
  zsazsa-project.org and covers Docker and the standard installation, the
  setup wizard and a first briefing. INSTALL.md is about installing only, and
  the configuration reference moved from INSTALL.md to the "Configuration"
  section of the README, which now opens with links to both.
- A stakeholder who owns a PIR, GIR or RFI can no longer be deleted.
- PIR triage notices go only to the PIR's owner and distribution channels.
- Updated scope and statistics pages.
- The stakeholder list can be filtered by role and product subscription.
- PIRs can be filtered by priority and GIRs by review cycle. The RFI list leaves
  closed RFIs hidden by default.
- RFIs can be filtered by priority and SLA. The product lists have the same filters and charts.
- The daily briefing list can be filtered by state and TLP.
- A PIR or GIR is saved only with at least one intelligence level.

### Fixed

- HTTPS for the web app, single sign-on's login redirect and STARTTLS for the
  mail server could be switched on from the Settings page but not off again:
  an unticked switch sent nothing, so the stored value was kept.
- The logo upload took files of any size, although the Settings page says
  2 MB, and left no entry in the audit log.
- On a MISP without the `zsazsa-flash-intel` template, the analyser filed
  every flash intel draft without its object, and the log still said the draft
  was created. The object is now built from the template, and one MISP refuses
  is logged and noted in the activity log. The `osint:source-type` tag goes on
  the source event instead of its report, which MISP answered with Invalid
  Target.
- A threat landscape report could not be created on MISP before 2.5.40,
  which refused its object with "template_uuid: Please provide a valid RFC
  4122 UUID". The template had a version 7 UUID, which only newer MISP
  accepts; it now has a version 4 one, like the other templates. #64, reported
  by @angolion
- Saving a stakeholder that MISP could not load no longer creates a duplicate.
- Saving a PIR, GIR or RFI that MISP could not load no longer creates a duplicate.
- Approving or publishing a product that is already published no longer sends it twice.
- Publishing from a product's edit form now needs an audience, as Approve does.
- The PIR filter on All products found no product: it now reads each product's link.
- Statistics showed no products for the last 7 and 30 days and 0% PIR coverage.
- Flash intel alerts without their MISP object now show their title and id.
- A source with more events than its limit had its oldest cached, not its newest.
- Source health showed no event count or last event. It
  now shows the newest cached event.
- The "Max events" of a MISP server under Collection sources was saved but not used: the cache
  always read 500 events.
- The dashboard counted pending scraper events among the newest few hundred only.
- A stakeholder role or a product audience saved under an older spelling, such as "soc", now shows
  and filters correctly.
- The statistics page counted a PIR or GIR under its first intelligence level only.

### Security

- An indicator feed could disclose the public URLs of other feeds
  (GHSA-jw7f-22fc-mmvc). Feeds now
  leave out events tagged as a zsazsa record. The token is also kept to your
  organisation in MISP, so it no longer syncs to connected instances when
  `MISP_EVENT_DISTRIBUTION` shares events wider. A publisher can give a feed a
  new token.
  / reported by @elhoim
- The data collection page could change any event on zsazsa's own MISP.
- A threat actor profile sent its indicator feeds whatever their TLP.

### Upgrading

- The `zsazsa-threat-landscape-report` template has a new UUID. Nothing needs
  doing: zsazsa finds the object by name, so existing reports keep working,
  and a report's object takes the new UUID the next time it is saved.
- The collection cache has an `indicator_stats` table, created when the web app starts.
- The collection cache's `source_status` table has a new `last_limit_reached` column, added when the
  web app starts. Until a source's next refresh, it shows no limit warning.

## 1.0.8

Hardening contributed by @elhoim, and fixes found while reviewing the last
releases.

### Upgrading

Pull, run `pip install -r requirements.txt` as in the upgrade steps, and
restart. There is nothing to migrate.

`requirements.txt` now pins every package to an exact version, generated from
`requirements.in`, which has the ranges zsazsa needs.

In the CSV export of an indicator feed, a value that starts with `=`, `+`, `-`
or `@` now has a single quote in front.

### Added

- From this release on, each release on GitHub has a CycloneDX SBOM.

### Fixed

- A long number in the title of a MISP event could stop new PIRs, GIRs, RFIs,
  feeds, threat actor profiles and threat landscape reports from being created,
  or push their numbering up for good. Such a number is now skipped.
  / via @elhoim
- With the scraper switched off but still set to the same MISP as the web app,
  source events on that MISP were not found.
- A detection engineering request whose status change MISP refused showed an
  error page. The detail page and the board now say why.
- The daily briefing pages lost the AI drafting badge once the briefing had
  been delivered.
- The Rulezet lookup passed on anything that started with `CVE-`, so one value
  could hold several IDs separated by commas and get past the limit of ten. It
  and the CVE lookup now only take whole CVE IDs.
- A summary cut off at the model's token budget is now logged as a warning.
- On Python 3.10, pulling an event from a MISP server that had stopped
  answering was reported as a failed fetch rather than as a timeout.

### Security

- A product with a TLP level the clearance check could not read, such as
  `TLP:RED`, was treated as amber and reached stakeholders cleared for amber.
  An unreadable level now counts as red. / via @elhoim
- The example configuration shipped with MISP certificate checks off.
  / via @elhoim
- A value from MISP that looked like a spreadsheet formula ran as one when the
  CSV export, or the CSV of the exported PyMISP script, was opened in Excel or
  LibreOffice. / via @elhoim
- The installer wrote `config/__init__.py`, which holds the keys, readable by
  every user on the host. / via @elhoim

## 1.0.7

Threat landscape reports follow ENISA's method, from triaged events to a PDF.
The settings pages are for MISP site admins only and hide stored keys.
Seven reported security issues are fixed, and CDN files are pinned by hash.

### Upgrading

Pull and restart, there is nothing to migrate. A few things behave differently:

- Configuration and Collection sources need `perm_site_admin` on the MISP role.
  Other users no longer see the Settings menu. Installs without single sign-on
  are unchanged.
- Saved keys and passwords show as "Configured". Leave a field empty to keep
  it, use "Remove" to clear it.
- An indicator feed tracks if it has a public URL. Existing feeds
  keep their public URL, until someone with MISP publish rights switches it off. A new
  feed starts with it on only when a publisher creates it.
- zsazsa now only reads, changes or deletes an event when it has the
  zsazsa object or tag of the record type the page is about.

### Added

- A threat landscape report has a box for nation state, cybercrime,
  hacker-for-hire and hacktivist actors.
- Threat landscape reports follow ENISA's method. A report is built from
  events picked in a filtered queue.
- A threat landscape report downloads as a PDF with an annex on its dataset,
  and techniques as an ATT&CK Navigator layer.
- A feed's public URL can be switched on or off on the feed's page, by users
  with MISP publish rights only.
- The response of an RFI can be edited on the RFI's page.
- A vulnerability advisory is built with AI from its source events, the
  way a flash intel alert is done.

### Fixed

- An install whose configuration predates the detection engineering request,
  threat landscape report, threat actor profile or indicator feed no longer
  fails on that product's pages. A missing tag setting gets the default until
  the Settings page is saved.
- A page that cannot load marked or DOMPurify shows Markdown as plain text
  instead of nothing.

### Security

- Missing authorisation on the settings pages (GHSA-v6rj-fh3w-rx8x): any MISP
  user could read every stored credential and rewrite the configuration,
  including where single sign-on reads identities from, and so act as any user.
  / reported by @elhoim
- Diamond Model images of any threat actor profile, drafts included, were
  readable without a login (GHSA-x326-2rwv-jc78). / reported by @elhoim
- Delivering an indicator feed to stakeholders did not need the MISP publish
  right (GHSA-gp95-wrp9-v67f). / reported by @elhoim
- Any MISP user could delete or change MISP events that zsazsa did not
  create, by putting their id in the URL of a zsazsa page
  (GHSA-f8wh-26f3-4478). / reported by @elhoim
- A published daily briefing or threat landscape report could still be edited,
  also by users without MISP publish rights, and a resend then delivered the
  edited version (GHSA-rqcp-gv9j-jgv6). / reported by @elhoim
- A newsletter could make the scraper fetch internal addresses, a link
  fetched for a manual collection entry could reach an internal address
  through a DNS answer that changed after it was checked, and a failed MISP
  connection test showed the response of whatever host it reached
  (GHSA-24wh-h52p-fcgg). Newsletter links now have to be public web addresses,
  a fetched link connects to the address that was checked, connection tests
  answer with a fixed message, and organisation lookups use the server's TLS
  setting, defaulting to verification when it is not configured. / reported
  by @elhoim
- One mailed newsletter could stall the IMAP collector on every run, and the
  web app when the mail was opened for review, through patterns that
  backtracked over long runs of whitespace; so could a model answer with an
  unclosed code fence (GHSA-v4mq-r4g8-g35w). Parsing now takes time linear in
  the length of the text and reads every edition as before. / reported by
  @elhoim
- The scripts and stylesheets zsazsa loads from cdnjs are pinned by hash, so
  the browser refuses a file that was changed there.

## 1.0.6

AI drafting of the daily briefing now runs as a background job, and an
indicator feed can be exported as a standalone PyMISP script. PIR and RFI
triage is easier to follow and the stakeholder pages got some care. This
release also fixes two cross-site scripting issues, so upgrading is recommended.

### Upgrading

Pull and restart, there is nothing to migrate. A few things behave differently:

- Threat actor profile mails show the Diamond Model inline instead of attaching
  `diamond-model.png`.
- The organisation filter on an additional MISP server takes organisation UUIDs
  only.
- If your MISP URL ends in a slash, save the Settings page once to drop it.

### Added

- An indicator feed can be downloaded as a standalone PyMISP script.
- The stakeholder form has ready-made engagement strategies, products sorted
  with their icons, and Internal as the default type. On the matrix, hovering a
  name highlights that stakeholder.
- Organisations link to their page in MISP.
- Board cards for new PIRs and RFIs have a Triage button that opens the triage
  pane. An acknowledged or deferred PIR shows that on its button and in the pane.

### Fixed

- Briefing stories the model returned as a numbered list looked different from
  the others and lost their threat actor type.
- CVE IDs are checked before they go into the CIRCL lookup.
- Threat actor profiles sent by mail or Mattermost now include the full PDF.
- A briefing published while the AI was still drafting it now sends its
  notifications.
- The AI no longer leaves a profile's confidence blank while claiming to have
  filled it in.
- Markdown is no longer shown unsanitised when DOMPurify fails to load.
- Drafting a profile with AI keeps actors typed in while the MISP galaxy was
  unavailable.
- Links into MISP no longer get a double slash when the URL ends in one.

### Security

- Stored and DOM-based XSS (GHSA-2hmh-2qrq-872r): script in a MISP event
  title, an organisation name or a source or stakeholder name could run in the
  browser. / reported by @elhoim
- Stored and DOM-based XSS (GHSA-4rw2-wpj5-m23p): script in names and dates
  shown in confirmation dialogs, in the daily briefing editor and in MISP tags
  on the collection page could run in the browser. / reported by @elhoim

## 1.0.5

Newsletters from a mailbox were read as if they had been pasted out of a mail
client. The ETDA parser takes an edition in any of the shapes it arrives in now,
and a mail it finds nothing in says so. The misp-scraper has also become
optional: an installation that collects from other MISP servers can run without
one.

New intelligence product: **detection engineering request**. / via @ecrou-exact

Rulezet, the community detection-rule repository, is now part of the daily
threat briefing, the flash intel alert, the vulnerability advisory, the threat
actor profile and the detection engineering request. Rules are found by CVE or
by MITRE ATT&CK technique. / via @ecrou-exact

### Upgrading

Pull and restart. Nothing to migrate, and an installation with a scraper keeps
collecting exactly as it did. Two things do need attention first, both below:
the publish permission and the new product tag.

Approving, publishing, resending and switching a stakeholder to automated
delivery now need the MISP publish permission (`perm_publish`) on the analyst's
role. With single sign-on configured, a request zsazsa cannot tie to a MISP user
is refused rather than let through. Check that the analysts who sign off on
products have a **role with publish rights** before upgrading.

`TAG_DETECTION_ENG` is new and has no fallback in the code, so the detection
engineering request list fails until the key exists. Saving the configuration
once from Settings is enough to write it. To do it by hand instead, add this to
`config/__init__.py`:

    TAG_DETECTION_ENG = 'zsazsa:ctiproduct="detection-eng-request"'

`RULEZET_URL` is new and optional. Left empty, the Rulezet buttons are disabled
and a detection engineering request cannot be marked Active, since its rule
cannot be validated.

Newsletters waiting for review are read again from the mail kept with them, so
they list their articles on the next visit. Ones already sent to the scraper
keep the names and tags they got. Deleting their event in MISP changes nothing.

WeasyPrint must now be 70 or newer, which `pip install -r requirements.txt`
takes care of. Versions below it carry CVE-2026-55073, a server-side request
forgery in the renderer, and every product PDF goes through that renderer.

The flash intel alert object gained a `detection-rules` attribute, so its
template is at version 3. Nothing needs doing: the template is read from
zsazsa's own copy rather than from MISP, and an alert saved before this reads
back with no rules and gains them the next time it is edited.

To run without a scraper, turn **Enabled** off on its card under Collection
sources, or clear its URL and API key, and save. It leaves the Data collection
page, the requirement source lists and the dashboard, and its cached events go
on the next refresh. Nothing is removed from MISP, so switching it back on
restores it. A PIR or GIR naming `misp-scraper` loses that reference the next
time it is saved, as one naming a MISP server you disable already does.

Daily briefing stories now record which MISP server they came from. Ones saved
before this have none recorded and count as scraper events, which is what they
were.

### Fixed

- A threat actor profile went out to stakeholders without its
  recommendations, so any Rulezet rule attached to one never reached them.

- A flash intel alert was the only product whose notification carried no link
  back to it. Mattermost readers had the MISP event to fall back on, readers on
  mail had nothing, which matters now that an alert can carry detection rules.
  The alert stored on the event is unchanged.

- Events from a second MISP server could not be added to a daily briefing while
  the misp-scraper was unset or unreachable: its connection was built first and
  unguarded, so it took every other source down with it. The flash intel,
  advisory and landscape wizards were affected the same way.
  ([#29](https://github.com/zsazsa-project/zsazsa/issues/29))
- A daily briefing marked every story's source event on the scraper whatever
  server it came from, so events collected elsewhere were never marked.
- The PIR and GIR scope preview matched scraper events only, so it came back
  empty for an installation collecting from other MISP servers.
- Queuing an event for a threat landscape report, or flagging one for follow-up,
  used the scraper connection for manual entries, which live on the webapp MISP.
- An event on the webapp store, a manual entry among them, was never marked when
  used as a product source, so it could be drafted into a second product with
  nothing to show it had been covered.
- Events selected for a briefing that could not be read were dropped without a
  word. The count and the reason are shown now.
- The data collection page counted events that a filter had since hidden as
  still selected, so the badge could read "2 selected" with one row ticked, and
  a product built from the selection quietly included events that were not on
  screen. Selected now means ticked and visible; a tick on a hidden row comes
  back when the filter is cleared rather than being lost.
- A forwarded newsletter without a plain text part gave no articles at all. The
  review page said "0 of 0" while the mail itself was fine.
- Articles from the mailing list layout all landed in "Uncategorised", titled
  with their bullet or with the section name above them.
- A mail with no readable text was marked as collected and dropped. It is kept
  for review instead.
- Reading a mail marked it as read, even mail that was not for any source.
- A processed keyword the server refuses now goes to the log. Without it the
  same mail comes back on every run.
- An indicator feed with tag filters crashed. The AND/NOT query called PyMISP's
  build_complex_query on the class instead of on a connection.
- Pulling an event from a MISP server that had stopped answering held the page
  for as long as that server took, rather than the ten seconds the timeout
  promises. The thread pool was waiting for the stalled call on its way out.
- Single sign-on set up against the wrong Redis database was reported as
  "nothing is writing PHP sessions to this Redis". PHP takes the session database from
  `session.save_path` and MISP's installers leave that at 0, while MISP's own
  `redis_database` is 13 and easy to copy across. **Test single sign-on** now
  looks in the other databases of the same Redis and, when it finds the
  sessions there, names that database and the setting to change. The log says
  the same.

### Added

- The daily threat briefing, flash intel alert, vulnerability advisory,
  threat actor profile and detection engineering request show a view button
  beside each Rulezet link, which opens the rule in the viewer. Only its
  name and link are stored.
- The flash intel alert has a detection rules field, with the same Search
  Rulezet button as the other products.
- Detection engineering request, a product for asking the detection engineering
  team for a new detection on a technique, actor or campaign. It is reviewed
  and approved like the other products, and then follows its own engineering
  status (Pending, In Dev, In Test, Active, Retired) on a board of its own. A
  request is only Active with a draft rule that passes Rulezet's validator, and
  the stakeholders hear about it the first time it gets there.
- Rulezet lookup. The vulnerability advisory, threat actor profile and daily
  briefing forms search a Rulezet instance for public detection rules by CVE ID
  or MITRE ATT&CK technique, show them with syntax highlighting, and add the
  ones picked to the detection rules of the product.
- A detection rules field on the daily briefing, shown on its page, in the
  e-mail and in the PDF.
- The misp-scraper is optional, with the same **Enabled** switch the other MISP
  servers have, so it can be turned off without losing its credentials. Without
  one, zsazsa runs on the other MISP servers and the manual sources alone.
  Newsletters still work, only pushing their article URLs needs a scraper.
- The review queue marks a newsletter with no articles in it, and the review
  page says so instead of showing an empty form.
- Newsletter e-mails as test fixtures, read both as they arrived and with their
  plain text part taken out.

### Changed

- A published flash intel alert or vulnerability advisory can no longer be
  edited by posting to its edit page. Only the button was hidden, and a resend
  then delivered the changed product under the original approval.

### Internal

- Linting moved from pyflakes to ruff, with the rule selection written out in
  `ruff.toml` so a local run reports the same as CI.
- Tests that every setting in `config/__init__.py.example` is explained in
  INSTALL.md, and that a CTI product with its own page is registered everywhere
  it has to be.
- Tests for the Rulezet lookup and its API routes, the detection engineering
  request object, status workflow and notifications, and the publish permission
  on every route that approves or sends a product.

## 1.0.4

An indicator feed asking MISP for two tags at once came back empty while
thousands of indicators matched. Along with that, several things around the
query that were wrong or unclear, and a count that said only "count failed".

### Upgrading

Pull and restart. Nothing to migrate and no setting to change. The MISP webapp store is  now also included in feeds, a cached feed shows after its next refresh.

### Fixed

- A feed with two or more included tags returned nothing while plenty matched.
  The query now uses PyMISP's `build_complex_query`.
- A feed that excludes the warninglist handed back fewer indicators than its
  limit asked for: MISP applies the limit and then drops the warninglisted
  values.
- The indicator count said "count failed" and nothing else. It now says which
  server failed and how, for example "MISP-Intern did not answer within 30s". A
  failed search says the same instead of "no MISP server answered".
- An organisation UUID pasted into the query is shown as the organisation it
  names.
- A MISP server configured without an API key was left out of the indicator
  feed's server list rather than shown as unusable, so enabling it looked like
  it had done nothing. It is listed now, greyed out and marked "No API key".

### Added

- zsazsa's own MISP is one of the servers an indicator feed can be built from.

### Changed

- An indicator that sits on more than one server is reported once, by the first
  server in the list that carries it.
- The tags and organisations pickers say what they mean: every tag on the plus
  row has to be there and none of the minus row, while organisations are any of
  them, which is the opposite reading of two controls that look identical.
- The results table is a little smaller, and to_ids sits next to the type rather
  than at the far end.

### Internal

- The indicator query is built from PyMISP arguments throughout, with no MISP
  REST parameter names mixed in.

## 1.0.3

PyMISP 2.5.34.2 stopped parsing the galaxy clusters a MISP server sends, which
left the MISP scraper collecting nothing and the galaxy pick-lists empty. zsazsa
works on that release now, and on the earlier ones as it did before.

### Upgrading

Pull and restart. Nothing to migrate and no setting to change. PyMISP is not
held below 2.5.34.2, so `pip install -r requirements.txt` moves you to it if you
are not there yet.

### Fixed

- PyMISP 2.5.34.2 refuses to parse a galaxy cluster that MISP flags as
  `default`, which is every cluster from its own galaxy library, because the
  server sends it carrying a distribution. The rule is meant for a cluster you
  build to send, but the same code parses what comes back, and a missing comma
  had kept it from ever firing until that release (MISP/PyMISP#1459). Nothing
  carrying a galaxy could be read: the MISP scraper source ended every refresh
  at zero events with "The field 'distribution' cannot be set on a default
  galaxy cluster" in the log, and the threat actor, sector, geography and ATT&CK
  pick-lists came up empty on every form. zsazsa drops those two fields before
  PyMISP sees them, and only on a release that refuses them, so an older PyMISP
  and a fixed one to come are both left alone. Reported in issue #22.

### Internal

- `core/pymisp_compat.py` decides what to do by asking the installed PyMISP to
  parse a cluster in the shape a server sends, rather than by comparing version
  numbers, so it stops patching of its own accord once PyMISP accepts them
  again. Tested against 2.5.8, 2.5.17.3, 2.5.32, 2.5.34.1 and 2.5.34.2.

## 1.0.2

A security fix, a set of smaller ones, and the indicator feed reworked into a
product with its own list and page. Upgrade for the first item: text that comes
in from articles, newsletters and the model was put in the page as HTML.

### Upgrading

Pull and restart. Nothing to migrate and no setting to change. A cached feed
writes its files under `data/feed_cache`, which zsazsa creates itself.

### Fixed

- Text from an article, a newsletter or the model was put in the page as HTML,
  so a `<script>` or an `onerror` in a summary, a write-up or a briefing story
  ran in the browser of the analyst who opened the page. It is shown as text
  now. Markdown keeps working: bold, links, code, lists, tables and line breaks.
- A download link of an indicator feed with an extension that does not exist
  returned the CSV anyway, instead of saying the page is not there.
- The public URL of a feed built its query in a slightly different way than the
  feed page, so the two could show different indicators. Both start from the
  same defaults now.
- When MISP could not be reached, the manual collection sources disappeared from
  the source list without a line in the log, as if somebody had deleted them.
- A threat actor profile embedded only as many indicators of a linked feed as
  the feed itself lists. A feed of 100 while the query matched 500 handed the
  stakeholder 100 indicators as if that were all of them. The product now says
  when a feed reached its limit, and says so as well when a feed could not be
  read at all rather than printing it as a feed with nothing in it.
- Deleting an indicator feed that a threat actor profile links to said nothing,
  while the profile loses it quietly. The confirmation now names the profiles.
- The products page counted the event reports of every product. An indicator
  feed keeps a query and no report, so the column said 0 for each of them and
  finding that out cost a MISP call per feed. The column is left out there.
- An indicator search where no MISP server answered looked like a query that
  matches nothing: the page said no indicators match, and a cached feed wrote
  that empty answer to disk and kept serving it. zsazsa now says the search
  failed, and a cached feed hands out the copy it already has instead of an
  empty answer, which whatever pulls the URL cannot tell apart from a feed that
  was emptied on purpose.

### Added

- `truncate=off` on the download links and on the public URL of a feed. The
  limit of the query sizes the result table and the exports followed it, so a
  feed with limit 100 handed out 100 indicators while the query matched far
  more. With `truncate=off` you get everything that matches, up to 10000.
- Two more formats for a feed. "Type + value" is the value list with
  the type in front, separated by a tab because values do carry commas. "JSON"
  is one document with the feed, its TLP, the moment the query ran and every
  indicator with its event, server and tags. Both are download buttons and
  `format=tsv` / `format=json` on the feed URL. The value list and the CSV do
  not change.
- Caching for a feed, off by default: switch it on when you save and pick
  hourly, daily or weekly. The first request writes all four formats under
  `data/feed_cache` and the next ones read those, which takes a pull from over a
  second to a millisecond. The schedule follows the moment you saved, so feeds
  do not all come due at once, and the analyser run re-runs the ones that are
  due. Saving drops the cache, a query that failed is never cached, and the
  results table on the page keeps querying MISP. A refresh that does not work
  leaves the feed serving what it has and says so, on the feed page and in the
  Caching column of the list, and every refresh the analyser does is in the log
  under `/logs`. Files of feeds that no longer exist are dropped there too.
- The indicator feed is a product list and a product page now, like the
  briefings and the flash alerts. The list is one row per feed with its actions;
  the page holds the product fields, the recipients, the threat actor profiles
  that embed the feed, the PyMISP query, the query in one line with the builder
  folded behind it, and the indicators. **New feed**, at
  `/products/indicator-feed/new`, opens that same page with every field empty,
  so building a feed and editing one are one form and not two. **Run search**
  replaces only the list of indicators, without reloading the page. A link kept
  from the old query page still opens the builder with its filters.

### Internal

- `requirements.txt` names `werkzeug` and `markupsafe`, which the code imports
  itself and until now only got because Flask brings them along.
  `flask-sqlalchemy` is removed, nothing in zsazsa imports it.
- Tests for the feed downloads and the public URL, the cache schedule, the two
  feed pages and the HTML escaping in the Markdown fields.

## 1.0.1

A set of fixes for the product pages, for the way records get their id, and for
MISP errors that zsazsa did not show. There is no migration to run.

### Upgrading

Pull and restart, that is all. The database gets a `sequence_counter` table on
the first start. The first time you save the Configuration page, six
`JOB_REDIS_*` settings are written to `config/__init__.py`. They hold the values
zsazsa was already using, so nothing changes for the background jobs.

One thing to know: record ids can have gaps now. A number for a PIR, GIR, RFI,
indicator feed, threat actor profile or landscape report is taken the moment it
is handed out, also when the MISP write after it fails. So you can see PIR-018
followed by PIR-020. In return, the same id is never given to two records.

### Fixed

- The Products page could not filter on product type. The dropdown used the name
  you see ("Flash intel alert") and the events carry the tag value
  ("flash-intel"), so every count showed 0 and picking a type gave an empty
  page. The two are now translated in both directions. Indicator feeds and
  threat actor profiles also get a link to their own page instead of to MISP.
- Two records created at the same moment could get the same id. The id came from
  a scan of the MISP event titles, so deleting a record gave its number back to
  the next one, and an id already sent to a stakeholder could come back on
  something else. Ids now come from a counter in the local database. The scan is
  still there, but only to set the starting point.
- Deleting a PIR, GIR, RFI, indicator feed, briefing, advisory, flash alert,
  landscape report or threat actor profile said "deleted" even when MISP refused
  it. The same for attributes and reports written during a create. The error
  from MISP now reaches the page. Deleting something that is already gone stays
  a success: that is the state you asked for.
- Lists stopped at the MISP page limit. With more than 200 stakeholders, PIRs or
  advisories you saw only the first page, and the id scan could start again from
  a number that was already used. All pages are read now.
- Fetching a URL in a manual entry gave a server error instead of a message when
  the address had an impossible port number, for example `:99999`.
- A newsletter with the old `TLP:WHITE` was stored as `white`. That is not a TLP
  level zsazsa knows, so the badge and the PDF stayed without colour. It is read
  as `TLP:CLEAR` now.
- The text export of an indicator feed repeated a value when it was found on
  more than one attribute, event or server. Each value is listed once now, in
  the order it was seen first. The CSV export does not change: it keeps one line
  per attribute, with the event and the server on it.
- The number of indicators above the result table did not apply the tag filters
  that the table itself applies, so the count and the table said something
  different as soon as you filtered on a tag.
- Saving the Configuration page put the Redis settings of the background jobs
  back to their default. Job state went to another Redis than before, without
  telling you.
- One unreadable row in the pipeline run log broke the whole pipeline page.
- Several requests at the same time each refreshed the PIR and GIR cache used
  for matching, and a save could still be lost when a refresh was busy.

### Changed

- The indicator count only asks MISP for the event context when you filter on a
  tag. That is the only case where it is needed.
- The distribution for new events takes the four levels the System tab offers.
  Another value in a hand-edited config falls back to "Your organisation only".

### Added

- `JOB_REDIS_*` in `config/__init__.py.example`, with the values zsazsa already
  used.
- Tests for the id allocation and the paging, for MISP errors that must not get
  lost, for the indicator count and export, for the product type mapping and for
  the URL check.

### Documentation

- INSTALL lists the system libraries WeasyPrint needs. `pip install -r
  requirements.txt` does not install them, and without them the PDF export only
  fails the first time somebody exports a product.
- INSTALL says which Redis settings you edit on the Settings page and which one
  you set in `config/__init__.py` itself.
- `docs/install.sh` checks `venv` and `ensurepip` before it creates the virtual
  environment and names the package to install. After the install it warns when
  WeasyPrint cannot be imported.
- The README explains what you get in the two export formats of an indicator
  feed.

### Internal

- The SSRF check for the URL fetch moved to `core/net_safety.py`. It is not used
  for MISP, Flowintel and the notification webhooks: an admin configures those
  and they are normally on an internal address.
- Reading a MISP attribute search, applying the tag filters locally and deleting
  an attribute that can already be gone are written once now, and used by the
  search, the export and the count.
- The indicator CSV was written twice, once for the downloads and once for the
  profile embed. There is one writer now. The default limit of 100 is one constant now.

## 1.0.0

First release labelled as stable. It carries three fixes for data that was being
lost silently, so read the upgrade note before installing it.

### Upgrading

After pulling and restarting, open **Configuration > System** and run
**Align requirement scope and scope items**. It is a dry-run first and safe to
run twice. Before this release a technology, vendor, incident or campaign was
written to only one of the two places a requirement keeps its scope, so it was
either invisible on the detail page or matched nothing; the migration fills in
whichever side is missing.

If any of your RFIs show no `RFI-xxx` id, also run **Restore lost RFI ids**.
Saving feedback on an RFI used to take the id off it and out of the event title,
but MISP keeps the attribute it soft-deleted, so the id can be read back and put
in place.

One thing cannot be repaired. A PIR whose status was changed has lost its scope
items; **Align requirement scope and scope items** rebuilds them from the
requirement's scope lists, but any notes typed against them are gone.

### Fixed

- Saving feedback on an RFI deleted its id, both the attribute and the id in the
  MISP event title, which also freed that number for the next RFI to reuse. The
  store now carries the id forward even when a caller forgets to send it.
- Changing a PIR's status deleted every scope item on it. The store now replaces
  scope items only when the caller sends them, so a status change or a Kanban
  move leaves them alone.
- Editing a PIR deleted the scope items the form has no field for, along with
  the notes typed against the ones it kept.
- Generating an AI summary from the data collection page applied no scope tags.
  It read the summary with a parser written for an older layout and silently
  found nothing; it now uses the same reader as the analyser and applies the
  same sector, geography, ATT&CK and threat actor tags.
- ATT&CK techniques in a requirement's scope matched no events, although the
  documentation listed them as a scope element.
- The IT-ISAC newsletter importer published the newsletter's own link instead of
  the article's when an edition carried one above the first article, and folded
  two articles into one when an edition arrived without a rule between them.
- The review screen showed an "Important" badge on newsletters that grade
  nothing, and claimed critical and urgent were pre-selected when nothing was.
- A PIR notification printed its consequences as a raw Python list.
- Creating or editing a threat actor profile answered with a stack trace when
  MISP was unreachable, rather than the form and a warning.
- Four tests for the single sign-on check had been failing since the SSO fix
  landed; they connected to whatever Redis the developer had configured and
  reported that failure instead of the case under test.

### Changed

- A scope item is now the same thing wherever it is typed. All eight categories
  the detail page offers are written to both the requirement and its scope
  items, so each one shows on the page, is matched against events and reaches
  the notification. This changes matching results on existing data: requirements
  will flag events they did not flag before.
- The scope preview searches every scope dimension instead of four.
- Technology, vendor, incident and campaign are shown on the GIR detail page.
- The daily briefing seeds at most eight stories from one selection, as before,
  but now says so instead of silently dropping the rest.
- Downloaded indicator feed filenames are derived safely from the feed name.
- Failures that were swallowed silently are now logged: a briefing that will not
  save, a scope tag lost on a manual entry, an unreachable MISP behind an empty
  newsletter review queue.

### Added

- `scripts/align_requirement_scope_focus_points.py` and
  `scripts/restore_rfi_ids.py`, both listed under Configuration > System.
- `pillow` as a declared dependency. The Diamond Model renderer imports it
  directly and until now only received it through weasyprint.
- Continuous integration running the test suite on every push.

### Documentation

- INSTALL says which server zsazsa runs on and why it has to stay one process,
  that its listener is reachable on every interface unless you close the port,
  and that an upgrade may need a migration.
- The README no longer claims manual collection entries carry the scraper marker
  tag; they never did.

### Internal

- `datetime.utcnow()`, deprecated in Python 3.12, is gone. Every timestamp keeps
  the exact text it had.
- Dependencies carry the versions this release was tested against.
- The newsletter importer checks that the newsletter it is asked to archive is
  one it can parse.
