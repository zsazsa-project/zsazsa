# zsazsa CTI

<p align="center">
  <a href="https://zsazsa-project.org/documentation.html"><img alt="Quickstart" src="https://img.shields.io/badge/Quickstart-0066cc?style=for-the-badge&logo=rocket&logoColor=white"></a>
  <a href="INSTALL.md"><img alt="Installation" src="https://img.shields.io/badge/Installation-0052a3?style=for-the-badge&logo=gnubash&logoColor=white"></a>
  <a href="docker/README.md"><img alt="Docker" src="https://img.shields.io/badge/Docker-0052a3?style=for-the-badge&logo=docker&logoColor=white"></a>
  <a href="#configuration"><img alt="Configuration" src="https://img.shields.io/badge/Configuration-0052a3?style=for-the-badge&logo=files&logoColor=white"></a>
  <a href="API.md"><img alt="API" src="https://img.shields.io/badge/API-0052a3?style=for-the-badge&logo=swagger&logoColor=white"></a>
  <a href="CHANGELOG.md"><img alt="Changelog" src="https://img.shields.io/badge/Changelog-6c757d?style=for-the-badge&logo=git&logoColor=white"></a>
  <a href="https://zsazsa-project.org"><img alt="Website" src="https://img.shields.io/badge/Website-6c757d?style=for-the-badge&logo=googlechrome&logoColor=white"></a>
</p>

zsazsa is a **CTI program** management and production platform built around [MISP](https://www.misp-project.org/). It links collection, triage, analyst workflows, requirement management, publishing and stakeholder delivery in one place, for teams that want to run threat intelligence as an operational capability rather than as loose documents and disconnected scripts.

To set zsazsa up, follow the [quickstart](https://zsazsa-project.org/documentation.html): install it with Docker or next to MISP, configure it with the setup wizard, and publish a first briefing. [INSTALL.md](INSTALL.md) has the installation in full. If you are upgrading, read [CHANGELOG.md](CHANGELOG.md) first.

This README has two parts. The first describes what zsazsa does and how analysts work with it. The second, the [reference](#reference), has the details.

**Using zsazsa:** [Intelligence flow](#intelligence-flow) · [Intelligence products](#intelligence-products) · [Reviewing and publishing](#reviewing-and-publishing) · [Distribution](#notification-and-distribution-flow) · [What the analyser does](#what-the-analyser-does) · [Newsletters](#importing-newsletters-and-mailboxes)

**Reference:** [The analyser in detail](#the-analyser-in-detail) · [Indicator feed URLs and caching](#indicator-feed-urls-and-caching) · [Newsletter import in detail](#newsletter-import-in-detail) · [MCP server](#mcp-server) · [Configuration](#configuration) · [MISP model](#misp-model-and-tagging-approach)

zsazsa is developed with the support of AI.

## Overview

![zsazsa CTI Overview](docs/zsazsa-overview.png)

## Intelligence flow

zsazsa follows the daily CTI workflow, from collection through triage and analysis to publishing and feedback. The main areas are:

- **Dashboard**: active PIRs and GIRs, stakeholders, analyser status and products waiting for review.
- **Stakeholders**: who receives your output, with role, organisation, TLP, product subscriptions and notification channels.
- **Requirements (PIR and GIR)**: the intelligence questions that drive collection, with their scope, ownership and distribution.
- **RFIs**: one-off requests from intake to closure, with an SLA, an owner and a linked PIR or GIR.
- **Data collection**: the cached view of every source, where you triage events, enrich them, summarise them with AI and start a product.
- **The analyser**: reads what you collected and drafts the daily threat briefing, flash intel alerts and vulnerability advisories for an analyst to review.
- **Products**: flash intel alerts, vulnerability advisories, daily threat briefings, threat landscape reports, indicator feeds, threat actor profiles, campaign profiles and detection engineering requests.
- **Statistics**: pipeline and program metrics, scope coverage, and a CTI-CMM maturity panel.
- **Background jobs** and the **Pipeline** page: what is running, and afterwards what became of each event.

![zsazsa CTI Intelligence Flow](docs/zsazsa-intelligence-flow.png)

### Audit trail in MISP

zsazsa keeps its data in MISP as events, objects, attributes and event reports, so teams can review the raw records directly in MISP. The MISP **event history** is an audit trail of every change to a product, stakeholder or requirement.

### Dashboard

The dashboard gives an **operational overview**: pipeline state, active requirements, stakeholders and recent analyser results. **Products to review** shows, per product type, how many wait for a review or are drafts.

![docs/1-dashboard.png](docs/1-dashboard.png)

### Stakeholders

A stakeholder is linked to an organisation and has an internal or external role, contact details, a TLP clearance, product subscriptions and delivery preferences. Stakeholders own PIRs and GIRs or are in their distribution, and the list can be exported as Markdown. Other tools can manage and export them through the [API](API.md#stakeholders). A stakeholder's page puts the scope items of those PIRs and GIRs beside the focus points, each a link to its line in the scope and focus points statistics.

![docs/2-stakeholders.png](docs/2-stakeholders.png)

On the **stakeholder matrix** you record each stakeholder's power over your CTI program and their interest in its output.

![docs/2-stakeholder-matrix.png](docs/2-stakeholder-matrix.png)

### Requirements

#### PIR

A PIR holds the intelligence question, the decision it supports, its intelligence level, priority and sub-questions. Give it scope items, such as a geography, sector, threat actor, technique, vendor and product, or a campaign, and data collection **highlights the events that match**.

![docs/3-pir.png](docs/3-pir.png)

**Triage** acknowledges, approves, defers, rejects or merges a submitted PIR.

![docs/3a-pirtriage.png](docs/3a-pirtriage.png)

The PIR detail page combines scope, sub-questions, ownership, distribution and collection mapping.

![docs/3b-pir-detail.png](docs/3b-pir-detail.png)

#### GIR

A GIR records intelligence needs over longer cycles, with a review cadence, scope and expected outputs. A PIR can be linked to the GIRs it falls under.

![docs/4-gir.png](docs/4-gir.png)

#### RFI

An RFI goes from intake to closure with a priority, SLA, owner, linked requirement and response tracking. Its detail page holds notes, attachments and the requester's feedback.

![docs/5-rfi.png](docs/5-rfi.png)

### Data collection

Data collection is the **central place for the daily work**: a cached view of every source you set up, the MISP scraper, other MISP servers, and the manual and newsletter sources, with filters for source, tags and context.

![docs/6-datacollection.png](docs/6-datacollection.png)

**CTI evaluation** scores an event's relevance and confidence during triage. The bullseye next to an event's scope buttons sets its relevance to high in one click, and a second click takes it off again.

![docs/6-ctievaluation.png](docs/6-ctievaluation.png)

An event you do not want to see again is **set aside**. On your own MISP it is rejected (`workflow:state="rejected"`); an event from another MISP server is dismissed with the local tag `zsazsa:event="dismiss"`.

An analyst can **enrich an event** with scope from the [MISP galaxies](https://misp-galaxy.org/): geography, sector, threat actor and techniques.

![docs/6-addscope.png](docs/6-addscope.png)

An **indicator in a report** can be looked up where it is, on the data collection's MISP servers or, for a CVE, at Vulnerability-Lookup. IP addresses, hashes and CVEs are underlined, and domains and URLs when written defanged (`evil[.]com`, `hxxps://`). The answer opens under the paragraph. On an event's page it can be added to that event as a report, for your organisation only. In the preview of a product's Markdown field it can be put into the text, with only the events the product's TLP allows.

When something relevant did not come in through a source, an analyst adds the article by hand. Its AI summary ticks the scope items it names.

![docs/6-manualentry.png](docs/6-manualentry.png)

Articles can also come from a security newsletter, pasted in or read from a mailbox (see [Importing newsletters](#importing-newsletters-and-mailboxes)).

An article can be **extracted into a MISP event** with "Create a MISP event" under Create product, on its page or after selecting it on the list. The AI reads it along the Diamond Model (adversary, capability, infrastructure and victim), each value with the paragraph it was read from, and zsazsa keeps only what that paragraph says. A name becomes a galaxy tag when a MISP galaxy has it, an indicator only when zsazsa found it in the article itself, and the site's own page, such as its "Top Stories" list, is left out. The result is a draft event on zsazsa's own MISP that extends the article's event. In the review you tick what goes in, set to_ids where an indicator should be used for detection, and put back what was left out by mistake. An indicator marked observed or reported starts with to_ids on, and a checkbox per type under Capability sets it for all items of that type in the activity. The editor then changes the event as you would in MISP. **Push to MISP** sends it to zsazsa's own MISP, the scraper's, or another server where "Allow pushing extracted events" is on, as far as its TLP allows. Publishing it there needs the MISP publish permission. Without it, the event is pushed unpublished.

A **threat report**, a long report such as a vendor's yearly one, is imported under "Threat report": upload the PDF or give its address, pick the manual source its stories go under, and name the provider who published it. Not to be confused with the threat landscape reports zsazsa writes, which its stories feed. zsazsa reads the PDF without its running headers and footers, and drafts the stories it tells from its outline, or from its headings when it has none. The PDF is kept with the import, and the same file imported again opens that import; the form says so as soon as the file is picked, and a threat report from the same provider with the same title or file name is flagged as one that may be imported twice. A scanned threat report, without text, cannot be read. **Imported threat reports**, also linked from the threat landscape page, lists them all; deleting one there removes its PDF and its review, and leaves the stories already made from it, whose "From threat report" link then opens a page saying it was deleted.

When asked, the AI then names and classifies the stories, by the kinds set under Settings > Products (assessment, incident, finding, outlook and context to start with) or as left out, and reads the context of each: a summary, the period, the threat type, sectors, geography, actors and techniques from the MISP galaxies, and what it says of the affected assets, impact, motivation and mitigation. Every value points at the paragraph it was read from, and a value from no paragraph of the story, or from none of the galaxies, is dropped. "Continue with AI" on the threat report's page goes on where the AI stopped, and says how many calls are left. The import, the AI and the making of the stories are listed with the other runs on the Pipeline page.

In **Review the stories**, the threat report is shown paragraph by paragraph with a bar where each story starts: move a bar a paragraph up or down, merge a story into the one before, split one at any paragraph, leave a story out, and correct its context. A paragraph that does not belong in its story, such as a sales pitch or a list of references, is left out of it too: it is then in neither the story's event nor what the AI reads. The text itself stays the threat report's own words. **Make and queue** makes each story a manual entry linked to its threat report, with the local tag `zsazsa:report="<uuid>"`, and puts it in the threat landscape queue. The analyser leaves these stories alone, as their news is months old; an analyst can still use one in a briefing or an alert from Data collection. In the threat landscape queue they are sources: those from one threat report are listed together and count as one in the drafted trends, and the stories of a kind Settings leaves unticked, outlook and context to start with, are left out of "select all".

![docs/6-importnewsletter-auto-review.png](docs/6-importnewsletter-auto-review.png)

### Intelligence products

From the same view, analysts **create a product** from selected source events.

The longer text fields of a product, and of a manual entry, are Markdown, with **Write**, **Preview** and **Side by side**, and Ctrl+B and Ctrl+I (Cmd on a Mac) for bold and italic.

**Add to threat landscape queue** tags the selected events with `zsazsa:product="threat-landscape-report"` and sets their workflow state to ongoing, leaving complete events complete. The table reloads with the updated tags and a confirmation showing how many events were queued. Any events that could not be queued are reported too.

On the threat landscape page, the events in the queue are the sources of the threat landscape reports. **Add to threat landscape** adds the selected sources to a threat landscape report that is not yet approved. A source stays in the queue after that, marked with the reports that hold it, so it can go into another report too. Select all leaves those sources unticked.

The trash button of a source, or the one next to the count of selected sources, removes sources from the queue without deleting their MISP events, and without loading the page again. They remain in Data collection. A removed source loses the queue tag. An ongoing one returns to incomplete only if it has no other `zsazsa:product` tag and no report holds it; complete ones stay complete.

![docs/6-createproduct.png](docs/6-createproduct.png)

#### Daily threat briefing

The **daily threat briefing** collects the day's stories, one per source event, with a summary of the day.

![docs/6-dailythreatbriefing.png](docs/6-dailythreatbriefing.png)

#### Vulnerability advisory

A **vulnerability advisory** describes a CVE for the teams that have to patch, with evidence and indicators from the source events.

![docs/6-vulnadv.png](docs/6-vulnadv.png)

#### Flash intel alert

A **flash intel alert** is a short warning about one event that needs attention within the day.

![docs/6-flashintel.png](docs/6-flashintel.png)

On a new alert, choose **Start from a template**, then **Apply template**. Try **Credential leak**.
It fills only empty fields you have not edited, even if you have cleared a field. You can edit the
result before saving. Applying a template can raise the TLP, never lower it. No AI is involved.

With or without a template, a new alert cannot be less restrictive than its source events. The
server checks them again when you save or submit. If it cannot retrieve one, check the event URL
and server and try again.

##### Adding a starter template

Copy [credential-leak.md](zsazsatemplates/flash_intel/credential-leak.md) to another `.md` file in
`zsazsatemplates/flash_intel/` (in [Docker](docker/README.md#where-your-files-are),
`docker/volumes/templates/flash_intel/`). Use UTF-8, at most 64 KiB, and a single `# Name` for the
picker. Include one or more of these sections, each once, with its text on the lines below:

| Heading | Content |
|---|---|
| `## Summary`, `## Intelligence gaps` | Markdown |
| `## Action required` | One line |
| `## Immediate actions`, `## Near-term actions` | One action per line, without bullets |
| `## TLP` | clear, green, amber, amber+strict or red |

Use `[[title]]` in the text to insert the current alert title. If the title is empty, the field
is skipped until you enter one and apply again. This is a plain text substitution, not Jinja.
The next new alert picks up file changes. Malformed files are skipped and logged. Templates are
available to everyone who creates alerts on this installation, so keep private details out of them.

#### Threat actor profile

A **threat actor profile** starts from what the MISP galaxies hold about the actor, which you expand with your own findings.

![docs/x-threatactorprofile1.png](docs/x-threatactorprofile1.png)

Each profile builds a **Diamond Model** view of the actor across adversary, infrastructure, capability and victim.

![docs/x-threatactorprofile2.png](docs/x-threatactorprofile2.png)

The infrastructure you observed goes in an indicator feed, and a profile can embed one or more of them. Other tools can create and change draft profiles through the [API](API.md#threat-actor-profiles).

![docs/x-threatactorprofile3.png](docs/x-threatactorprofile3.png)

#### Campaign profile

A **campaign profile** brings together the articles and MISP events that are about the same activity. Tick them on Data collection, found by hand, with a search or through the top words in titles, and choose **Start new campaign** or **Add to existing campaign** under **Create product**. A background job then reads each one for its context, its indicators, its CVEs and its dates. The events themselves are not changed: an article in a campaign can still go into an alert or a briefing, and an event in a campaign has a badge with its name.

The **Overview** has the summary, a chart of when the activity was seen, and the malware and tools, techniques, threat actors, sectors and countries of all sources together. A name with a number comes from that many sources, a dashed one was added to the campaign by an analyst. The chart keeps two dates apart: when the activity was observed, from the first and last seen dates in MISP and the moments you add, and when it was reported on. The moments, and the dates the AI proposes, are listed below it. An article whose publication date is not known counts on the day it was collected, and the page says how many do.

**Sources** shows which collection sources or publishers contribute most, and is where you rate each source on the `cti-evaluation:relevance` scale. That rating is for the campaign only. Tick several sources to remove them at once. Below it are events that share an indicator, a CVE or a name with the campaign, to add or dismiss. **Context and indicators** shows which source names what, adds context elements from the MISP galaxies or as free text, lists the indicators and the vulnerabilities, and has the download of the indicators as CSV, TSV, JSON or plain text. Untick a source above the indicators to hide the ones only it has; the downloads keep them. Values read from an article have to_ids off. **Look in the text** has the AI propose names and dates that are in no tag, each with the sentence it was read from; nothing counts until you add it.

**Profile** has the written parts: executive summary, scope and scale, primary threat to the organisation, current status, top recommendations and target information. **Build with AI** saves the form and has the AI write the parts ticked under the arrow beside it, citing the sources by number. The empty parts and the AI drafts nobody changed are ticked; tick a part you wrote to have it written again after sources were added or removed. It reads all sources unless you untick some there, and reads more of a source the more relevant it is rated. A part it wrote is marked as an AI draft, and as edited once you change it. **Analysis** says how far the analysis is, Initial, Ongoing or Completed, and is the analysis field of the campaign's event in MISP. **Attributed to** takes threat actors from the galaxies, or a name of your own.

A campaign starts with the TLP of its strictest source and cannot go below it. It is reviewed, approved and sent like the other products. Approving writes the indicators you kept to the campaign's own MISP event. An approved campaign is locked; **Reopen** puts it back to a draft, and approving it again sends it as an update. Flash intel alerts and vulnerability advisories can be linked to it, or started from it with its sources filled in. Other tools can start a campaign, add sources and write the profile through the [API](API.md#campaign-profiles).

**MISP collections** keeps a collection of type Campaign for the campaign on each MISP server its sources come from, as a collection only holds what is on its own server. The **Collection** column on Sources and on Context and indicators has a box per server, in the colour of that server, and everything is ticked to begin with. The tab asks each server what it has, shows the events, context elements and indicators behind each bar, and says whether the collection is in sync. **Create collection** makes it, for your organisation only, and **Sync** adds and takes out what differs. Members other people added in MISP are left alone, and zsazsa never deletes a collection. MISP 2.5 keeps events and galaxy clusters in a collection; indicators and the analysis state need MISP 3, so until then the indicator boxes are kept and wait. A TLP:RED campaign only gets a collection on zsazsa's own MISP. The API key of a collection source needs the `perm_modify` permission for this.

#### Threat landscape report

A **threat landscape report** says what changed over a quarter or a year, after ENISA's threat landscape method. It is built from the sources in the threat landscape queue, which analysts triage on its **dataset** page: relevance, Admiralty rating, threat type and classification per source, with the counts beside those of the previous published report and the coverage of the PIRs it answers. Relevance goes from very high to very low, the `cti-evaluation:relevance` scale of Data collection and campaigns, and starts at the relevance the event has there. A source is triaged once it has all four, or is left out. A classification is a sector, place, actor or technique, or the affected assets, impact, motivation or mitigation, and when none of them applies, **None relevant** in the classification picker says so; each row says what it still lacks, the banner counts what is left, and **Only what needs triage** hides the rest. Clicking a source opens it in a side panel, as on Data collection, with Previous and Next to read through the dataset. The statistics below the table follow the triage as it changes, before it is saved.

A source added by mistake is taken out of the report with its trash button, or with the one next to the count of ticked sources. It stays in Data collection, and in the queue if it is still there. Once a report is approved, its dataset cannot change until it is sent back to draft.

A report is never shared more widely than its sources. Each source in the dataset shows its TLP, the strictest is marked, and adding a source or putting one back in the analysis raises the report's TLP to it. The report's form does not offer a lower TLP, and the report page says which TLP its sources set. A report cannot be approved or published without a target audience, or while its TLP is below that of a source in its analysis, as can happen with a report made before.

The report opens with an **executive summary** for management: the bottom line in a few sentences, then the key judgements, each with its confidence and what it means for the organisation. **Draft with AI** proposes the summary and the judgements with the other sections, and leaves what they mean to the analyst; the report records which sections the AI drafted. It reads the sources as they were triaged, duplicates once, with their threat type, relevance and classification, and leaves out those left out of the analysis. **Draft from the dataset** writes its methodology and limitations from the data: the collection sources and the period, what was left out, how the sources were rated, what changed in collection since the previous report, the imported threat reports it draws on, and where AI was used.

Several sources often report the same attack or disclosure. On the dataset page, **Duplicate of…** under a source, or **Mark as duplicates** on the ticked sources, marks them as reporting the same thing. They sit together in the table and are triaged together, and every count of the report counts them once: the statistics, the PIR coverage, the ATT&CK layer, the ranking and the AI draft. Above the table the page suggests sources dated within a week of each other that share a CVE, a threat actor or most of their title; the analyst marks them as duplicates or not, and nothing changes until then. The sources from an imported threat report are parts of it rather than news, and are not suggested.

The **threat ranking** lists the threat types of the dataset and its most frequent threat actors as the triage ranks them: the most sources of high or very high relevance first, then those that hit the organisation, those growing and the most sources. Each threat shows its sources, duplicates once, beside those of the previous published report and whether it rose or fell, and the analyst can say why it matters to the organisation. The report page and the PDF show the ranking and charts of the sources per threat type and per month and the sectors and techniques most named. **Management brief** is the report on one page: its bottom line, its key judgements, its ranking and the sources per threat type. Under "As it will appear" in the report's form, a figure can be left out of the PDF, the brief and the mail, which lists the figures as text; the report page says which are in.

The **vulnerabilities** of the period are listed with the report: the CVEs its sources name and those of the vulnerability advisories made in its period, each with its CVSS, how far it is exploited and whether it is in a product the organisation runs, as the analyser found it or as the asset inventory has the affected product, with the products most hit and the weaknesses. An advisory shared more strictly than the report stays out of it. "Vulnerability exploitation" is a threat type besides ENISA's prime threats.

The events from a manual source marked **Our own** are what hit the organisation itself. The report lists them under **What hit us**, the dataset marks them, and the ranking counts them per threat and puts a threat that hit the organisation higher.

The **detection coverage**, an annex for the detection engineers, sets the most frequent ATT&CK techniques of the report's events against the detection engineering requests for them: covered by an active detection or one found through Rulezet, in progress, or a gap. On the report page a gap has **Request a detection**, which opens a new request for that technique, prefilled from the events that use it.

#### Detection engineering request

When collection turns up a threat you have no detection for, a **detection engineering request** asks the detection engineers to write one: the hypothesis, the technique, the CVEs when it is for a vulnerability, the log sources, what a hit looks like and how to test it. Detections you already have, found through Rulezet, go in as existing coverage.

**Approve first** on the status board opens a request for review and approval without leaving the list. After that it moves along an engineering board: Pending, In Dev, In Test, Active, Retired. Marking it **Active** needs a draft rule that passes Rulezet's validator.

![docs/der3.png](docs/der3.png)

### Reviewing and publishing

Products start as drafts, or submitted for review so a colleague looks at them first.

On the briefing, alert, advisory and threat actor profile lists, **Preview and approve** opens a draft inline, with **Approve & publish** beside **Recipients**, which shows who will receive the product and why the others will not. Approving takes MISP's publish permission. For alerts and advisories, **QA check against source** has the AI check the draft against its source events and list the claims to fix. Keep the page open for its result.

Reject a draft you do not want, with a reason if you like, rather than delete it: the analyser reads a deleted product's source events again, so a deleted draft can come back. On the alert, advisory and briefing lists, drafts, and alerts and advisories submitted for review, can be approved, rejected or deleted together, and each list can delete all its rejected products at once. The "How ... is made" line under each list's filters shows every step from collection to delivery, and who does it.

### Indicator feed

An indicator feed is a saved MISP query that returns the matching indicators. You build the query on the feed's page, where `+` and `-` buttons beside the results add an event or an organisation, and **Run search** refreshes the results without saving.

![docs/x-indicatorfeed1.png](docs/x-indicatorfeed1.png)

The page shows the feed as a PyMISP query, to copy and reuse elsewhere.

![docs/x-indicatorfeed2png.png](docs/x-indicatorfeed2png.png)

Each feed also has its own **unique URL**, which a tool pulls without a login, as a list of unique values, CSV, a tab-separated list or JSON. Build a feed for your SOC, perhaps tied to a threat actor profile, send it through the notification channels, and their tooling pulls it from then on. [Indicator feed URLs and caching](#indicator-feed-urls-and-caching) has the formats, the URL parameters, a standalone PyMISP script and caching.

### Statistics

The statistics pages combine operational metrics with CTI maturity.

![docs/7-statistics.png](docs/7-statistics.png)

![docs/7a-statistics.png](docs/7a-statistics.png)

The scope and focus points statistics count how often each scope value is used across PIRs, GIRs, threat actor profiles, daily briefings and flash intel alerts.

The pew-pew map replays the indicators collected in the last day, week or month. Each one flies from the collection means that brought it in to the country of its address, or for a domain, hostname or URL to the country of its top-level domain, and Zsa Zsa the cat pounces on the ones whose event matches an active PIR or GIR, naming any open RFI linked to it. She only sniffs at the rest. The wall in the top left corner lists the five PIRs, GIRs and RFIs that have caught the most indicators so far in the replay. A top-level domain says where a domain is registered, not hosted, so a generic one such as .com has no country. Hashes, CVEs, and addresses and domains without a country land in her litter box. The map shows TLP:CLEAR unless TLP:GREEN or TLP:AMBER is chosen, and never TLP:AMBER+STRICT or TLP:RED. An event without a TLP tag counts as TLP:AMBER, so its indicators show only when TLP:AMBER is chosen, and its addresses are not looked up at ip.circl.lu. It leaves out file hashes unless **Include hashes** is ticked, and can fill the browser window.

After each refresh, the collection cache looks up the country of up to 200 new addresses at [ip.circl.lu](https://ip.circl.lu). It only sends addresses from TLP:CLEAR and TLP:GREEN events, and never a private one. The service knows the country, not the city, so an address lands near the middle of its country.

The **collection plan** shows, per active PIR and GIR, what its collection plan delivered over the last six months: each source it names with the events it brought that match its scope, a source it names that brought none marked as silent, the sources that brought events without being named, the events per month and the last one, and the open RFIs it answers. A requirement with no event in 30 days comes first, and the open RFIs linked to no active requirement are listed apart, as nothing is collected for them. It counts what the collection cache holds, so a source's older months are empty beyond its collection window.

### AI support

zsazsa works with **OpenAI** and with a **local LLM** behind an OpenAI-compatible API, such as [Ollama](https://ollama.com/). Each AI feature chooses its own provider, model, temperature and prompt on the AI tab. The features send raw MISP event text to the provider, so a local model keeps that content in-house.

![docs/8-ai.png](docs/8-ai.png)

The AI summarises reports, judges relevance for the analyser, writes briefing stories, drafts threat actor profiles, campaign profiles, threat landscape reports and advisories, and checks alerts and advisories against their sources. MISP's [ai-connector](https://github.com/cudeso/ai-connector) module can summarise events on another MISP server. See [AI](#ai) under Configuration.

### Asking zsazsa from an AI client

zsazsa has an **MCP server** that an AI client such as Claude Desktop, Claude Code or VS Code can use to search what zsazsa holds. An analyst can ask whether there are products on a threat actor, a malware family or a CVE, which stories were collected about it, including the ones that were rejected or dismissed and why, and what was collected and produced in a given month. The client's own model writes the answer; zsazsa only retrieves. With the API on, the client can also manage PIRs, GIRs, RFIs and stakeholders, and draft detection engineering requests, campaign profiles and threat actor profiles. The server hands out nothing above the TLP set for it. See [MCP server](#mcp-server).

### Detection rules from Rulezet

[Rulezet](https://rulezet.org) is a community repository of public detection rules in Sigma, YARA, Suricata, Elastic and other formats. The briefing, alert, advisory, threat actor profile and detection engineering request forms have **Search Rulezet**, which finds rules for the CVEs or ATT&CK techniques on the product and shows them syntax highlighted. A product keeps the rule's name and link, not a copy, with a button to view it again.

### Background jobs and the Pipeline page

Longer work runs in the background: analyser runs, AI summaries, deliveries and mailbox polls. A **badge in the top bar** shows what is running, scheduled runs included, and a job that stops reporting for half an hour is shown as stalled. The job state is kept in Redis.

The **Pipeline** page has a tab per question.

### Collection source management

The Collection sources page manages every **data collection source** in one place: the scraper, the web search and web sources, other MISP servers, manual sources and mailboxes.

![docs/9-collectionsources.png](docs/9-collectionsources.png)

## Notification and distribution flow

Distribution is built around stakeholders, roles, product subscriptions, audiences and **notification channels**. A stakeholder has one role (SOC, Incident Response, Cyber Threat Intelligence and so on), subscribes to product types and chooses the channels they receive products on. A product has one or more audiences, each a stakeholder role.

When a product is published, a stakeholder receives it only **when their role is in the audience**, they subscribe to that product type, and their TLP clearance covers the product's TLP. It then goes out over their channels.

A channel can take every product or only some product types. [Flowintel](https://flowintel.org/) is restricted: a case is created only for the products enabled for that instance in its `case_templates`.

## What the analyser does

The analyser does the first part of the day for you. It reads what you collected, picks out what concerns you and drafts three products: the **daily threat briefing**, **flash intel alerts** and **vulnerability advisories**. You review the drafts and decide what goes out.

You start it from the dashboard with **Start analyser**, which has an option per product. The scheduled analyser, `run_analyser.py`, does the same every hour from cron or in its own Docker container. By default it only makes flash intel alerts. The advisories and the briefing are switched on under Settings > Analyser.

### How it decides

Each run reads what came in or changed since the previous one: the scraper's events, the manual entries that have a report, and the events of the other MISP servers whose "Analyse its events" is on. An event without an AI summary gets one first. An event whose article could not be fetched is rejected.

For the alerts and the briefing, one AI call per event reads the article against your focus points and your active PIRs and GIRs. It says whether the event is worth an alert (it needs attention within the day), a briefing story, both or neither, and quotes the article for each match. It also scores the article on the `cti-evaluation` taxonomy and reads its date: by default an alert needs an article at most three days old, and a story one at most a week.

Before an alert or a story is made, the event is compared with the alerts and stories of the last 30 days. A story told before is left out, and one that adds facts becomes an update of the earlier product.

The vulnerability advisories go by CVE. A CVE gets an advisory when it concerns you, because its product is in the asset database or its vendor or product is in your focus points or an active requirement, and when no advisory of the last 90 days covers it.

An event that every product declined is rejected, with the reasons in a report on the event. An event flagged for follow-up never is.

### What you get

The **daily briefing** is one draft a day with at most 15 (configurable) stories. The others are listed under **Also seen** on the draft, from where you can add one back. A **flash intel alert** is for the stakeholders of every PIR and GIR behind it, or for everyone who can receive it when only focus points matched. Its summary says what the source reports, then how confident zsazsa is of what it means for you: the AI is given the quoted evidence behind each match and the event's Admiralty ratings, and keeps "high" for first-party or confirmed reporting that directly concerns a focus point. A **vulnerability advisory** covers the CVEs of one event. No draft has a lower TLP than its source events.

Every draft says why it exists: the alert and advisory lists show the requirement, focus point or CVE that matched under the title.

### Correcting it

| What you see | What to do |
|---|---|
| A draft you do not want | **Reject** it. Do not delete it: the next run reads a deleted product's events again |
| A story in a briefing you do not want | Delete it from the briefing. Saving the briefing rejects its event, so it does not come back |
| A good story that did not make the briefing | Add it from **Also seen** |
| An event the analyser declined, and you disagree | **Push** it in the Pipeline activity, for a story or for an alert and a story. The next run makes the product |
| An event you want to look at yourself | **Review by hand** in the Pipeline activity. It is flagged for follow-up and back on Data collection |
| You changed a focus point, a requirement or a prompt | **Read again the last (hours)** under Start analyser |

Your own relevance score on the data collection page works as Push does: **very high** sends an event to an alert and the briefing, **high** to the briefing, and **low** or lower keeps it out of both.

On the Pipeline page, *Analyser runs* has the decision and the reason for each event of a run. If you often push the same kind of event, a focus point is missing. If you often reject the same kind of draft, a focus point is too wide or a feed too noisy.

### Setting it up

Everything depends on your focus points and requirements. Enter the focus points under Settings > Products or in the setup wizard. A site admin can also add a scope item of a PIR or GIR to them from its Scope card, on its page or while editing it, under **Overlap with focus points**, which sets the two side by side. Be specific: "IT" or "Energy" is too vague for a model to judge against. The analyser uses the active PIRs and GIRs. A "Must have" or "Should have" PIR can give an alert, a "Could have" one only a briefing story, and a "Won't have" one is not considered.

The analyser needs an AI provider on the AI tab. Settings > Analyser has the rest, and most of it can stay as it is. Start with the flash intel alerts, spend a week on the declined events and your focus points, then switch on the briefing and the advisories.

The text of another MISP server's events goes to the AI features whatever its TLP, and to a cloud provider where the AI tab uses one, so "Analyse its events" is off until you switch it on. Each event costs a model call: keep that server's filters narrow.

## Importing newsletters and mailboxes

Curated security newsletters can list dozens of articles per edition. Rather than copy them in one by one, open "Import from newsletter" on the Data collection page, choose the format, paste the e-mail and select "Parse and review". The importer lists each article with its links and the grading the newsletter gives it.

Three formats are supported. The **ETDA Cyber Threat Intelligence (CTI Robot)** digest grades its items, so its **critical** and **urgent** articles are pre-selected. **IT-ISAC Open Source News** and the weekly **Kraven Security** post, *Triaging the Week*, do not, so you pick the articles yourself. Kraven Security links every story through a Substack redirect, so the review list names the publisher in place of the site.

Each selected link goes to misp-scraper, which fetches the article and creates a MISP event. The newsletter itself is archived as a MISP event, with the e-mail as a report and the links attached.

zsazsa can also read newsletters from a mailbox. Add it under Collection sources > IMAP mailboxes, with one data collection source per newsletter, and `run_imap_collector.py` polls it every 15 minutes. In **automatic** mode a matched newsletter's links go to the scraper at once. In **manual review** mode it waits under "Email sources" on the Data collection page for an analyst to pick the articles; use it for a mailbox external senders can reach.

---

# Reference

## The analyser in detail

[What the analyser does](#what-the-analyser-does) has the overview, and [Analyser](#analyser) under Configuration has the settings.

### Reading the events

Each option reads what came in or changed since its previous completed run, scheduled or from the dashboard, on the sources switched on under Settings > Analyser:

- the scraper's events (`SCRAPER_MARKER_TAG`), at most `ANALYSER_MAX_EVENT_AGE_DAYS` old;
- the manual entries that have a report;
- the events with a report on each other MISP server whose "Analyse its events" is on, through that server's filters and at most its "Max events" a run.

The first run reads the last hour, or the last day for the briefing and the advisories. Another server is read over its "Events from last (days)" window every time, as a synced event keeps the timestamp it had elsewhere. An event already handled is read again only when its MISP timestamp changed. A source that cannot be reached is read again by the next run.

On zsazsa's own MISP only events in workflow state `incomplete` or `ongoing` are read. Another server's events are not zsazsa's to change: the analyser keeps its decisions about them in zsazsa, and adds at most an AI summary where "Allow adding reports to events" is on.

An event whose article could not be fetched, or whose report is empty, is rejected. Every other event gets an AI summary when it has none or the article is newer. A summary that fails leaves the event for the next run.

A draft starts at TLP:CLEAR for a briefing and TLP:AMBER for an alert or advisory, raised to the strictest TLP of its sources. A story added to a briefing later raises it in the same way. A lower TLP set on the form is your own decision.

### The relevance verdict

One AI call per event reads the article, its title and its summary against your focus points and your active PIRs and GIRs (leaving out "Won't have"). It decides two things. An alert is for something that needs attention today. A briefing story is threat information that clearly concerns a focus point or answers a requirement, or, with `ANALYSER_MAJOR_DEVELOPMENTS` on, a major development every organisation should know about. A vendor's vulnerability notice with no reported exploitation is left to the advisories.

Focus points do not narrow one another. An attack on one of your sectors counts wherever it happened, but when your focus points include countries or regions, one elsewhere in the world gives a briefing story and not an alert, unless the article also concerns another of your focus points, such as a technology you use or an actor that targets you.

For each "yes", the AI names the focus points or requirements the article concerns and quotes the article as evidence. Evidence only counts when it names one of your own focus points or requirements and its quote, of at least four different words, appears in the article or its title. A quote shortened with "..." counts when its parts appear in that order, each at least two words long. Evidence for a vendor, a technology or a threat actor must name it, or the actor by one of its other names; evidence for a sector or a country need not, as an article says "oil tankers" rather than "Energy". A "yes" without evidence becomes a "no", unless the story is a major development.

The same call scores the article on `cti-evaluation` and reads its publication date, which sets its timeliness. An article without a known date is not treated as old.

The verdict is kept until your focus points, requirements, the prompt or the model change, or the event's title, date, summary or article does. When the answer cannot be read, the event is tried again, for at most `ANALYSER_RELEVANCE_ATTEMPTS` runs.

Your own `cti-evaluation` scores replace the model's, and your relevance score overrides the verdict. An event you push this way skips the limits and the briefing's cap, counts whatever its age, and is reopened if the analyser had rejected it.

### Earlier products

Before an alert or story is made, the event is compared with the alerts and briefing stories of the last `ANALYSER_SIMILARITY_DAYS` (30). Only those sharing a CVE, a threat actor or much of the title go to the AI for the comparison. When the event is an article the scraper fetched and one of them was made from that article, at the same address, the event is the same story and the AI is not asked. The same story is left out and not proposed again. One that adds facts becomes an update naming the earlier product, unless that one was rejected. When the comparison fails, the product is made and says so.

### Making the daily briefing

1. It skips events with an excluded title (`DAILY_BRIEFING_TITLE_EXCLUSIONS`) and those already in a briefing or under Also seen.
2. It keeps the events the verdict wants: those you pushed first, then those worth an alert, then by PIR priority and score, with major developments last.
3. It drops repeats of the day or of an earlier briefing and keeps the first `ANALYSER_BRIEFING_MAX_STORIES` (15). The rest go under Also seen, which is not sent.
4. It drafts a story per event and a summary of the day. Later runs that day add to the draft.
5. It closes the events no product wants (see [Closing the events](#closing-the-events)).

### Making flash intel alerts

1. It skips events with an excluded title or with an alert already, even a rejected one.
2. It makes an alert of each event the verdict wants for one. A PIR alone only counts from `ANALYSER_ALERT_MIN_PRIORITY` ("Should have"); a focus point or GIR always does.
3. The AI drafts it with the Build with AI prompt. A failed draft is retried next run.
4. A stakeholder on automated mode, cleared for its TLP, gets it published and sent at once.
5. While the daily briefing is off, it closes the events no product wants.

### Making vulnerability advisories

This option goes by CVE, not by the verdict, and the title exclusions do not apply.

1. It takes up to `ANALYSER_ADVISORY_MAX_CVES` (10) CVEs from the event's vulnerability attributes, or else its title.
2. It skips a CVE named in any advisory of the last 90 days, unless it has since joined the CISA KEV list or its CVSS score rose by 1.0 or more. The new draft then names the earlier advisory. A rejected advisory keeps the CVE out regardless.
3. It keeps a CVE only when it concerns you: its product is in the asset database (if enabled), or its vendor or product is a vendor or technology focus point or in an active PIR or GIR. A CVE with no product yet is matched on title and summary, or passes marked as not checked. With nothing to match against, every CVE passes.
4. It drafts one advisory per event, enriched from the vulnerability database. If a CVE lookup fails, the event waits for the next run.

### Closing the events

The briefing's run, or the alerts' run while the briefing is off, rejects the events every product declined, with the reasons in a report on the event. An event stays open while it has a product, is flagged for follow-up, waits for its verdict, or has CVEs the advisories have not seen or would now take. An event on another MISP server is closed in zsazsa only.

### Scheduled runs

A scheduled run makes the advisories, then the alerts, and once a day, from `ANALYSER_DAILY_BRIEFING_HOUR` (UTC), the briefing. That briefing adds to a draft made from the dashboard the same day, and to nothing once the day's briefing is published. A source that could not be read, or an event left for later, keeps the day open for the next run.

One run goes at a time. The dashboard holds its Start buttons while one is going, a scheduled run that finds one going skips its hour, and a lock not refreshed for an hour is released. A run stops, rather than decide on part of them, when MISP cannot list the products or requirements in full.

## Indicator feed URLs and caching

### The feed URL

A feed's URL starts switched on when a publisher creates the feed. The token is stored on the feed in MISP for your organisation only, so it does not sync. A feed never returns events tagged as a zsazsa record.

A feed comes in four formats, as a download on the page and as `format=` on the URL:

| Shape | What it holds |
|---|---|
| Values | One unique value per line. The default. |
| Type + value (`tsv`) | `type`, a tab, then the value. |
| CSV | One line per matching attribute, with its event and server, so a value can appear several times. |
| JSON | The feed (id, name, TLP), when the query ran, the count, and every indicator with its event context and tags. |

The query's limit sizes the table and the downloads. `truncate=off` returns everything that matches, up to 10000.

```
https://zsazsa.example.org/products/indicator-feed/public/<token>
https://zsazsa.example.org/products/indicator-feed/public/<token>?format=csv&truncate=off
```

### Caching

A feed that is pulled often can be cached: switch **Caching** on and pick hourly, daily or weekly. The result is written in all four formats under `data/feed_cache` and served from there until the interval passes, on the clock of the moment you saved the feed, so feeds do not all come due at once. The analyser run refreshes the feeds that are due, and the first request refreshes one that went stale between runs.

When a refresh cannot reach MISP, the feed serves the copy it has rather than an empty answer, and the feed page says the refresh failed. A feed with no copy, one that is not cached included, answers 503, so a consumer does not take the outage for a feed with nothing in it. The results table on a cached feed is marked **live**, as it always queries MISP. Saving a feed drops its cache, and `truncate=off` always runs the query.

## Newsletter import in detail

### Handing articles to the scraper

zsazsa publishes one JSON message per selected article on a Redis channel that the scraper's `subscribe` service listens to, with the link, the title, the newsletter name as feed title, and `feed_tags` the scraper sets as local tags. The connection is under "Manual sources pushing to scraper" on the MISP scraper card, and is separate from the Redis of MISP's sessions and of the background jobs.

### Mailboxes

A mailbox under Collection sources > IMAP mailboxes holds the connection, and one data collection source per newsletter, each with a parser, match criteria, a reliability rating and a mode. A message goes to the first source whose subject or sender matches; the sender match also reads the original `From:` line of a forwarded message. Events are attributed to `scraper:data-collection-source:<name>`.

If an automatic push finds no scraper listening, the edition goes to the review queue rather than being lost. Docker's `imap-collector` container polls every 15 minutes; a standard installation uses cron:

```
*/15 * * * * cd /var/www/MISP/misp-custom/zsazsa && venv/bin/python run_imap_collector.py
```

The Pipeline page shows each mailbox's last poll. A processed message gets the IMAP keyword `zsazsaProcessed`, which prevents processing it again, and nothing is deleted from the mailbox.

### Example: adding IT-ISAC Open Source News to an existing mailbox

Open the mailbox under **IMAP mailboxes**, select **Add source** and fill it in:

| Field | Value |
|---|---|
| Name | `IT-ISAC` |
| Parser | `IT-ISAC Open Source News` |
| Mode | `Automatic`, or `Manual review` to pick the articles yourself |
| Match subjects | `[IT-ISAC]` |
| Match senders | leave empty |
| Reliability | your own assessment, for example `B` |

Press **Save** on the source itself, not only on the mailbox.

Match on the subject here. IT-ISAC sends through FIRST's `first-news` list, so `From` is `first-news@lists.first.org` and `it-isac.org` is only in `Reply-To`, which the match does not read. `lists.first.org` would catch every other message from that list too.

### Example: adding Kraven Security to an existing mailbox

Add a source in the same way, with the parser `Kraven Security`. Kraven Security sends through Substack, and its weekly post is the one titled *Triaging the Week*, so match on that subject (`Triaging the Week`) and leave the senders empty. A story's link is a Substack redirect. zsazsa drops the subscriber's token (`?j=`) from it and follows the redirect before it sends the story, so the scraper gets the article's own address without the `utm_` parameters Substack adds. Its event is then credited to the site the article is on rather than to `substack.com`, and an article a feed brought in already is not collected twice. A redirect zsazsa cannot follow is sent as it is, and the scraper follows it. The archived mail itself still has the token. A mail forwarded to the mailbox works, whether your mail provider forwards it automatically or you forward it inline. Pasting the whole mail, headers included, into the importer works as well, but a mail forwarded as an attachment does not.

## MCP server

`run_mcp.py` is an [MCP](https://modelcontextprotocol.io) server over stdio. An analyst's AI client starts it and asks it questions; the server answers with records from zsazsa and the client's model writes the answer. With the API on, it can also manage PIRs, GIRs, RFIs and stakeholders, and draft some of the products. zsazsa makes no LLM call for this.

It runs on the zsazsa host, because it reads the zsazsa configuration with the keys of every MISP server. A client on another machine starts it over ssh.

### What it can answer

| Tool | What it returns |
|---|---|
| `search_products` | Products of every type, drafts and rejected ones included, by words in their text, threat actor, malware, CVE, type, review state and date |
| `search_stories` | Collected stories from the collection sources, across all of history, by words in the title or article, threat actor, malware, CVE, source and date. Each story says what zsazsa recorded about it: rejected, dismissed, followed up, used in which product, the analyser's outcome per product and its reason for closing it |
| `get_record` | One product with its fields and text, or one story with its article, AI summary, scope, the analyser's verdict, any rejection note, the event log of what was decided about it (kept for `EVENT_LOG_RETENTION_DAYS`), what analysts did to it according to the audit log, and why it was rejected or dismissed as far as zsazsa recorded it. A story rejected by hand has no reason, as zsazsa does not ask for one, only who did it and when |
| `period_overview` | What was collected and produced in a period: counts by source, status, threat actor, sector, technique and geography, the products, and the stories with their AI summaries |
| `resolve_entity` | The MISP galaxy clusters a name is the value or a synonym of, with their synonyms |

A threat actor or malware name is matched on its galaxy tag, and on its name and aliases from the MISP galaxies in the title and the article. MISP's event search does not look inside event reports, where the article is, so the server uses MISP's event report index for the article text. A search over many aliases on a large MISP server can take a minute; `sources` narrows it to some collection sources.

Every answer has a coverage block: the sources searched and the ones that failed, the period covered, whether the list was cut short, and how many records were left out because of their TLP. An empty answer with a failed source is not proof that zsazsa has nothing.

### PIRs and GIRs

With the [API](API.md) switched on, under Settings, Connections, API, the client can also work on the intelligence requirements.

| Tool | What it does |
|---|---|
| `requirement_options`, `find_scope_values` | What the fields can be given: levels, priorities, sources, stakeholders, and the countries, sectors, threat actors and techniques in the MISP galaxies |
| `list_requirements`, `get_requirement` | The PIRs or GIRs, with the filters of their pages, or one of them in full |
| `requirement_matches` | The collected events the scope of one matches |
| `export_requirements`, `import_requirements` | PIRs or GIRs as Markdown, and creating them from a Markdown text, see [Markdown](API.md#markdown) |
| `create_pir`, `create_gir` | Creates one, as Pending |
| `update_pir`, `update_gir` | Changes the fields given, the status included |
| `triage_pir` | Takes the triage decision on a Pending PIR, which its owner and distribution are told of in their chat channels |
| `delete_requirement` | Deletes one for good |

The server makes these calls to zsazsa's API on the same host, with the analyst's own key. The checks are those of the API, and the key's role needs **Add**, **Modify Org** and **Tagger** to change anything. It finds the API at `ZSAZSA_BIND` and `ZSAZSA_PORT`, or else at 127.0.0.1 and `PORT`, so set those two variables for the server as well when the web app runs with them. `ZSAZSA_BIND` has to be an IP address there, because the server does not check the certificate of its own host: it refuses a host name, which could resolve to another machine. Sending a notification to the stakeholders stays with zsazsa's pages and the API.

A requirement has no TLP and counts as TLP:AMBER, so these tools refuse when `MCP_MAX_TLP` or the API's `API_MAX_TLP` is lower. `requirement_matches` leaves out the events above either limit and those of MISP servers whose "Analyse its events" is off.

### RFIs

Through the API as well, the client can take an RFI from its intake to its response.

| Tool | What it does |
|---|---|
| `rfi_options` | What the fields can be given: priorities, statuses, the triage checklist, product types, stakeholders, PIRs and GIRs |
| `list_rfis`, `get_rfi` | The RFIs, with the filters of their page, or one of them in full |
| `create_rfi` | Creates one, as New |
| `triage_rfi` | Acknowledges a New RFI, or rejects and closes it with a reason |
| `update_rfi` | Changes the fields given, and records the response, the status and the feedback once it is triaged |
| `delete_rfi` | Deletes one for good |

An RFI counts as TLP:AMBER, and has the strictest TLP of its output formats when that is stricter. The server sets no TLP above `MCP_MAX_TLP` on one, and leaves one above it out of a list and alone. Sending the response to its owner stays with zsazsa's pages and the API. The audit log has the names of the fields, not the request or the response in them.

### Stakeholders and products

Through the API as well, the client can manage the stakeholders, and make and change some products until they are approved or published.

| Tool | What it does |
|---|---|
| `stakeholder_options` | What the fields of a stakeholder can be given, with the organisations and notification channels |
| `list_stakeholders`, `get_stakeholder`, `export_stakeholders` | The stakeholders, with the filters of their page, one of them in full, or them as Markdown |
| `create_stakeholder`, `update_stakeholder`, `delete_stakeholder` | Registers, changes or deletes one |
| `create_detection_request`, `update_detection_request` | Makes or changes a detection engineering request |
| `create_campaign_profile`, `add_campaign_sources`, `remove_campaign_source`, `update_campaign_profile` | Starts a campaign profile from stories `search_stories` found, changes its sources, and writes the profile |
| `create_threat_actor_profile`, `update_threat_actor_profile` | Makes or changes a threat actor profile |
| `delete_product` | Deletes a draft campaign profile or threat actor profile for good |

A stakeholder counts as TLP:AMBER, as a requirement does. The server sets no TLP above `MCP_MAX_TLP` on a product and does not change one that is above it. A campaign takes the TLP of its strictest source, so when a source makes it stricter than `MCP_MAX_TLP`, the answer has only its uuid and TLP. Approving, publishing and sending a product stay with zsazsa's pages; reading products stays with `search_products` and `get_record`.

### Who may ask, and what they see

The analyst puts their own MISP authkey in the client configuration as `ZSAZSA_MISP_AUTHKEY`. On every tool call the server asks the MISP in `MISP_WEBAPP_URL` whose key it is, so a revoked key or a disabled account stops working at once. Without a key MISP accepts, the server answers nothing. The key's user has to be in the organisation of `MISP_WEBAPP_KEY`, which zsazsa's records belong to, as for the [API](API.md). It sees what the web interface shows: products and stories are read with zsazsa's own keys. Each call is in the audit log under the analyst's email, with its arguments and the number of results, not the content. For a stakeholder it has the names of the fields, not the contact details in them.

**`MCP_MAX_TLP`**, under Settings, System, MCP server, is the most restrictive TLP the server hands out, TLP:AMBER by default. A product counts at the strictest of its TLP tags and its TLP field, a story at its strictest TLP tag, and an event without one as TLP:AMBER. Records above the ceiling are left out and only counted. Whatever the server does return can reach the model the analyst's client uses, so set it to what your organisation allows to go to that model.

Another MISP server is only searched when its "Analyse its events" is on under Collection sources, as that is where you agree to its text going to a model; the coverage block names the servers left out.

Article text is written by others and an article can contain text meant to steer a model. The server returns it as data and tells the client so. The tools that write are marked as such, so a client can ask you before it uses one. Leave that question on: a requirement decides what zsazsa makes alerts and briefings about, and a stakeholder what it is sent. Without the API, or with a key whose role lacks the permissions above, the server changes nothing.

### Setting up a client

Switch the server on under Settings, System, MCP server: it is off until you do, and refuses every question while it is off. Install the dependencies (`venv/bin/pip install -r requirements.txt`), then add the server to the client. Replace `/opt/zsazsa` with the zsazsa directory and the authkey with your own, from your profile in MISP.

For Claude Code:

```bash
claude mcp add zsazsa --env ZSAZSA_MISP_AUTHKEY=<your MISP authkey> -- /opt/zsazsa/venv/bin/python /opt/zsazsa/run_mcp.py
```

For Claude Desktop and other clients that read an `mcpServers` file:

```json
{
  "mcpServers": {
    "zsazsa": {
      "command": "/opt/zsazsa/venv/bin/python",
      "args": ["/opt/zsazsa/run_mcp.py"],
      "env": {"ZSAZSA_MISP_AUTHKEY": "<your MISP authkey>"}
    }
  }
}
```

From another machine, the client starts the server over ssh. The key is sent as an environment variable rather than on the command line, where other users of the zsazsa host could read it; the host's `sshd_config` needs `AcceptEnv ZSAZSA_MISP_AUTHKEY`.

```json
{
  "mcpServers": {
    "zsazsa": {
      "command": "ssh",
      "args": ["-T", "-o", "SendEnv=ZSAZSA_MISP_AUTHKEY", "analyst@zsazsa.example.org",
               "/opt/zsazsa/venv/bin/python /opt/zsazsa/run_mcp.py"],
      "env": {"ZSAZSA_MISP_AUTHKEY": "<your MISP authkey>"}
    }
  }
}
```

The server writes its log to the zsazsa log file, `data/analyser.log` by default, and to stderr, which most clients show as the server's log.

### Questions to try

Once the client lists the zsazsa tools, ask it in plain language. These exercise each tool:

- "Do we have any products about APT28? Include drafts and rejected ones." (`search_products`, with the aliases of APT28)
- "Which stories did we collect about APT28 in the last three months, and which of them did we reject, and why?" (`search_stories` and the status of each story)
- "Have we written anything about CVE-2026-12345, as a product or in the collected stories?" (both searches, with the CVE)
- "Find collected stories that mention ransomware and healthcare since 1 October, including dismissed ones." (two words that must both be in the article, each at the start of a word, so "ransom" also finds ransomware)
- "Summarise what we collected and published in November 2026. Which threat actors and sectors came up most, and what did we turn into products?" (`period_overview`)
- 'Find collected stories that mention "Pawn Storm" as a phrase.' (a phrase in double quotes must be there as written)
- "What are the other names of Sofacy in MISP?" (`resolve_entity`)
- "Show me the full text of the first advisory you found." (`get_record`)
- "Create a PIR that tracks new ransomware gangs targeting critical infrastructure in Belgium. Send the updates via threat briefings and flash alerts." (`create_pir`; the client looks up which sectors that covers, and says when alerts or briefings are switched off)
- "Create these GIRs: ..." with a Markdown text (`import_requirements`)
- "Which PIRs are still Pending? Approve the one on ransomware." (`list_requirements`, `triage_pir`)

Ask the client to show the coverage block when an answer looks thin: it says which sources were searched and how many records were left out because of their TLP.

## Configuration

Almost all settings are in `config/__init__.py` (`docker/volumes/config/__init__.py` in Docker). Most are changed under Settings: the Configuration page with the tabs below, Collection sources for the [data collection sources](#data-collection-sources), and the setup wizard. A save rewrites the whole file from a template, after a backup to `config/__init__.py.backup`, so a line added by hand that the template does not know is dropped. Restart zsazsa after editing the file by hand.

The settings pages are for MISP site admins (`perm_site_admin`) and hidden from everyone else. Without single sign-on everyone works as the same identity and the pages are open to all. Each tab but Prompts opens with an overview and a menu of its sections, and the address bar follows the tab.

Saved keys and passwords are never shown again. Leave the field empty to keep one, or tick "Remove" where a secret is optional. A secret stays with the address it was entered for: change a URL or host, and enter its key or password again.

### Connections

This tab has the MISP server zsazsa stores its records on, Rulezet, the API and the asset database.

The **asset database** is a CSV file of `"Supplier","Product","Version"` rows (under `volumes/data` with Docker). A CVE whose supplier and product are in the file is in scope for an advisory, which names the asset under "Our exposure". Names are compared loosely: case, punctuation and "Inc." are ignored, "PAN-OS" is "PANOS", and initials match, so "HPE" is Hewlett Packard Enterprise. The version is not compared. A file that cannot be read fails the advisory run.

| Setting | Description |
|---|---|
| `MISP_WEBAPP_URL` | URL of the MISP server zsazsa stores its records on |
| `MISP_WEBAPP_KEY` | API key for that server. It needs no site admin; the page warns when its role lacks a permission zsazsa uses, or the key is read-only |
| `MISP_WEBAPP_VERIFYCERT` | Verify that server's TLS certificate (on) |
| `RULEZET_ENABLED` | Whether the Rulezet integration is on (on) |
| `RULEZET_URL` | Base URL of a [Rulezet](https://rulezet.org) instance, searched by CVE or ATT&CK technique and used to validate a detection request's draft rule. Empty disables it |
| `API_ENABLED` | Whether the [API](API.md) is on (off) |
| `API_MAX_TLP` | The most restrictive TLP the API hands out: `clear`, `green`, `amber`, `amber+strict` (default) or `red`. PIRs, GIRs, RFIs and stakeholders count as `amber` |
| `ASSET_INVENTORY_ENABLED` | Only make an advisory for a CVE in a product of the asset inventory |
| `ASSET_INVENTORY_FILE` | The asset inventory CSV file |
| `ASSET_INVENTORY_REFRESH_MINUTES` | How often the file is read again |

zsazsa checks a MISP certificate against the CA list of Python's requests package, not the host's. For a certificate from your own CA, keep verification on: add the CA to the host (on Debian or Ubuntu, copy it to `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates`), then set `REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt` for the web app (an `Environment=` line in the systemd unit) and in front of the analyser and IMAP collector cron entries. Turning verification off sends the API key to whatever answers at that address.

### Products

The six `FOCUS_POINTS_*` lists are what the relevance verdict judges each article against; the advisories use the vendors and technologies. The geographies, sectors, threat types and threat actors offer the names of their MISP galaxy and mark a name the galaxy does not have, as the AI then only knows the list it is on.

| Setting | Description |
|---|---|
| `PRODUCT_TYPES` | Catalogue of CTI product types offered when creating a product |
| `DAILY_BRIEFING_TITLE_EXCLUSIONS` | Titles or phrases of events left out of the daily briefing and the flash intel alerts |
| `FOCUS_POINTS_GEOGRAPHIES` | Geography focus points |
| `FOCUS_POINTS_SECTORS` | Sector focus points |
| `FOCUS_POINTS_VENDORS` | Vendor focus points |
| `FOCUS_POINTS_TECHNOLOGIES` | Technology focus points |
| `FOCUS_POINTS_THREAT_TYPES` | Threat type focus points |
| `FOCUS_POINTS_THREAT_ACTORS` | Threat actor focus points |
| `THREAT_ACTOR_TYPES` | Threat actor types and descriptions (ENISA taxonomy) |
| `REPORT_STORY_KINDS` | The kinds a story of an imported threat report can be, with what each means, as the AI and the review are told, and whether "select all" ticks it in the threat landscape queue. "Left out" is always there besides them |
| `THREAT_LANDSCAPE_THREAT_TYPES` | The threat types a threat landscape report's entries and sections, and the stories of an imported threat report, are classified by. The prime threats of the ENISA Threat Landscape and vulnerability exploitation by default |

Renaming a product type does not rename it in stakeholder subscriptions already stored in MISP. The System tab has a migration for the one rename that shipped with zsazsa.

### Analyser

The Analyser tab has the settings in the order the analyser works (see [The analyser in detail](#the-analyser-in-detail)). A change applies from the next run, without a restart.

| Setting | Description | Default |
|---|---|---|
| `ANALYSER_FLASH_INTEL` | Make flash intel alerts on the scheduled runs | on |
| `ANALYSER_VULNERABILITY_ADVISORIES` | Make vulnerability advisories on the scheduled runs | off |
| `ANALYSER_DAILY_BRIEFING` | Make the daily briefing on the scheduled runs | off |
| `ANALYSER_DAILY_BRIEFING_HOUR` | Hour (UTC) from which the daily briefing is made | 21 |
| `ANALYSER_READ_SCRAPER` | Read the scraper's events | on |
| `ANALYSER_READ_MANUAL` | Read the manual entries | on |
| `ANALYSER_READ_MISP_SERVERS` | Read the other MISP servers whose "Analyse its events" is on. Each event read costs a model call | on |
| `ANALYSER_MAX_EVENT_AGE_DAYS` | Oldest scraper event read, in days, by its MISP date | 7 |
| `ANALYSER_LOOKBACK_HOURS` | How far back the alerts read a source the first time, in hours | 1 |
| `ANALYSER_BRIEFING_LOOKBACK_HOURS` | The same for the daily briefing and the advisories | 24 |
| `ANALYSER_MAJOR_DEVELOPMENTS` | A major threat development is a briefing story without a focus point or requirement behind it | on |
| `ANALYSER_ARTICLE_CHARS` | How much of the article the relevance call reads | 12000 |
| `ANALYSER_RELEVANCE_ATTEMPTS` | Runs that try an unreadable answer again before the event is left to the analyst | 3 |
| `ANALYSER_PULL` | An analyst's relevance score at or below this keeps the event out of the alerts and the briefing | low |
| `ANALYSER_PUSH_BRIEFING` | An analyst's relevance score at or above this pushes the event to the briefing | high |
| `ANALYSER_PUSH_ALERT` | An analyst's relevance score at or above this pushes the event to an alert | very-high |
| `ANALYSER_VERY_HIGH_TIMELINESS_DAYS`, `ANALYSER_HIGH_TIMELINESS_DAYS`, `ANALYSER_MODERATE_TIMELINESS_DAYS`, `ANALYSER_LOW_TIMELINESS_DAYS` | Age in days up to which an article's timeliness is very high, high, moderate and low. Older is very low | 1, 3, 7, 30 |
| `ANALYSER_WEIGHT_USEFULNESS`, `ANALYSER_WEIGHT_SPECIFICITY`, `ANALYSER_WEIGHT_TIMELINESS` | Weights of the three in the overall score | 1 each |
| `ANALYSER_ALERT_MIN_PRIORITY` | Lowest priority of a PIR that gives an alert on its own | Should have |
| `ANALYSER_ALERT_MIN_TIMELINESS`, `ANALYSER_ALERT_MIN_USEFULNESS`, `ANALYSER_ALERT_MIN_SPECIFICITY`, `ANALYSER_ALERT_MIN_OVERALL` | Lowest scores for an alert. Empty is not checked | high, then empty |
| `ANALYSER_BRIEFING_MAX_STORIES` | Most stories in a briefing. The rest are listed under Also seen | 15 |
| `ANALYSER_OVERLAP_SCORE` | Of two stories of one briefing this alike, the later one is dropped | 0.65 |
| `ANALYSER_BRIEFING_WITH_ALERTS` | An event with an alert can also be a story | on |
| `ANALYSER_BRIEFING_MIN_TIMELINESS`, `ANALYSER_BRIEFING_MIN_USEFULNESS`, `ANALYSER_BRIEFING_MIN_SPECIFICITY`, `ANALYSER_BRIEFING_MIN_OVERALL` | Lowest scores for a briefing story. Empty is not checked | moderate, then empty |
| `ANALYSER_ADVISORY_DAYS` | Days an advisory, in any state, keeps its CVEs from another | 90 |
| `ANALYSER_ADVISORY_MAX_CVES` | CVEs looked up per event | 10 |
| `ANALYSER_ADVISORY_CVSS_FLOOR` | Lowest CVSS score that gets an advisory, 0 for any | 0.0 |
| `ANALYSER_ADVISORY_UPDATES` | A covered CVE now on the CISA KEV list, or whose CVSS score rose, gets an update | on |
| `ANALYSER_ADVISORY_CVSS_RISE` | The CVSS rise that counts | 1.0 |
| `ANALYSER_ADVISORY_REJECTED_BLOCKS` | A rejected advisory blocks updates | on |
| `ANALYSER_ADVISORY_KEV_ONLY` | Only CVEs on the CISA KEV list | off |
| `ANALYSER_SIMILARITY_DAYS` | Days of alerts and briefing stories, in any state, an event is compared with | 30 |
| `ANALYSER_SHORTLIST_OVERLAP` | Title word overlap that has the AI compare an earlier product, besides a shared CVE or threat actor | 0.35 |
| `ANALYSER_SAME_STORY_SCORE` | Score that counts as the same story | 0.65 |
| `ANALYSER_REJECTED_BLOCKS_UPDATES` | A rejected product blocks updates of its story | on |
| `EVENT_LOG_RETENTION_DAYS` | Days the rows of the `event_log` table are kept | 90 |
| `PIPELINE_RUN_LOG_RETENTION_DAYS` | Days the pipeline run history is kept | 90 |

### System

**MISP event distribution** sets the distribution of every event zsazsa creates. **MCP server** switches the [MCP server](#mcp-server) on and sets the most restrictive TLP it hands out. **Logging** sets the log level and how long the audit log under Reporting > Logs is kept; a product's delivery badge comes from the audit log and goes with it. **Web server** covers the built-in server, and the largest PDF a threat report can be. zsazsa listens on `0.0.0.0` unless `ZSAZSA_BIND` in its environment names another address, and `ZSAZSA_PORT` there replaces `PORT`; the Docker setup sets both. Restart after changing the port or TLS settings. **Single sign-on** has its own section below.

| Setting | Description |
|---|---|
| `MISP_EVENT_DISTRIBUTION` | Distribution of events zsazsa creates: 0 your organisation, 1 this community, 2 connected communities, 3 all communities |
| `MCP_ENABLED` | Whether the [MCP server](#mcp-server) answers (off). It is read on every call, so switching it off also stops a client that is connected |
| `MCP_MAX_TLP` | The most restrictive TLP the [MCP server](#mcp-server) hands out: `clear`, `green`, `amber` (default), `amber+strict` or `red` |
| `AUDIT_LOG_RETENTION_DAYS` | Days the audit log is kept (365, 0 keeps it for good) |
| `LOG_LEVEL` | Logging verbosity |
| `HOSTNAME` | Hostname used to build links. It does not change the listener |
| `PORT` | Port the application listens on |
| `REPORT_IMPORT_MAX_MB` | The largest PDF Data collection imports as a threat report, in MB (30, at most 200). MISP is sent it base64-encoded, so its request limits must allow a third more, and under MISP's address the upload passes through MISP's web server too. Every other upload, such as an attachment to an alert or an RFI, is refused when it is more than 1 MB larger |
| `SSL_ENABLED` | Whether the built-in server uses TLS |
| `SSL_CERT` | Path to the TLS certificate file |
| `SSL_KEY` | Path to the TLS private key file |

**Migration** runs the one-off scripts that rewrite existing data in MISP, each as a dry run first. The page only sends a migration id, never a path.

| Script | What it does |
|---|---|
| `scripts/make_zsazsa_tags_local.py` | Attaches `zsazsa:` tags again as local tags, so they never sync |
| `scripts/rename_vea_subscription_product.py` | Renames "Vulnerability exploitation advisory" to "Vulnerability advisory" in stakeholder subscriptions |
| `scripts/backfill_product_source_log.py` | Records the source events of products made before source logging existed |
| `scripts/convert_url_attributes_to_link.py` | Retypes the external references of manual collection entries |
| `scripts/align_requirement_scope_focus_points.py` | Gives a PIR or GIR the scope items its scope lists imply, and the other way round |
| `scripts/restore_rfi_ids.py` | Puts back the id of an RFI that lost it when its feedback was saved before 1.0.0 |

#### Single sign-on against MISP

zsazsa has no user accounts of its own. It identifies the analyst from MISP's session cookie, `MISP-<instance uuid>`, which the browser only sends when zsazsa is served under the address of `MISP_WEBAPP_URL`. Enable single sign-on and save, and zsazsa asks MISP for its UUID and stores the cookie name in `MISP_SESSION_COOKIE_NAME`.

Three things have to match:

- **PHP keeps MISP's sessions in Redis**: `session.save_handler = redis` and `session.save_path = "tcp://localhost:6379"`, with `MISP_SESSION_REDIS_*` pointing at the same Redis.
- **The database**: `MISP_SESSION_REDIS_DB` is the one in `session.save_path`, `0` when it names none. It is not MISP's own `redis_database` (13 by default).
- **The cookie name**: an install that kept the CakePHP default sends `CAKEPHP`. Set `MISP_SESSION_COOKIE_NAME` by hand then.

When one of them is wrong, nobody is identified, which with the redirect on looks like a login loop. **Test single sign-on** tells them apart: the cookie name zsazsa expects, the cookies the browser sent, the Redis database, and whether a session was found.

A session lasts as long as MISP's `Session.timeout`. While you work in zsazsa, it asks MISP for `/users/view/me.json` with your session every five minutes, which extends it; background requests such as the job badge do not, so an idle tab does not keep a session alive. With `Session.autoRegenerate` on, zsazsa leaves that refresh to MISP's own pages.

With `MISP_SESSION_REDIRECT_TO_LOGIN` on, a visitor without a session is sent to MISP's login page; with it off, they work as `admin@admin.test`. Two URLs work without a session because they are handed out: an indicator feed's public URL, and the Diamond Model image of a published threat actor profile in a Mattermost or Teams post, signed with `SECRET_KEY`.

Approving, publishing and sending a product, delivering an indicator feed or switching its URL, sending the response to an RFI, setting a stakeholder to automated delivery and raising a stakeholder's TLP clearance take MISP's **publish** permission (`perm_publish`). MISP keeps a user's role from their login, so a change to it counts after they log in again. The settings pages take **site admin**, asked of MISP on every visit with the user's own session; when MISP cannot be asked, they stay closed.

Single sign-on is in use once the redirect is on, a cookie name is set, or zsazsa has recognised anyone through a session (they are listed on the community page). From then on, a request without a user can neither publish nor open the settings. To go back to working without it, clear `MISP_SESSION_COOKIE_NAME`, turn the redirect off, run `sqlite3 data/analyser.db 'DELETE FROM sso_users'` (or your `DB_FILE`) and restart zsazsa.

| Setting | Description |
|---|---|
| `MISP_SESSION_REDIRECT_TO_LOGIN` | Redirect visitors without a MISP session to MISP's login page |
| `MISP_SESSION_COOKIE_NAME` | MISP's session cookie name, detected when left empty |
| `MISP_SESSION_REDIS_HOST` | Host of the Redis MISP keeps its sessions in |
| `MISP_SESSION_REDIS_PORT` | Port of that Redis |
| `MISP_SESSION_REDIS_DB` | Database PHP writes the sessions to, from `session.save_path`, `0` when it names none |
| `MISP_SESSION_REDIS_USERNAME` | Username, when the instance uses ACLs |
| `MISP_SESSION_REDIS_PASSWORD` | Password, if the instance requires one |

The `MISP_SESSION_REDIS_*` settings decide who every visitor is, so they are set in `config/__init__.py` only. The System tab shows them read-only, a save keeps them, and a change needs a restart.

### Prompts

This tab lists the prompt files in `zsazsaprompts/`. Most features parse the answer back, so keep each prompt's structure:

| Prompt file | Constraint |
|---|---|
| `summarise_misp_report` | Must keep its `**Targeted sector:**`, `**Geographic scope:**`, `**MITRE ATT&CK techniques:**`, `**Threat actor:**` and `**Vendor/Technology:**` headings |
| `flash_intel_generate` | Must keep its section and field structure, which "Generate AI draft" reads line by line |
| `analyser_relevance` | Must keep returning the `alert`, `briefing`, `scores`, `publication_date` and `source_type` JSON keys, with a `grounds` list of `name` and `quote` for each product. The focus points and requirements are added after the prompt |
| `analyser_major_development` | The major development rule, added while it is switched on. Must keep asking for `major_development` |
| `daily_briefing_story` | Must keep the five-line structure and the `Threat actor type: <type>` line |
| `story_similarity` | Must keep returning the `matches` JSON list, with 1-based `index`, `score` and `new_facts` |
| `daily_briefing_overlap` | Must keep returning the `summary` and `overlaps` JSON structure, with 1-based story indexes |
| `daily_briefing_summary` | Must keep returning one plain paragraph |
| `vea_draft`, `threat_actor_profile_draft`, `threat_landscape_trends`, `product_qa_review` | Must keep returning the JSON keys they list, as each fills a form field or panel |
| `campaign_draft` | Must keep returning the JSON keys it is asked for, one per part of the profile it writes, with sources cited as `[1]` |
| `campaign_context` | Must keep returning the `elements` and `moments` JSON lists, each item with its `source` number and the `quote` it was read from |
| `split_report_stories` | Must keep returning the `stories` JSON list, each with the `start` block, `title` and `kind` |
| `analyse_report_story` | Must keep returning the context fields it lists, each value with the `block` it was read from |

A prompt whose structure changes makes its feature fail silently.

### AI

The **LLM providers** card has a section per provider. **OpenAI** takes an API key and a default model. **Local LLM** takes the base URL of an OpenAI-compatible server, such as `http://127.0.0.1:11434` for [Ollama](https://ollama.com/) (`/v1` is added when missing), an API key when a proxy in front asks for one, and a default model. Each provider has its own switch, one is the default, and one that features still use cannot be switched off. Token usage is counted per provider, in the `llm_usage` table.

**AI-connector MISP module** is the [ai-connector](https://github.com/cudeso/ai-connector) misp-modules server, with the settings MISP has for it under `Plugin.AI_*`; on misp-docker it is `http://ai-connector`, port 6667. Give an Ollama model with its tag, such as `llama3.1:latest`. It runs its own prompts. In data collection it summarises the events of another MISP server whose "Allow adding reports to events" is on, as an `[AI-Event-Summary]` report. "Test connection" checks the module and the model.

The **feature table** sets per AI feature the provider, an optional model (empty uses the provider's default), a temperature and the prompt file. Keep the temperature low, 0 to 0.2, as almost every feature is parsed back into structured data; an empty one leaves it to the model, which locally can mean 1.0. A model that refuses a temperature or `reasoning_effort` is asked again without it, and zsazsa remembers that. Reasoning models are asked to skip thinking (`reasoning_effort` "none"), as the token budgets are sized for a straight answer; a server that ignores this can spend the whole budget and return nothing. The table is kept in `data/ai_features.json`, so a Settings save and the config backup leave it alone.

| Setting | Description |
|---|---|
| `LLM_DEFAULT_PROVIDER` | Provider of the features that do not choose one: `openai` or `local` |
| `OPENAI_ENABLED` | Whether AI features can use OpenAI |
| `OPENAI_API_KEY` | OpenAI API key |
| `OPENAI_MODEL` | Default OpenAI model |
| `LOCAL_LLM_ENABLED` | Whether AI features can use the local LLM |
| `LOCAL_LLM_URL` | Base URL of the OpenAI-compatible endpoint |
| `LOCAL_LLM_API_KEY` | API key for the local endpoint, empty when it needs none |
| `LOCAL_LLM_MODEL` | Default local model |
| `AI_CONNECTOR_ENABLED` | `Plugin.AI_services_enable` |
| `AI_CONNECTOR_URL` | `Plugin.AI_services_url`, without the port |
| `AI_CONNECTOR_PORT` | `Plugin.AI_services_port` |
| `AI_CONNECTOR_TIMEOUT` | `Plugin.AI_timeout`. The module's call to the model ends 10 seconds sooner, whatever `AI_CONNECTOR_REQUEST_TIMEOUT` its own `.env` sets |
| `AI_CONNECTOR_SSL_VERIFY_PEER` | `Plugin.AI_ssl_verify_peer` |
| `AI_CONNECTOR_SSL_VERIFY_HOST` | `Plugin.AI_ssl_verify_host` (not honoured by zsazsa) |
| `AI_CONNECTOR_SSL_ALLOW_SELF_SIGNED` | `Plugin.AI_ssl_allow_self_signed` (not honoured by zsazsa) |
| `AI_CONNECTOR_SSL_CAFILE` | `Plugin.AI_ssl_cafile` |
| `AI_CONNECTOR_OPENAI_API_BASE` | `Plugin.AI_openai_api_base` |
| `AI_CONNECTOR_API_KEY` | `Plugin.AI_api_key` |
| `AI_CONNECTOR_MODEL_ID` | `Plugin.AI_model_id` |
| Per-feature provider, model, temperature and prompt (`data/ai_features.json`) | Overrides for each AI feature |

### Context elements

This tab has the tags zsazsa uses, each linking to its events in MISP. Everything in the `zsazsa:` namespace is a local tag, so it never syncs to connected instances.

| Setting | Description |
|---|---|
| `TAG_STAKEHOLDER` | Marks stakeholder events |
| `TAG_PIR` | Marks PIR events |
| `TAG_GIR` | Marks GIR events |
| `TAG_RFI` | Marks RFI events |
| `TAG_FLASH_INTEL` | Marks flash intel alerts |
| `TAG_VEA` | Marks vulnerability advisories |
| `TAG_BRIEFING` | Marks daily briefings |
| `TAG_TLR` | Marks threat landscape reports |
| `TAG_INDICATOR_FEED` | Marks indicator feeds |
| `TAG_THREAT_ACTOR_PROFILE` | Marks threat actor profiles |
| `TAG_CAMPAIGN` | Marks campaign profiles |
| `TAG_DETECTION_ENG` | Marks detection engineering requests |
| `SCRAPER_MARKER_TAG` | Identifies events from misp-scraper |
| `TAG_COLLECTION_FOLLOWUP` | Flags collection items for analyst follow-up |
| `TAG_COLLECTION_DISMISSED` | Marks events from another MISP server that an analyst set aside |
| `RECOMMENDED_ACTIONS_IMMEDIATE` | Immediate actions offered as one-click inserts in the alert and advisory forms |
| `RECOMMENDED_ACTIONS_NEAR_TERM` | Near-term actions offered the same way |
| `COLLECTION_TAG_STRIP_PREFIXES` | Tag prefixes shortened on the data collection page |
| `COLLECTION_TAG_HIDE_PREFIXES` | Tag prefixes hidden on the data collection page |

The tab also shows the **product source markers**, fixed in the code: `zsazsa:product="daily-briefing"`, `"flash-intel"`, `"vea"` and `"threat-landscape-report"`, set on an event used as the source of a product. Deleting the product, or removing the event from it, takes the tag off unless another product of that type uses the event. An open event removed from a daily briefing is also rejected.

### Notifications

This tab manages `NOTIFICATION_CHANNELS` and `FLOWINTEL_INSTANCES`. A **Mattermost** or **Teams** channel has a webhook URL, an **email** channel a recipient address, and stakeholders subscribe to channels.

A **Teams** channel uses a Workflows webhook: in Teams, open **Workflows** on the channel, pick **Send webhook alerts to a channel** and paste the link it gives. zsazsa keeps its secret, the `sig` parameter, out of the log. Products arrive as Adaptive Cards with the TLP in colour under the title. A threat actor profile's Diamond Model image only shows when Teams can reach zsazsa from the internet.

**Email** channels share one SMTP server, with its own Save and Test connection buttons. A host needs a From address. Use an app password for Gmail and similar providers.

A **Flowintel** instance has a name, URL, API key, TLS setting and switch. Per instance, a table maps flash intel alerts and vulnerability advisories to a case template and optionally an initial task, read live from the instance. Publishing a mapped product to a stakeholder subscribed to that instance creates the case.

| Setting | Description |
|---|---|
| `NOTIFICATION_CHANNELS` | Named channels, each with a `type` of `mattermost`, `teams` or `email`. Mattermost and Teams: name, webhook URL, TLS verification, enabled flag. Email: name, recipient address, enabled flag |
| `MATTERMOST_ENABLED` (legacy) | Derived from the first enabled Mattermost channel |
| `MATTERMOST_WEBHOOK_URL` (legacy) | Derived from the first enabled Mattermost channel |
| `SMTP_HOST`, `SMTP_PORT` | SMTP server and port (for example `smtp.gmail.com` and `587`) |
| `SMTP_USE_TLS` | Use STARTTLS |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | SMTP credentials |
| `SMTP_FROM` | Sender address. Required with a host |
| `SMTP_SENDER_NAME` | Optional sender display name |
| `FLOWINTEL_INSTANCES` | Flowintel instances: name, URL, API key, TLS verification, enabled flag and the per-product `case_templates` |

### Styling

The Styling tab sets the branding of PDFs and notifications, with a preview of a product's PDF, and the UI theme: **Overmind** (MISP style, the default), **UiBeta** (MISP style, light) or **zsazsa legacy** (navy, with a side menu).

| Setting | Description |
|---|---|
| `THEME` | UI theme: `overmind` (default), `uibeta` or `default` (zsazsa legacy) |
| `BRAND_COMPANY` | Company name in PDF headers and footers |
| `BRAND_DEPARTMENT` | Department name in PDF headers and footers |
| `BRAND_LOGO` | File name of the logo in `data/uploads/`, used in PDFs and notifications |
| `BRAND_COLOR_1` | Primary brand colour |
| `BRAND_COLOR_2` | Secondary brand colour |
| `BRAND_COLOR_3` | Tertiary brand colour |

### Settings not exposed in the interface

These are only set in `config/__init__.py`. A save from the interface keeps them, except `COLLECTION_CACHE_INTERVAL`, which it drops so the default applies again. `SECRET_KEY` can also come from the environment, which takes precedence.

| Setting | Description |
|---|---|
| `SECRET_KEY` | Flask session secret, unique per installation |
| `STATE_FILE` | Path to the analyser state file |
| `DB_FILE` | Path to the SQLite database with the analyser log, audit log, organisations and SSO users |
| `LOG_FILE` | Path to the log file, rotated at 5 MB with three generations kept |
| `COLLECTION_CACHE_INTERVAL` | Minutes between data collection cache refreshes (15), dropped on a Settings save |
| `COLLECTION_SOURCES` | Rebuilt from the scraper and MISP servers on every load, do not edit |

The data collection cache is `data/collection_cache.db`, a fixed path.

### Background job settings

Where the background job state is kept, in Redis.

| Setting | Description |
|---|---|
| `JOB_REDIS_HOST` | Redis host (default `127.0.0.1`) |
| `JOB_REDIS_PORT` | Redis port (default `6379`) |
| `JOB_REDIS_DB` | Redis database number (default `0`) |
| `JOB_REDIS_USERNAME` | Username, when the instance uses ACLs |
| `JOB_REDIS_PASSWORD` | Password, if the instance requires one |
| `JOB_REDIS_KEY` | Start of the name of the hash the jobs are stored under (default `zsazsa:jobs`). zsazsa adds a code made from `SECRET_KEY`, so installs on one Redis do not see or clear each other's jobs. An install whose configuration was copied from another has the same `SECRET_KEY`: give it one of its own. Where `SECRET_KEY` is set in the environment only, give each install its own `JOB_REDIS_KEY` |

### Data collection sources

The Collection sources page (`/config/sources/`) has every source the analyser and data collection read: the scraper and the queue manual sources push into, the web search, web sources, other MISP servers, manual sources and IMAP mailboxes. Each MISP connection has **Test connection**, **Pull estimate** (how many events currently match) and **Show query**.

#### MISP scraper connection

The scraper is optional: turn Enabled off, or leave the URL and key empty.

| Field | Description |
|---|---|
| Enabled | Collect from the scraper at all (`MISP_SCRAPER_ENABLED`) |
| URL | Address of the misp-scraper MISP instance (`MISP_URL`) |
| API key | API key for it (`MISP_KEY`) |
| Verify TLS | Verify its TLS certificate (`MISP_VERIFYCERT`, on; see [Connections](#connections) for your own CA) |
| Max events | Most events pulled per run (`MISP_SCRAPER_LIMIT`) |
| Events from last (days) | Only events from the last N days (`MISP_SCRAPER_SINCE_DAYS`), 0 for no window |

**Without a scraper**, it is gone from Data collection, the PIR and GIR source lists and the dashboard, and its cached events go at the next refresh. Everything else keeps working, newsletters included, apart from sending their articles to be fetched. Keep the analyser's cron entry: it still reads the manual entries and other servers, and refreshes cached indicator feeds.

**Sizing.** The cache holds at most `MISP_SCRAPER_LIMIT` scraper events, newest first. When more match within `MISP_SCRAPER_SINCE_DAYS`, the oldest are left out and the Pipeline page marks the source "limit reached". Compare the pull estimate with the limit, and narrow the window or raise the limit.

#### Manual sources pushing to scraper

Part of the MISP scraper card. The newsletter import sends article links to misp-scraper over Redis. The scraper's `subscribe` service must listen on this Redis: a channel nobody listens on loses the links silently.

| Field | Description |
|---|---|
| Redis host | Host of the misp-scraper Redis (`SCRAPER_REDIS_HOST`) |
| Port | Redis port (`SCRAPER_REDIS_PORT`) |
| Password | Redis password, if required (`SCRAPER_REDIS_PASSWORD`) |
| Channel | Channel the scraper subscribes to (`SCRAPER_REDIS_CHANNEL`, default `urls`) |

#### Additional MISP servers

The "Other MISP servers" card has the servers in `MISP_SERVERS`, such as community servers, each with its own Save, power and delete buttons. Only published events are fetched. Disabling or deleting a server that a PIR or GIR names as a source asks for confirmation, as the reference stays.

| Field | Description |
|---|---|
| Label | Display name |
| ID | URL slug, generated from the label if left blank |
| URL | Address of the MISP server |
| API key | API key for it |
| Verify TLS | Verify its TLS certificate |
| Tags OR | Fetch events with any of these tags |
| Tags AND | Fetch events with all of these tags |
| Tags NOT | Exclude events with any of these tags |
| Organisation filter | Include only, or exclude, the given organisation UUIDs |
| Events from last (days) | How far back to look, by event date |
| Max events | Most events per query, and per analyser run |
| Analyse its events | The analyser reads this server's events that have a report. Off for a new server: their text then goes to the AI features, whatever their TLP, and to a cloud provider where the AI tab sets one |
| Allow adding reports to events | Offer AI summaries and indicator lookups as reports on this server's events. zsazsa adds one for your organisation only and publishes the event again without an e-mail, which on another organisation's event takes a site admin key. Off for a new server |
| Allow pushing extracted events | Offer this server in the push dialog of an article extracted into a MISP event. zsazsa adds the event with this server's key, or updates it when it was pushed before, and publishes it there only when the analyst asks and has the MISP publish permission. Off for a new server |
| Include zsazsa header and source | When an extracted event is pushed to this server, its "Original article" and "Diamond Model" reports start with a line in italics saying it was extracted with zsazsa, with a link to https://zsazsa-project.org/, and the event gets the tag `curation:source="zsazsa"`. zsazsa's own MISP keeps the reports as they are. Off for a new server |
| Enabled | Whether the server is active |

#### Manual collection sources

The "Manual sources" card has the sources an analyst follows by hand, such as a partner portal. Each is a `zsazsa-collection-source` event in the webapp MISP. Disabling or deleting one that a PIR or GIR uses asks for confirmation. A manual source marked **Our own** holds the organisation's own incidents and the detections of its SOC/CSIRT, entered as manual entries; a threat landscape report sets them apart as what hit the organisation.

| Field | Description |
|---|---|
| Name | Name in the PIR and GIR source lists |
| Owner | Person or team that monitors it |
| Location | URL, file path or physical location |
| Description | What it covers and why it matters |
| Source reliability | Admiralty scale rating, set as an `admiralty-scale:source-reliability` tag |

#### IMAP mailboxes

The mailboxes `run_imap_collector.py` polls for newsletters (see [Newsletter import in detail](#newsletter-import-in-detail)), stored in `IMAP_SOURCES`. A mailbox holds the connection:

| Field | Description |
|---|---|
| Mailbox name | Display name |
| IMAP host / Port / SSL | Connection to the mail server (default port 993 with SSL) |
| Folder | Folder to read (default `INBOX`) |
| Username / Password | Credentials (an app password where the provider requires one) |
| Enabled | Whether the mailbox is polled |

and one source per newsletter:

| Field | Description |
|---|---|
| Name | Display name, and the collection source of the events made from it |
| Parser | Newsletter parser for matched mail |
| Mode | `Automatic` (push the articles to the scraper) or `Manual review` (wait for an analyst) |
| Match subjects | Subject substrings, one per line |
| Match senders | Sender substrings, one per line, matched against the From header and a forwarded message's original sender |
| Reliability | Admiralty scale rating of the source |
| Enabled | Whether this source is applied |

"Test connection" opens the mailbox without reading or changing mail. A message is marked processed only once it has been archived, so a failure retries on the next run.

Subject and sender cannot prove a message is genuine. In automatic mode zsazsa only forwards links whose hosts resolve to public addresses, as it does for links pasted by hand; a newsletter with no such links waits for review. That check runs before the scraper fetches a link, so it cannot stop a redirect or DNS change from reaching an internal address. Restrict the scraper host's outbound access, and use `Manual review` for mailboxes external senders can reach.

#### Web search for missed stories

The web search asks Claude to search the web for recent articles the scraper's feeds did not deliver. It sends one query per focus point category, with the focus points and the scope items of the active PIRs and GIRs of that category, and asks for articles published in the last `WEB_SEARCH_HOURS` hours. Claude answers with links, and zsazsa keeps only those that were among the search results. A link the scraper's MISP already has, or one an earlier run found, is left out. The others go to the scraper over the scraper's Redis, as a newsletter's links do, under the data collection source `Web search`.

When the site of an article is one a feed already covers, the event also gets that feed's `scraper:data-collection-source` tag, spelled as on its existing events, and its `admiralty-scale:source-reliability` tag when its last ten events all agree on one. A feed whose events come from more than one site is not used for this. An article from a site without a feed of its own gets the reliability set on the card.

`run_web_search.py` starts the runs, from cron every hour or from Docker's `web-search` container, and runs only when one is due at `WEB_SEARCH_RUNS_PER_DAY`:

```
30 * * * * cd /var/www/MISP/misp-custom/zsazsa && venv/bin/python run_web_search.py
```

The web search needs the scraper, its Redis and an Anthropic API key. Anthropic bills the key for each search and for the tokens, separately from any Claude subscription. The card shows what a day costs at most at the saved limits, and each run in the run log on the Pipeline page says what it cost. **Preview the queries** shows what a run would send. **Sites the scraper could not fetch**, under the domains to leave out, lists the sites that refused the scraper an article the search sent in the last 30 days, and **Leave out** adds one to that list. The focus points and scope items always go to Anthropic; the questions of PIRs and RFIs and the topics of GIRs only when switched on.

| Field | Description |
|---|---|
| Enabled | Whether `run_web_search.py` runs (`WEB_SEARCH_ENABLED`, off) |
| Model | Claude model (`WEB_SEARCH_MODEL`, `claude-haiku-5-5`) |
| API key | Anthropic API key (`WEB_SEARCH_API_KEY`) |
| PIR questions | Also search for the question of each active PIR (`WEB_SEARCH_PIRS`, off) |
| GIR topics | Also search for the topic of each active GIR (`WEB_SEARCH_GIRS`, off) |
| RFI questions | Also search for the question of each open RFI (`WEB_SEARCH_RFIS`, off) |
| Runs a day | How often it runs (`WEB_SEARCH_RUNS_PER_DAY`, 2) |
| Last (hours) | How recent an article must be (`WEB_SEARCH_HOURS`, 48) |
| Searches a run | Most searches in one run (`WEB_SEARCH_MAX_SEARCHES_PER_RUN`, 30). The queries a run did not reach go first in the next |
| Searches a query | Most searches for one query (`WEB_SEARCH_MAX_SEARCHES_PER_QUERY`, 3) |
| Domains to leave out | Sites never searched, one per line (`WEB_SEARCH_BLOCKED_DOMAINS`) |
| Reliability of a site without a feed | Admiralty scale rating of an article from a site no feed covers (`WEB_SEARCH_RELIABILITY`, C), or none |

#### Web sources

Sites zsazsa reads in a format of their own, such as a JSON feed or a weekly digest of links. What zsazsa reads from each source is built in, in `webapp/web_sources.py`. The first is [Belgian Cyber Watch](https://belgianwatch.mygrc.eu/?lang=en), cyber incidents in Belgium and CERT-EU advisories, read from its JSON feed. The second is [CTO at NCSC](https://ctoatncsc.substack.com/), the weekly summary of the NCSC's CTO, read from its RSS feed. Each post gathers the stories of a week under sections such as Cyber threat intelligence and Vulnerability, and each story is a link of its own to the scraper, tagged with its section. The highlights before the first section and the footnotes are left out. The card has a row per source, which is off until it is switched on, and greyed out while it is off. Its name opens the site, and under it is the data collection tag its events have, which opens them on Data collection.

A source with a tick under Scraper sends the links it finds to the scraper, which fetches each article like any other. A new event gets the source's own `scraper:data-collection-source` tag, such as `scraper:data-collection-source:BelgianCyberWatch`, the tag all web sources share, `scraper:data-collection-source:web-source`, and the source's reliability, and it is dated the day the item was published. An article the scraper already has, from a feed or another source, is not sent: zsazsa adds the source's own tag and `web-source` to its event as local tags, and the event keeps its reliability. A source that adds the tags of its items, as Belgian Cyber Watch does with tags such as `incident` or `advisory`, gives its events those as `zsazsa:web-source-tag="incident"`. For CTO at NCSC, that is the section, such as `zsazsa:web-source-tag="vulnerability"`. A link is sent once: zsazsa keeps the links it sent or tagged, and tries one again only when nothing on the scraper's channel took it or its event could not be tagged. When the scraper's Redis does not answer, the rest of that source's links wait for the next run, rather than each waiting for Redis in turn. An item published longer ago than the analyser reads (`ANALYSER_MAX_EVENT_AGE_DAYS`, 7 days) is left out, and so is one on a site under "Domains to leave out", or a subdomain of one. That list is for all web sources, for a site such as one whose articles the scraper cannot read.

`run_web_sources.py` reads the sources that are on, from cron or from Docker's `web-sources` container, and each run is in the run log on the Pipeline page. It needs the scraper and its Redis:

```
45 * * * * cd /var/www/MISP/misp-custom/zsazsa && venv/bin/python run_web_sources.py
```

The choices are saved in `WEB_SOURCES`, by the id of each source, and the domains in `WEB_SOURCES_BLOCKED_DOMAINS`.

| Field | Description |
|---|---|
| Enabled | Whether the source is read (off) |
| Scraper | Whether its links go to the scraper. Set by the source, not on the card |
| Reliability | Admiralty scale rating of the source, or none. Each source has a default, marked in the list |
| Domains to leave out | Sites, one per line, whose links no web source sends, subdomains included. A pasted address keeps only its host (empty) |

## MISP model and tagging approach

Each record is one MISP event, with its data in a custom MISP object. The object templates are in `webapp/misp_objects/objects/`.

| Entity | MISP object |
|---|---|
| Stakeholder | zsazsa-stakeholder |
| PIR | zsazsa-pir |
| GIR | zsazsa-gir |
| RFI | zsazsa-rfi |
| Flash Intel Alert | zsazsa-flash-intel |
| Vulnerability advisory | zsazsa-vea |
| Daily briefing | zsazsa-daily-briefing |
| Threat landscape report | zsazsa-threat-landscape-report, and a zsazsa-tlr-entry per source in its dataset |
| Indicator feed | zsazsa-indicator-feed |
| Threat actor profile | zsazsa-threat-actor-profile |
| Campaign profile | zsazsa-campaign, and a zsazsa-campaign-source per source |
| Detection engineering request | zsazsa-detection-eng-request |
| Collection source | zsazsa-collection-source |
| Imported threat report | zsazsa-report-document, with the PDF, what was read from it and the manifest of its stories as attachments |
| A story of an imported threat report | a manual entry with zsazsa-report-story |

Every record also has a type tag, local like every tag in the `zsazsa:` namespace. The defaults are:

```
TAG_STAKEHOLDER  = zsazsa:type="stakeholder"
TAG_PIR          = zsazsa:type="pir"
TAG_GIR          = zsazsa:type="gir"
TAG_RFI          = zsazsa:type="rfi"
TAG_FLASH_INTEL  = zsazsa:ctiproduct="flash-intel"
TAG_VEA          = zsazsa:ctiproduct="vea"
TAG_BRIEFING     = zsazsa:ctiproduct="daily-briefing"
TAG_TLR          = zsazsa:ctiproduct="threat-landscape-report"
TAG_INDICATOR_FEED        = zsazsa:ctiproduct="indicator-feed"
TAG_THREAT_ACTOR_PROFILE  = zsazsa:ctiproduct="threat-actor-profile"
TAG_CAMPAIGN              = zsazsa:ctiproduct="campaign-profile"
TAG_DETECTION_ENG         = zsazsa:ctiproduct="detection-eng-request"
```

Every product and requirement page links to its MISP event's history.

A manual collection entry has a TLP tag, `zsazsa:source-type="manual"` and a local `zsazsa:source="<source-name>"` tag for its manual source. Galaxy scope tags are regular MISP tags, the description is a Markdown event report, and attachments are attachment attributes in the External analysis category.

Follow-up is the local tag `zsazsa:collection="follow-up"`, and a dismissed event has `zsazsa:event="dismiss"`; both names are configurable. Focus points are text attributes with the comment `zsazsa:fp` and the value `category|value`. One saved by an earlier version may end in `|notes`, which is ignored.

## Blog posts and further reading

[Create a daily threat briefing with zsazsa and MISP](https://www.misp-project.org/2026/06/08/zsazsa-create-a-daily-threat-briefing.html/) walks through producing a daily threat briefing, from source event triage to publishing.

[Turning a CVE into a vulnerability advisory with zsazsa and Flowintel](https://www.misp-project.org/2026/06/17/zsazsa-turning-cve-into-vulnerability-advisory-with-flowintel.html/) follows a CVE from data collection to an advisory and a Flowintel case.

[Getting intelligence products to your stakeholders](https://zsazsa-project.org/blog/how-notification-channels-work.html) explains how stakeholders, audiences and channels decide who receives a product.

[Managing recurring indicator feeds for your SOC and CSIRT](https://zsazsa-project.org/blog/manage-indicator-feeds.html) uses zsazsa as the central feed engine instead of separate export scripts.

# Why the name zsazsa

Officially, it is the cat.

![docs/zsazsa.png](docs/zsazsa.png)

Unofficially, if anyone asks in a meeting, you can pick one of these:

- Zonal Security Analysis for Zero-day Situation Awareness
- Zero-day Signal Analysis and Strategic Assessment
- Zenith Sentinel for Adversary Surveillance and Alerting
- Zettabyte Source Aggregation for Security Analytics
- Zero-latency Surveillance and Alerting for Security Analysts
- Zealous Search and Attribution for Strategic Analysis
- Zone-focused Scouting and Assessment for Security Assurance
- Zero-trust Scoring and Adversary Signal Assessment
