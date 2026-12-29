from datetime import datetime, timezone
from urllib.parse import quote

from flask import Blueprint, Response

from webapp import audit, misp_store, org_store, requirement_markdown
from webapp.models import subscribed_products

bp = Blueprint("export", __name__)


def _fmt_date(d):
    return d.strftime("%Y-%m-%d") if d else "-"


def _pirs_markdown():
    pirs = misp_store.list_pirs()
    girs = misp_store.list_girs() if any(p.linked_gir_uuids for p in pirs) else []
    return requirement_markdown.export("pir", pirs, misp_store.list_stakeholders(), girs)


def _taps_markdown():
    taps = misp_store.list_threat_actor_profiles()
    lines = [
        "# Threat actor profiles",
        f"Exported: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
    ]
    for tap in taps:
        lines += [f"## {tap.tap_id}: {tap.title or '(untitled)'}", ""]
        if tap.summary:
            lines += [tap.summary, ""]
        lines += [
            f"**State:** {tap.status}",
            f"**TLP:** {tap.tlp.upper()}",
            f"**Published:** {_fmt_date(tap.published_at)}",
            f"**Author:** {tap.author or '-'}",
        ]
        if tap.audience:
            lines.append(f"**Audience:** {tap.audience}")
        if tap.review_date:
            lines.append(f"**Next review:** {_fmt_date(tap.review_date)}")

        # The export cannot draw the Diamond Model the profile page shows, so the
        # groups that feed it are named after its corners instead.
        for heading, fields in (
            ("Actor (Diamond: Adversary)",
             (("Threat actors", ", ".join(tap.threat_actors)),
              ("Actor types", ", ".join(tap.actor_types)),
              ("Synonyms", tap.synonyms),
              ("Suspected origin", tap.suspected_origin),
              ("Motivation", tap.motivation),
              ("Sponsorship", tap.sponsorship))),
            ("Capability (Diamond: Capability)",
             (("Capabilities", tap.capabilities),
              ("Mode of operation", tap.mode_of_operation),
              ("MITRE ATT&CK techniques", ", ".join(tap.mitre_attack_techniques)))),
            ("Infrastructure (Diamond: Infrastructure)",
             (("Infrastructure", tap.infrastructure),)),
            ("Victim (Diamond: Victim)",
             (("Geographic scope", ", ".join(tap.geographic_scope)),
              ("Sectors", ", ".join(tap.sectors)),
              ("Threat types", ", ".join(tap.threat_types)),
              ("Time frame", tap.time_frame),
              ("Technology", ", ".join(tap.technology)),
              ("Vendor", ", ".join(tap.vendor)))),
            ("Assessment",
             (("Attribution rationale", tap.attribution_rationale),
              ("Assessment confidence", tap.assessment_confidence),
              ("Origin confidence", tap.origin_confidence),
              ("Source reliability", tap.source_reliability),
              ("Source credibility", tap.source_credibility))),
            ("Recommendations",
             (("Prevention", tap.rec_prevention),
              ("Detection", tap.rec_detection),
              ("Response", tap.rec_response))),
        ):
            written = [f"- {label}: {value}" for label, value in fields if value]
            if written:
                lines += ["", f"### {heading}", ""] + written

        if tap.external_references:
            lines += ["", "### References", ""]
            lines += [f"- {ref}" for ref in tap.external_references]
        lines += ["", f"**In MISP:** {tap.misp_url}", "", "---", ""]
    return "\n".join(lines)


def _girs_markdown():
    return requirement_markdown.export("gir", misp_store.list_girs(), misp_store.list_stakeholders())


def _rfis_markdown():
    rfis = misp_store.list_rfis()
    lines = [
        "# Requests for Information",
        f"Exported: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
    ]
    for rfi in rfis:
        lines += [f"## {rfi.rfi_id}", "", f"**Question:** {rfi.question}", ""]
        if rfi.context:
            lines += [f"**Context:** {rfi.context}", ""]
        lines += [
            f"**Priority:** {rfi.priority}",
            f"**Status:** {rfi.status}",
            f"**Requester:** {rfi.requester_name or '-'}" + (f" ({rfi.requester_team})" if rfi.requester_team else ""),
            f"**Stakeholder:** {rfi.owner_name or '-'}",
            f"**Assigned analyst:** {rfi.assigned_analyst or '-'}",
            f"**Due date:** {_fmt_date(rfi.due_date)}",
        ]
        if rfi.output_format_list:
            fmts = ", ".join(f"{item['format']} (TLP:{item['tlp'].upper()})" for item in rfi.output_format_list)
            lines.append(f"**Output formats:** {fmts}")
        if rfi.response:
            lines += ["", "**Response:**", "", rfi.response]
        if any([rfi.feedback_requirement_met, rfi.feedback_on_time, rfi.feedback_usefulness, rfi.feedback_suggestions]):
            lines += ["", "**Feedback:**"]
            if rfi.feedback_requirement_met:
                lines.append(f"- Met the requirement: {rfi.feedback_requirement_met}")
            if rfi.feedback_on_time:
                lines.append(f"- Delivered on time: {rfi.feedback_on_time}")
            if rfi.feedback_usefulness:
                lines.append(f"- Usefulness: {rfi.feedback_usefulness}")
            if rfi.feedback_suggestions:
                lines.append(f"- Suggestions: {rfi.feedback_suggestions}")
        lines += ["", "---", ""]
    return "\n".join(lines)


def stakeholders_markdown(stakeholders, pirs, girs):
    """The stakeholders, with the PIRs and GIRs they own among ``pirs`` and ``girs``."""
    org_map = org_store.org_map()
    lines = [
        "# Stakeholders",
        f"Exported: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        "",
    ]
    for s in stakeholders:
        lines += [
            f"## {s.name}",
            "",
            f"**Role:** {s.role or '-'}",
            f"**Organisation:** {org_map.get(s.organization, s.organization) or '-'}",
        ]
        contacts = list(getattr(s, "contacts", []) or [])
        if contacts:
            rendered_contacts = []
            for contact in contacts:
                value = (contact.get("value") or "").strip()
                if not value:
                    continue
                prefix = f"{contact.get('type')}: " if contact.get("type") else ""
                suffix = " (preferred)" if contact.get("preferred") else ""
                rendered_contacts.append(f"{prefix}{value}{suffix}")
            if rendered_contacts:
                lines.append(f"**Contacts:** {', '.join(rendered_contacts)}")
        lines.append(f"**TLP clearance:** TLP:{s.tlp_clearance.upper()}")
        products = subscribed_products(s)
        if products:
            lines += ["", f"**Products subscribed:** {', '.join(products)}"]
        owned_pirs = [p for p in pirs if p.owner_uuid == s.uuid]
        owned_girs = [g for g in girs if g.owner_uuid == s.uuid]
        if owned_pirs:
            lines += ["", "**Owned PIRs:**"]
            for pir in owned_pirs:
                lines.append(f"- {pir.pir_id}: {pir.question[:100]}")
        if owned_girs:
            lines += ["", "**Owned GIRs:**"]
            for gir in owned_girs:
                lines.append(f"- {gir.gir_id}: {gir.topic}")
        if s.notes:
            lines += ["", f"**Notes:** {s.notes}"]
        lines += ["", "---", ""]
    return "\n".join(lines)


def _dl(content, filename):
    return Response(
        content,
        mimetype="text/markdown",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(filename)}"},
    )


@bp.route("/pirs")
def pirs():
    ts = datetime.now(timezone.utc).strftime("%Y%m%d")
    audit.record("export", "pirs", details=f"pirs-{ts}.md")
    return _dl(_pirs_markdown(), f"pirs-{ts}.md")


@bp.route("/girs")
def girs():
    ts = datetime.now(timezone.utc).strftime("%Y%m%d")
    audit.record("export", "girs", details=f"girs-{ts}.md")
    return _dl(_girs_markdown(), f"girs-{ts}.md")


@bp.route("/rfis")
def rfis():
    ts = datetime.now(timezone.utc).strftime("%Y%m%d")
    audit.record("export", "rfis", details=f"rfis-{ts}.md")
    return _dl(_rfis_markdown(), f"rfis-{ts}.md")


@bp.route("/threat-actor-profiles")
def threat_actor_profiles():
    ts = datetime.now(timezone.utc).strftime("%Y%m%d")
    audit.record("export", "threat-actor-profiles", details=f"threat-actor-profiles-{ts}.md")
    return _dl(_taps_markdown(), f"threat-actor-profiles-{ts}.md")


@bp.route("/stakeholders")
def stakeholders():
    ts = datetime.now(timezone.utc).strftime("%Y%m%d")
    audit.record("export", "stakeholders", details=f"stakeholders-{ts}.md")
    text = stakeholders_markdown(misp_store.list_stakeholders(), misp_store.list_pirs(), misp_store.list_girs())
    return _dl(text, f"stakeholders-{ts}.md")
