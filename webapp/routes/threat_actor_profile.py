"""Threat actor profile product: analyst write-ups of a threat actor combining
the MISP threat-actor galaxy with the analyst's own investigation."""

import base64
import hmac
import logging
from datetime import date, datetime, timezone
from hashlib import sha256

from flask import Blueprint, Response, current_app, flash, jsonify, redirect, render_template, request, url_for

import config
from webapp import audit, branding, misp_session, misp_store, notify_jobs
from webapp.rate_limit import rate_limited
from webapp.diamond import render_diamond_png
from webapp.models import STAKEHOLDER_ROLES, TLP_LEVELS
from webapp.utils import (TLP_NAMES, matching, nest_headings, ordered_counts, review_answer, sort_products,
                          tlp_counts, tlp_of)
from notifier import dispatcher

logger = logging.getLogger(__name__)

bp = Blueprint("threat_actor_profile", __name__, url_prefix="/products/threat-actor-profile")

PRODUCT_NAME = "Threat actor profile"
STATES = ["Draft", "Published"]


def _form_data(form, tap_id=""):
    return {
        "tap_id": tap_id,
        "title": (form.get("title") or "").strip(),
        "summary": (form.get("summary") or "").strip(),
        "threat_actors": [v.strip() for v in form.getlist("threat_actors") if v.strip()],
        "audience": ", ".join(form.getlist("audience")),
        "tlp": form.get("tlp", "amber"),
        "linked_pir_uuid": (form.get("linked_pir_uuid") or "").strip(),
        "source_reliability": (form.get("source_reliability") or "").strip(),
        "source_credibility": (form.get("source_credibility") or "").strip(),
        "attribution_rationale": (form.get("attribution_rationale") or "").strip(),
        "assessment_confidence": (form.get("assessment_confidence") or "").strip(),
        "review_date": (form.get("review_date") or "").strip(),
        "actor_types": form.getlist("actor_types"),
        "synonyms": (form.get("synonyms") or "").strip(),
        "suspected_origin": (form.get("suspected_origin") or "").strip(),
        "origin_confidence": (form.get("origin_confidence") or "").strip(),
        "motivation": (form.get("motivation") or "").strip(),
        "sponsorship": (form.get("sponsorship") or "").strip(),
        "capabilities": (form.get("capabilities") or "").strip(),
        "mode_of_operation": (form.get("mode_of_operation") or "").strip(),
        "infrastructure": (form.get("infrastructure") or "").strip(),
        "rec_prevention": (form.get("rec_prevention") or "").strip(),
        "rec_detection": (form.get("rec_detection") or "").strip(),
        "rec_response": (form.get("rec_response") or "").strip(),
        "indicator_feeds": form.getlist("indicator_feeds"),
        "geographic_scope": form.getlist("geographic_scope"),
        "sectors": form.getlist("sectors"),
        "mitre_attack_techniques": form.getlist("mitre_attack_techniques"),
        "threat_types": form.getlist("threat_types"),
        "time_frame": (form.get("time_frame") or "").strip(),
        "technology": form.getlist("technology"),
        "vendor": form.getlist("vendor"),
        "external_references": [r.strip() for r in misp_store._split_lines(form.get("external_references")) if r.strip()],
        "feedback_deadline": (form.get("feedback_deadline") or "").strip(),
        "author": (form.get("author") or "").strip(),
    }


def _linked_feeds(tap):
    """The indicator feeds a profile links to, skipping any that were deleted."""
    return [f for f in (misp_store.get_indicator_feed(u) for u in tap.indicator_feeds) if f]


def _form_context(tap=None, opened="", half_saved=False, outdated_url=""):
    """What the form page needs. ``opened`` is the digest of the profile the
    values on the form were based on, ``half_saved`` whether MISP may hold a part
    of an earlier save, ``outdated_url`` where the newer one is."""
    return {
        "tap": tap,
        "opened": opened,
        "half_saved": half_saved,
        "outdated_url": outdated_url,
        "audiences": misp_store.FIA_AUDIENCES,
        "tlp_levels": TLP_LEVELS,
        "reliabilities": misp_store.FIA_RELIABILITIES,
        "credibilities": misp_store.FIA_CREDIBILITIES,
        "threat_actor_items": misp_store.galaxy_threat_actors(),
        "threat_actor_types": getattr(config, "THREAT_ACTOR_TYPES", []),
        "estimative_confidence": misp_store.ESTIMATIVE_CONFIDENCE,
        "geo_items": misp_store.galaxy_geography(),
        "galaxy_sectors": misp_store.galaxy_sectors(),
        "galaxy_mitre_attack": misp_store.galaxy_mitre_attack_patterns(),
        "pirs": misp_store.list_selectable_pirs(tap.linked_pir_uuid if tap else ""),
        "feeds": misp_store.list_indicator_feeds(),
    }


@bp.route("/")
def review():
    state_filter = (request.args.get("state") or "").strip()
    tlp_filter = (request.args.get("tlp") or "").strip()
    audience_filter = (request.args.get("audience") or "").strip()
    sort = (request.args.get("sort") or "").strip()
    direction = (request.args.get("dir") or "asc").strip()
    all_taps = misp_store.list_threat_actor_profiles()
    tests = {}
    if state_filter:
        tests["state"] = lambda t: t.status == state_filter
    if tlp_filter:
        tests["tlp"] = lambda t: tlp_of(t) == tlp_filter
    if audience_filter:
        tests["audience"] = lambda t: misp_store.has_audience(t, audience_filter)
    taps = sort_products(matching(all_taps, tests), sort, direction)
    return render_template(
        "threat_actor_profile/review.html",
        taps=taps,
        state_filter=state_filter,
        states=STATES,
        state_counts=ordered_counts((t.status for t in matching(all_taps, tests, skip="state")), STATES),
        tlp_filter=tlp_filter,
        audience_filter=audience_filter,
        tlp_choices=TLP_NAMES,
        audience_choices=STAKEHOLDER_ROLES,
        tlp_counts=tlp_counts(matching(all_taps, tests, skip="tlp")),
        audience_counts=misp_store.audience_counts(matching(all_taps, tests, skip="audience")),
        can_publish=misp_session.current_user_can_publish(),
        sort=sort,
        dir=direction,
    )


@bp.route("/galaxy-enrich", methods=["POST"])
def galaxy_enrich():
    """Return threat-actor galaxy context for the selected actors, for the
    'Complete profile with MISP galaxy data' button to fill the form fields."""
    actors = request.form.getlist("threat_actors")
    data = misp_store.galaxy_enrichment(actors)
    return jsonify({
        "capabilities": data["capabilities"],
        "mode_of_operation": data["mode_of_operation"],
        "synonyms": data["synonyms"],
        "refs": data["refs"],
        "suspected_origin": data["suspected_origin"],
        "motivation": data["motivation"],
        "sponsorship": data["sponsorship"],
        "geographic_scope": data["geographic_scope"],
        "sectors": data["sectors"],
        # The text itself is written server-side as a note when the profile is
        # saved, so the page only needs to know which actors will produce one.
        "victimology_actors": [actor for actor, _text in data["victimology"]],
    })


@bp.route("/recipients-preview", methods=["POST"])
def recipients_preview():
    """Render the recipients preview for the audience/TLP currently selected on
    the form, before the profile is saved."""
    tlp = request.form.get("tlp", "amber")
    audience = ", ".join(request.form.getlist("audience"))
    return _recipients_fragment(tlp, audience)


@bp.route("/<string:id>/recipients")
def recipients_fragment(id):
    """Recipients preview for a saved profile, loaded by the review page button."""
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None:
        return "Threat actor profile not found", 404
    return _recipients_fragment(tap.tlp, tap.audience)


def _recipients_fragment(tlp: str, audience: str):
    return render_template("_recipients_preview.html", product_label=PRODUCT_NAME,
                           recipients=misp_store.recipient_preview(PRODUCT_NAME, tlp, audience),
                           tlp_label=tlp, audience_label=audience)


@bp.route("/new", methods=["GET", "POST"])
def new():
    if request.method == "POST":
        data = _form_data(request.form)
        errors = misp_store.tap_field_errors(data)
        if errors:
            for e in errors:
                flash(e, "warning")
            return render_template("threat_actor_profile/form.html",
                                   **_form_context(), form_values=data)
        try:
            # create_threat_actor_profile allocates the tap_id into data.
            uuid = misp_store.create_threat_actor_profile(data)
        except Exception as exc:
            logger.exception("Could not create threat actor profile")
            flash(f"Could not create the profile: {exc}", "warning")
            return render_template("threat_actor_profile/form.html",
                                   **_form_context(), form_values=data)
        audit.record("create", "threat-actor-profile", entity_id=uuid, entity_label=data["tap_id"])
        flash(f"{data['tap_id']} created.", "success")
        return redirect(url_for("threat_actor_profile.detail", id=uuid))
    return render_template("threat_actor_profile/form.html", **_form_context(), form_values=None)


@bp.route("/<string:id>/pdf")
def pdf(id):
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None:
        return "Threat actor profile not found", 404
    diamond_b64 = base64.b64encode(render_diamond_png(tap)).decode("ascii")
    pir = misp_store.get_pir(tap.linked_pir_uuid) if tap.linked_pir_uuid else None
    linked_feeds = _linked_feeds(tap)
    html = render_template("threat_actor_profile/pdf.html", tap=tap,
                           css_url=branding.pdf_css_url(), brand=branding.brand(),
                           diamond_b64=diamond_b64, pir=pir, linked_feeds=linked_feeds)
    try:
        pdf_bytes = branding.render_pdf(html)
    except Exception as exc:
        logger.warning("pdf: weasyprint failed for %s: %s", id, exc)
        return "The PDF could not be made.", 500
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{tap.tap_id}.pdf"'},
    )


def _diamond_signature(uuid):
    """The signature that lets a Diamond Model image URL work without a session:
    an HMAC of the profile UUID under the app's secret key. Only a notification
    has one, and it cannot be turned into the URL of another profile."""
    key = current_app.config["SECRET_KEY"].encode()
    return hmac.new(key, f"diamond:{uuid}".encode(), sha256).hexdigest()


@bp.route("/<string:id>/diamond.png")
@rate_limited("tap_diamond_png", limit=30, window_s=60)
def diamond_png(id):
    """Serve the Diamond Model of a published profile as a PNG, without a session.

    Mattermost and the chat clients showing a notification fetch it by image
    URL, so the URL is signed instead (see _diamond_signature). It is
    checked before MISP is asked, and every refusal is the same 404, so the
    route tells nothing about which events exist.

    Rate limited like the other route that reaches MISP without a session: each
    signed call costs an event fetch and an image render."""
    signature = request.args.get("sig", "")
    if not (misp_store._UUID_RE.fullmatch(id)
            and hmac.compare_digest(signature.encode(), _diamond_signature(id).encode())):
        return "Threat actor profile not found", 404
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None or tap.status != "Published":
        return "Threat actor profile not found", 404
    return Response(render_diamond_png(tap), mimetype="image/png")


@bp.route("/<string:id>")
def detail(id):
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None:
        return "Threat actor profile not found", 404
    recipients = misp_store.recipient_preview(PRODUCT_NAME, tap.tlp, tap.audience)
    pir = misp_store.get_pir(tap.linked_pir_uuid) if tap.linked_pir_uuid else None
    feedback = misp_store.list_product_feedback(tap.uuid)
    linked_feeds = _linked_feeds(tap)
    return render_template("threat_actor_profile/detail.html",
                           tap=tap, recipients=recipients, pir=pir, feedback=feedback,
                           linked_feeds=linked_feeds,
                           can_publish=misp_session.current_user_can_publish())


@bp.route("/<string:id>/edit", methods=["GET", "POST"])
def edit(id):
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None:
        return "Threat actor profile not found", 404
    if tap.status == "Published":
        flash("Published profiles cannot be edited.", "warning")
        return redirect(url_for("threat_actor_profile.detail", id=id))
    if request.method == "POST":
        data = _form_data(request.form, tap_id=tap.tap_id)
        opened, half_saved = request.form.get("opened", ""), request.form.get("half_saved") == "true"
        errors = misp_store.tap_field_errors(data)
        if errors:
            for e in errors:
                flash(e, "warning")
            return render_template("threat_actor_profile/form.html",
                                   **_form_context(tap, opened, half_saved), form_values=data)
        try:
            misp_store.update_threat_actor_profile(id, data, opened=opened)
        except misp_store.ProductChanged:
            newer = url_for("threat_actor_profile.edit", id=id)
            return render_template("threat_actor_profile/form.html",
                                   **_form_context(tap, opened, half_saved, newer), form_values=data), 409
        except Exception as exc:
            logger.exception("Could not update threat actor profile %s", id)
            flash(f"Could not update the profile: {exc}", "warning")
            opened, half_saved = misp_store.digest_to_retry(
                opened, half_saved, tap, misp_store.get_threat_actor_profile, misp_store.threat_actor_profile_digest)
            return render_template("threat_actor_profile/form.html",
                                   **_form_context(tap, opened, half_saved), form_values=data)
        audit.record("update", "threat-actor-profile", entity_id=id, entity_label=tap.tap_id)
        flash(f"{tap.tap_id} updated.", "success")
        return redirect(url_for("threat_actor_profile.detail", id=id))
    opened = misp_store.threat_actor_profile_digest(tap)
    return render_template("threat_actor_profile/form.html", **_form_context(tap, opened), form_values=None)


@bp.route("/<string:id>/publish", methods=["POST"])
def publish(id):
    return_url = (url_for("threat_actor_profile.review") if request.form.get("return_to") == "review"
                  else url_for("threat_actor_profile.detail", id=id))
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None:
        return "Threat actor profile not found", 404
    if tap.status == "Published":
        return review_answer(return_url, [("warning", f"{tap.tap_id} is already published.")])
    if not misp_session.current_user_can_publish():
        return review_answer(return_url, [("warning", misp_session.publish_denied_message())])
    if not (tap.audience or "").strip():
        return review_answer(return_url, [("warning", "A target audience is required before publishing. "
                                                      "Edit the profile and select an audience first.")])
    try:
        in_misp = misp_store.publish_threat_actor_profile(id)
    except Exception as exc:
        return review_answer(return_url, [("warning", f"Could not publish: {exc}")])
    messages = [("success", f"{tap.tap_id} published.")]
    if not in_misp:
        messages.append(("warning", misp_store.MISP_NOT_PUBLISHED))
    audit.record_review("publish", "threat-actor-profile", id, tap.tap_id)
    # The date publish_threat_actor_profile stored, which the list shows.
    return review_answer(return_url, messages, "Published", published=date.today().isoformat())


@bp.route("/<string:id>/notify", methods=["POST"])
def notify(id):
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None:
        return "Threat actor profile not found", 404
    if tap.status != "Published":
        flash("Publish the profile before notifying recipients.", "warning")
        return redirect(url_for("threat_actor_profile.detail", id=id))
    # Notifying reaches the same recipients as publishing, so it takes the same right.
    if not misp_session.current_user_can_publish():
        flash(misp_session.publish_denied_message("notify recipients"), "warning")
        return redirect(url_for("threat_actor_profile.detail", id=id))
    # By UUID rather than the id in this URL, which may be a numeric event id:
    # the image route takes UUIDs only.
    diamond_url = url_for("threat_actor_profile.diamond_png", id=tap.uuid,
                          sig=_diamond_signature(tap.uuid), _external=True)
    # Resolved here rather than on the job thread: only the request knows the
    # app's external address.
    preview_url = url_for("threat_actor_profile.detail", id=id, _external=True)

    def deliver(log):
        profile = misp_store.get_threat_actor_profile(id)
        if profile is None:
            return False, "the profile could not be loaded"
        recipients = misp_store.eligible_recipients(PRODUCT_NAME, profile.tlp, profile.audience)
        pir = misp_store.get_pir(profile.linked_pir_uuid) if profile.linked_pir_uuid else None
        markdown = _markdown(profile, pir) + _linked_feeds_markdown(profile)
        # Last, so it sits below any embedded feed rather than in front of one.
        markdown += f"\n[Open profile]({preview_url})\n"
        log(f"{len(recipients)} eligible recipient(s).")
        summary = dispatcher.send_threat_actor_profile(
            profile, markdown, recipients,
            diamond_png=render_diamond_png(profile), diamond_url=diamond_url)
        ok, detail = dispatcher.delivery_outcome(summary)
        log(f"Channels: {detail}.")
        return ok, detail

    notify_jobs.start(
        "notify-tap", f"{tap.tap_id} delivery", deliver,
        entity_type="threat-actor-profile", entity_id=id, entity_label=tap.tap_id,
        user=misp_session.current_user_email(),
    )
    flash(f"{tap.tap_id} delivery started; the job badge reports the result.", "info")
    return redirect(url_for("threat_actor_profile.detail", id=id))


@bp.route("/<string:id>/delete", methods=["POST"])
def delete(id):
    tap = misp_store.get_threat_actor_profile(id)
    label = tap.tap_id if tap else id
    if tap and tap.status == "Published":
        flash("Published profiles cannot be deleted.", "warning")
        return redirect(url_for("threat_actor_profile.detail", id=id))
    try:
        misp_store.delete_threat_actor_profile(id)
        audit.record("delete", "threat-actor-profile", entity_id=id, entity_label=label)
        flash(f"{label} deleted.", "info")
    except Exception as exc:
        flash(f"Could not delete: {exc}", "warning")
    return redirect(url_for("threat_actor_profile.review"))


@bp.route("/<string:id>/feedback", methods=["POST"])
def add_feedback(id):
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None:
        return "Threat actor profile not found", 404
    author = request.form.get("author", "").strip()
    rating = request.form.get("rating", "").strip()
    comment = request.form.get("comment", "").strip()
    try:
        in_misp = misp_store.add_product_feedback(tap.uuid, author, rating, comment,
                                                    published=tap.published)
        audit.record("create", "threat-actor-profile-feedback", entity_id=id, entity_label=tap.tap_id)
        flash("Feedback recorded.", "success")
        if not in_misp:
            flash(misp_store.MISP_NOT_PUBLISHED, "warning")
    except Exception as exc:
        flash(f"Could not record feedback: {exc}", "warning")
    return redirect(url_for("threat_actor_profile.detail", id=id))


@bp.route("/<string:id>/notes", methods=["POST"])
def note_add(id):
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None:
        return "Threat actor profile not found", 404
    title = (request.form.get("note_title") or "").strip()
    content = (request.form.get("note_content") or "").strip()
    if not title:
        flash("Note title is required.", "warning")
        return redirect(url_for("threat_actor_profile.edit", id=id))
    try:
        misp_store.add_rfi_note(id, title, content)
        audit.record("update", "threat-actor-profile", entity_id=id, entity_label=tap.tap_id)
        flash(f"Note '{title}' added.", "success")
    except Exception as exc:
        flash(f"Could not add note: {exc}", "warning")
    return redirect(url_for("threat_actor_profile.edit", id=id))


@bp.route("/<string:id>/notes/<string:report_id>/delete", methods=["POST"])
def note_delete(id, report_id):
    tap = misp_store.get_threat_actor_profile(id)
    if tap is None or not any(str(n.id) == report_id for n in tap.notes):
        return "Note not found", 404
    label = tap.tap_id
    try:
        misp_store.delete_rfi_note(report_id)
        audit.record("update", "threat-actor-profile", entity_id=id, entity_label=label)
        flash("Note deleted.", "success")
    except Exception as exc:
        flash(f"Could not delete note: {exc}", "warning")
    return redirect(url_for("threat_actor_profile.edit", id=id))


def _one_line(value):
    """Collapse a value onto one line, as a metadata row must stay on its own."""
    return " ".join(str(value or "").split())


def _markdown(tap, pir=None):
    """Build the notification body for a threat actor profile.

    The PDF is the reference: the same metadata, sections and order, so a
    stakeholder reading the mail misses nothing the PDF would have told them.
    The metadata rows run without a break under the title, which is what lets the
    e-mail renderer lift them into its meta grid. Empty fields are left out rather
    than printed blank. The Diamond Model is not in here: each channel sends the
    image its own way."""
    def get(name, default=""):
        return getattr(tap, name, default) or default

    created = get("created_at", None)
    review = get("review_date", None)
    meta = [
        ("ID", tap.tap_id),
        ("Date", (created or datetime.now(timezone.utc)).strftime("%Y-%m-%d")),
        ("Author", get("author")),
        ("Classification", f"TLP:{tap.tlp.upper()}"),
        ("Assessment confidence", get("assessment_confidence").capitalize()),
        ("Review date", review.strftime("%Y-%m-%d") if review else ""),
        ("Threat actors", ", ".join(get("threat_actors", []))),
        ("Audience", get("audience")),
        ("Linked PIR", f"{pir.pir_id}: {pir.question or ''}" if pir else ""),
    ]
    lines = [f"# {tap.title}", ""]
    lines += [f"**{label}:** {_one_line(value)}" for label, value in meta if _one_line(value)]
    lines.append("")
    if tap.summary:
        lines += ["## Summary", "", nest_headings(tap.summary), ""]

    origin = get("suspected_origin")
    if origin and get("origin_confidence"):
        origin += f" ({get('origin_confidence').capitalize()} confidence)"
    rows = [(label, value) for label, value in
            (("Type", ", ".join(get("actor_types", []))),
             ("Synonyms", get("synonyms")),
             ("Suspected origin", origin),
             ("Motivation", get("motivation")),
             ("Sponsorship", get("sponsorship"))) if value]
    blocks = [(label, value) for label, value in
              (("Capabilities", get("capabilities")),
               ("Mode of operation", get("mode_of_operation")),
               ("Infrastructure", get("infrastructure"))) if value]
    if rows or blocks:
        lines += ["## Threat actor details", ""]
        for label, value in rows:
            lines += [f"**{label}:** {value}", ""]
        for label, value in blocks:
            lines += [f"**{label}:**", "", nest_headings(value), ""]

    if tap.attribution_rationale:
        lines += ["## Attribution", "", nest_headings(tap.attribution_rationale), ""]

    scope = [(label, ", ".join(values)) for label, values in
             (("Geographic scope", get("geographic_scope", [])),
              ("Sector", get("sectors", [])),
              ("Techniques", misp_store.mitre_technique_labels(get("mitre_attack_techniques", []))),
              ("Threat types", get("threat_types", [])),
              ("Time frame", [get("time_frame")] if get("time_frame") else []),
              ("Technology", get("technology", [])),
              ("Vendor", get("vendor", []))) if values]
    if scope:
        lines += ["## Scope", ""]
        for label, value in scope:
            lines += [f"**{label}:** {value}", ""]

    # The part a reader is meant to act on, and the only route by which a
    # detection rule attached to the profile reaches them.
    written = [(label, value) for label, value in
               (("Prevention", tap.rec_prevention),
                ("Detection", tap.rec_detection),
                ("Response", tap.rec_response)) if value]
    if written:
        lines += ["## Recommendations", ""]
        for label, value in written:
            lines += [f"**{label}:**", "", nest_headings(value), ""]

    references = [r for r in get("external_references", []) if r.strip()]
    if references:
        lines += ["## References", ""] + [f"- {r}" for r in references] + [""]
    return "\n".join(lines)


def _linked_feeds_markdown(tap):
    """Embed each linked indicator feed (name, description, CSV) into the product
    so it travels inside the notification rather than as a separate attachment.
    A feed classified above the profile is named and left out.

    A feed runs with its own limit here, as it does everywhere else, so one that
    matches more than it shows says so rather than arriving short. A feed that
    could not be read says that too: the stakeholder would otherwise read an
    outage as a feed with nothing in it."""
    lines = []
    for feed in _linked_feeds(tap):
        # Everyone the profile reaches is cleared for its TLP, not the feed's.
        if not misp_store._tlp_cleared(tap.tlp, feed.tlp):
            lines += ["", f"*{feed.feed_id} is left out: it is TLP:{feed.tlp.upper()}, above this "
                          f"profile's TLP:{tap.tlp.upper()}.*", ""]
            continue
        lines += ["", f"## Indicator feed: {feed.name}", ""]
        if feed.description:
            lines += [feed.description, ""]
        query = feed.query or {}
        try:
            rows = misp_store.search_indicators(query, server_ids=query.get("servers"))
        except Exception as exc:
            logger.warning("Could not read feed %s for TAP %s: %s", feed.feed_id, tap.tap_id, exc)
            lines += ["*This feed could not be read from MISP when the product was made.*", ""]
            continue
        # An empty result still renders a CSV header row, which reads as a feed
        # whose columns are all that is left of it.
        body = misp_store.indicator_csv_text(rows).strip() if rows else "(no indicators)"
        lines += ["```", body, "```", ""]
        if len(rows) >= misp_store.indicator_limit(query):
            lines += [f"*The feed's limit of {len(rows)} indicators was reached, "
                      f"so more may match than are listed here.*", ""]
    return "\n".join(lines)
