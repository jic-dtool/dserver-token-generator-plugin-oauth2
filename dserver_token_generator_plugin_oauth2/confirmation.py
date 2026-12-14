"""Confirming the creator of a dataset with the identity provider.

The user opens ``GET /auth/oauth2/confirm?uri=<dataset URI>`` in a web
browser and is sent through the identity provider with the nonce of the
dataset. The provider authenticates the user and returns an ID token that
carries the nonce: a statement, signed by the provider, that the holder of
the identity confirmed being the creator of this dataset. The callback
stores the token in the dataset.

No login at dserver is needed, and none results: the token itself proves
who is confirming, and only a token for the identity the dataset names as
its creator is accepted.
"""

import logging
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from flask import jsonify, redirect, request, session

from . import blueprint as _blueprint
from . import identity
from .blueprint import get_config, is_safe_return_url, oauth2_bp

logger = logging.getLogger(__name__)

SESSION_KEY = "oauth2_confirmation"
# Query parameter of the page the user returns to: "confirmed" or "failed".
RESULT_PARAMETER = "creator_confirmation"


def _with_result(url, result):
    """Return the URL with the outcome of the confirmation in its query."""
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if k != RESULT_PARAMETER]
    query.append((RESULT_PARAMETER, result))
    return urlunsplit(parts._replace(query=urlencode(query)))


@oauth2_bp.route("/confirm")
def confirm():
    """
    Confirm being the creator of a dataset with the identity provider.

    Redirects to the identity provider, and from there back to `next` with
    the query parameter `creator_confirmation` set to `confirmed` or
    `failed`.

    Query Parameters:
        uri: URI of the dataset
        next: URL to return to afterwards (optional)
    """
    from dservercore import UnknownURIError, ValidationError
    from dservercore.identity import creator_confirmation_nonce

    config = get_config()
    if not identity.provider_signs_confirmations():
        return jsonify({
            "error": "not_supported",
            "message": "The identity provider does not sign confirmations",
        }), 404

    uri = request.args.get("uri")
    if not uri:
        return jsonify({"error": "invalid_request",
                        "message": "Missing uri"}), 400
    try:
        nonce = creator_confirmation_nonce(uri)
    except UnknownURIError:
        return jsonify({"error": "not_found",
                        "message": "No such dataset"}), 404
    except ValidationError as e:
        return jsonify({"error": "invalid_request", "message": str(e)}), 400

    next_url = request.args.get("next")
    if next_url and not is_safe_return_url(next_url, config):
        logger.warning(
            f"Rejected untrusted post-confirmation redirect: {next_url}")
        next_url = None

    state = secrets.token_urlsafe(32)
    session[SESSION_KEY] = {
        "state": state,
        "uri": uri,
        "next": next_url or config.login_success_redirect,
    }
    session.modified = True

    oauth = _blueprint.create_oauth2_session()
    authorization_url, _ = oauth.create_authorization_url(
        config.oauth2.authorization_url,
        state=state,
        nonce=nonce,
    )
    logger.info(f"Confirming the creator of {uri} with the identity provider")
    return redirect(authorization_url)


def pending_confirmation(state):
    """Return the confirmation the callback with this state belongs to.

    Removes it from the session; returns None if the callback is a login.
    """
    pending = session.get(SESSION_KEY)
    if not pending or not state or not secrets.compare_digest(
            str(pending.get("state", "")), state):
        return None
    session.pop(SESSION_KEY, None)
    return pending


def complete_confirmation(pending):
    """Handle the callback of a confirmation: store the ID token."""
    from dservercore.identity import store_creator_confirmation

    config = get_config()
    return_url = pending.get("next") or config.login_success_redirect
    if not is_safe_return_url(return_url, config):
        return_url = config.login_success_redirect
    uri = pending["uri"]

    try:
        error = request.args.get("error")
        if error:
            raise RuntimeError(
                "{}: {}".format(error, request.args.get("error_description")))
        code = request.args.get("code")
        if not code:
            raise RuntimeError("no authorization code received")

        oauth = _blueprint.create_oauth2_session()
        token_response = oauth.fetch_token(
            config.oauth2.token_url,
            authorization_response=request.url,
            code=code,
        )
        id_token = token_response.get("id_token")
        if not id_token:
            raise RuntimeError("the identity provider returned no ID token")

        # Verifies the token against the dataset in storage: signed by the
        # provider, for the identity the dataset names, with its nonce.
        store_creator_confirmation(uri, identity.provider_issuer(), id_token)
    except Exception as e:
        logger.warning(f"Creator of {uri} not confirmed: {e}")
        return redirect(_with_result(return_url, "failed"))

    logger.info(f"Creator of {uri} confirmed by the identity provider")
    return redirect(_with_result(return_url, "confirmed"))
