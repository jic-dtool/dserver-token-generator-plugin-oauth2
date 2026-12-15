"""Signing a dataset with the identity provider.

A user who is logged in asks dserver to sign a dataset (``POST
/signatures/<uri>/request``) and gets a URL to open in a web browser:
``GET /auth/oauth2/sign?uri=<dataset URI>&ticket=<ticket>``. There the
statement to sign is built, and the user is sent through the identity
provider with the nonce of the statement. The provider authenticates the
user and returns an ID token that carries the nonce: a statement, signed by
the provider, that the holder of the identity signed this statement about
the dataset. The callback stores statement and token as a signature of the
dataset.

Nobody signs for somebody else:

- The ticket in the URL names the user who asked and the identity they are
  logged in with. Only dserver issues it, to a request carrying the dserver
  token of the user, so a link somebody else made cannot make a user sign.
- The user has to be allowed to sign the dataset
  (``dservercore.signatures.may_sign``); this is checked before the user is
  sent to the provider and again on return.
- The statement names the identity of the login as its subject, and only an
  ID token for that subject and with the nonce of that statement is stored:
  who authenticates at the provider as somebody else signs nothing.

The statement is kept in the session of the web browser across the
redirect, together with the state of the request. No login at dserver
results from signing.
"""

import logging
import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from flask import current_app, jsonify, redirect, request, session
from itsdangerous import BadSignature, URLSafeTimedSerializer

from . import blueprint as _blueprint
from . import identity
from .blueprint import get_config, is_safe_return_url, oauth2_bp

logger = logging.getLogger(__name__)

SESSION_KEY = "oauth2_signing"
# Query parameter of the page the user returns to: "signed" or "failed".
RESULT_PARAMETER = "signature"
RESULT_SIGNED = "signed"
RESULT_FAILED = "failed"

TICKET_PARAMETER = "ticket"
TICKET_SALT = "dserver-token-generator-plugin-oauth2.signing"
# Seconds the URL for the web browser can be opened after it was issued
TICKET_MAX_AGE = 600


def _with_result(url, result):
    """Return the URL with the outcome of the signing in its query."""
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True)
             if k != RESULT_PARAMETER]
    query.append((RESULT_PARAMETER, result))
    return urlunsplit(parts._replace(query=urlencode(query)))


def _error(status, error, message):
    return jsonify({"error": error, "message": message}), status


# --------------------------------------------------------------------------
# Tickets: who asked for the URL
# --------------------------------------------------------------------------

def _serializer():
    secret_key = current_app.secret_key
    if not secret_key:
        return None
    return URLSafeTimedSerializer(secret_key, salt=TICKET_SALT)


def issue_ticket(username, identity_, uri):
    """Return a ticket for a user to sign a dataset in a web browser.

    :param identity_: identity the user is logged in with, dictionary with
                      the keys "scheme" and "id"
    :returns: the ticket, or None without the SECRET_KEY to sign it with
    """
    serializer = _serializer()
    if serializer is None:
        return None
    return serializer.dumps({
        "username": username,
        "scheme": identity_["scheme"],
        "id": identity_["id"],
        "uri": uri,
    })


def read_ticket(ticket, uri):
    """Return the user and the identity a ticket for the dataset names.

    :returns: (username, identity), or None if the ticket is not valid, has
              expired or is for another dataset
    """
    serializer = _serializer()
    if serializer is None or not ticket:
        return None
    try:
        data = serializer.loads(ticket, max_age=TICKET_MAX_AGE)
        if data["uri"] != uri or not data["username"] or not data["id"]:
            return None
        return data["username"], {"scheme": data["scheme"], "id": data["id"]}
    except (BadSignature, KeyError, TypeError):
        return None


def signing_url(uri, return_url=None):
    """Return where the user of the current request signs the dataset.

    :returns: the URL to open in a web browser, or None if the identity
              provider does not sign or the user is not logged in with an
              identity of the provider
    """
    import dservercore.utils_auth

    if not identity.provider_signs():
        return None
    try:
        username = dservercore.utils_auth.get_jwt_identity()
        identity_ = identity.identity_of(dservercore.utils_auth.get_jwt())
    except Exception:  # no request, or no token in it
        return None
    if not username or identity_ is None:
        return None
    ticket = issue_ticket(username, identity_, uri)
    if ticket is None:
        logger.warning("SECRET_KEY is not set: the identity provider cannot "
                       "be asked to sign")
        return None

    query = {"uri": uri}
    if return_url:
        query["next"] = return_url
    query[TICKET_PARAMETER] = ticket
    return "{}/auth/oauth2/sign?{}".format(
        identity.server_issuer(), urlencode(query))


# --------------------------------------------------------------------------
# The round trip through the identity provider
# --------------------------------------------------------------------------

@oauth2_bp.route("/sign")
def sign():
    """
    Sign a dataset with the identity provider.

    Redirects to the identity provider, and from there back to `next` with
    the query parameter `signature` set to `signed` or `failed`.

    Query Parameters:
        uri: URI of the dataset
        ticket: as issued with the URL by POST /signatures/<uri>/request
        next: URL to return to afterwards (optional)
    """
    from dservercore import UnknownURIError, ValidationError
    from dservercore.signatures import may_sign, statement_for_uri
    from dtoolcore.signature import statement_nonce

    config = get_config()
    if not identity.provider_signs():
        return _error(404, "not_supported",
                      "The identity provider does not sign datasets")

    uri = request.args.get("uri")
    if not uri:
        return _error(400, "invalid_request", "Missing uri")

    # Who is signing: the user dserver issued this URL to.
    user = read_ticket(request.args.get(TICKET_PARAMETER), uri)
    if user is None:
        return _error(
            401, "unauthorized",
            "Missing, invalid or expired ticket: request the URL to sign "
            "this dataset from dserver (POST /signatures/<uri>/request)")
    username, identity_ = user

    try:
        if not may_sign(username, identity_, uri):
            logger.warning(f"{username} may not sign {uri}")
            return _error(403, "forbidden",
                          "You may not sign this dataset")
        statement = statement_for_uri(uri, identity_)
        nonce = statement_nonce(statement)
    except UnknownURIError:
        return _error(404, "not_found", "No such dataset")
    except (ValidationError, ValueError) as e:
        return _error(400, "invalid_request", str(e))

    next_url = request.args.get("next")
    if next_url and not is_safe_return_url(next_url, config):
        logger.warning(
            f"Rejected untrusted post-signing redirect: {next_url}")
        next_url = None

    state = secrets.token_urlsafe(32)
    session[SESSION_KEY] = {
        "state": state,
        "uri": uri,
        "next": next_url or config.login_success_redirect,
        # Who signs: the user of the ticket and the identity of their login
        "username": username,
        "identity": identity_,
        # What is signed: exactly this statement is stored with the token.
        "statement": statement,
        "nonce": nonce,
    }
    session.modified = True

    oauth = _blueprint.create_oauth2_session()
    authorization_url, _ = oauth.create_authorization_url(
        config.oauth2.authorization_url,
        state=state,
        nonce=nonce,
    )
    logger.info(f"{username} signs {uri} with the identity provider")
    return redirect(authorization_url)


def pending_signing(state):
    """Return the signing the callback with this state belongs to.

    Removes it from the session; returns None if the callback is a login.
    """
    pending = session.get(SESSION_KEY)
    if not pending or not state or not secrets.compare_digest(
            str(pending.get("state", "")), state):
        return None
    session.pop(SESSION_KEY, None)
    return pending


def _check_id_token(id_token, statement, nonce):
    """Refuse an ID token that is not for the statement and its subject.

    ``dservercore.signatures.store_signature`` verifies the token, with the
    keys of the provider; this tells early, and in so many words, that
    somebody else authenticated at the provider.
    """
    import dtool_identity_oidc
    from dtoolcore.signature import subject_matches

    _, claims = dtool_identity_oidc.unverified_token(id_token)
    issuer = identity.provider_issuer()
    if str(claims.get("iss", "")).rstrip("/") != issuer:
        raise RuntimeError("the ID token was not issued by {}".format(issuer))
    if not subject_matches(statement["subject"], issuer, claims.get("sub")):
        raise RuntimeError(
            "{} authenticated at the identity provider, not {}".format(
                claims.get("sub"), statement["subject"]))
    if claims.get("nonce") != nonce:
        raise RuntimeError("the ID token is not for this statement")


def complete_signing(pending):
    """Handle the callback of a signing: store statement and ID token."""
    from dservercore.signatures import may_sign, store_signature
    from dtoolcore.signature import statement_nonce

    config = get_config()
    return_url = pending.get("next") or config.login_success_redirect
    if not is_safe_return_url(return_url, config):
        return_url = config.login_success_redirect
    uri = pending.get("uri")

    try:
        error = request.args.get("error")
        if error:
            raise RuntimeError(
                "{}: {}".format(error, request.args.get("error_description")))
        code = request.args.get("code")
        if not code:
            raise RuntimeError("no authorization code received")

        # The statement the user was sent to the provider with.
        statement = pending["statement"]
        nonce = statement_nonce(statement)
        if not secrets.compare_digest(nonce, str(pending["nonce"])):
            raise RuntimeError(
                "the statement is not the one the provider was asked to "
                "sign")
        # ... names the identity the user is logged in to dserver with.
        identity_ = pending["identity"]
        if statement["subject"] != identity_["id"] \
                or statement["scheme"] != identity_["scheme"]:
            raise RuntimeError(
                "the statement is not one of {}".format(identity_["id"]))
        if not may_sign(pending["username"], identity_, uri):
            raise RuntimeError(
                "{} may not sign this dataset".format(pending["username"]))

        oauth = _blueprint.create_oauth2_session()
        token_response = oauth.fetch_token(
            config.oauth2.token_url,
            authorization_response=request.url,
            code=code,
        )
        id_token = token_response.get("id_token")
        if not id_token:
            raise RuntimeError("the identity provider returned no ID token")
        _check_id_token(id_token, statement, nonce)

        # Verifies the signature against the dataset in storage: a statement
        # about this dataset, and a token signed by the provider for the
        # subject and with the nonce of the statement.
        store_signature(uri, statement, identity.provider_issuer(), id_token)
    except Exception as e:
        logger.warning(f"{uri} not signed: {e}")
        return redirect(_with_result(return_url, RESULT_FAILED))

    logger.info(f"{uri} signed by {statement['subject']} with the identity "
                "provider")
    return redirect(_with_result(return_url, RESULT_SIGNED))
