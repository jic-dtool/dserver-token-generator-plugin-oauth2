"""Signing datasets with the identity a user logged in with.

The identity provider signs itself if it is an OpenID Connect provider
(ORCID): the user is sent through the provider with the nonce of the
statement to sign. Otherwise this server signs, vouching for the login.
"""

from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from dtoolcore.signature import statement, statement_nonce

import dserver_token_generator_plugin_oauth2.blueprint as bp_module
from dserver_token_generator_plugin_oauth2 import identity, signing

from .conftest import FRONTEND

ORCID = "https://orcid.org"
SERVER = "https://dserver.example.org"
ORCID_ID = "0000-0002-1825-0097"
OTHER_ORCID_ID = "0000-0001-5109-3700"
SUBJECT = f"{ORCID}/{ORCID_ID}"
IDENTITY = {"scheme": "orcid", "id": SUBJECT}
USERNAME = ORCID_ID
UUID = "af6727bf-29c7-43dd-b42f-a5d7ede28337"
URI = f"s3://bucket/{UUID}"
MANIFEST = {"hash_function": "md5sum", "items": {
    "abc": {"relpath": "item.txt", "size_in_bytes": 7, "hash": "9a0364b9"}}}
STATEMENT = statement(UUID, MANIFEST, "orcid", SUBJECT, readme="---\nx: 1")
NONCE = statement_nonce(STATEMENT)


@pytest.fixture
def orcid(monkeypatch, app):
    """Configure the plugin for ORCID as an OpenID Connect provider."""
    monkeypatch.setenv("OAUTH2_PROVIDER_NAME", "orcid")
    monkeypatch.setenv("OAUTH2_ISSUER", ORCID)
    monkeypatch.setenv("OAUTH2_SCOPE", "openid")
    monkeypatch.setenv("OAUTH2_BASE_URL", SERVER)
    monkeypatch.setattr(bp_module, "_config", None)
    return app


@pytest.fixture
def provider_key():
    return rsa.generate_private_key(65537, 2048)


def id_token(key=None, nonce=NONCE, sub=ORCID_ID, iss=ORCID):
    """An ID token as ORCID issues it."""
    import dtool_identity_oidc
    key = key or rsa.generate_private_key(65537, 2048)
    kid = dtool_identity_oidc.public_jwk(key.public_key())["kid"]
    return jwt.encode(
        {"iss": iss, "sub": sub, "aud": "client-id", "nonce": nonce,
         "iat": 1765486400, "exp": 1765486400 + 86400},
        key, algorithm="RS256", headers={"kid": kid})


def jwks(*keys):
    import dtool_identity_oidc
    return {"keys": [
        dtool_identity_oidc.public_jwk(k.public_key()) for k in keys]}


# --- identities ---------------------------------------------------------------

def test_identity_of_orcid_login(orcid):
    with orcid.app_context():
        claims = {"sub": ORCID_ID, "provider": "orcid",
                  "provider_user_id": ORCID_ID}
        assert identity.identity_of(claims) == IDENTITY
        # Tokens of another login method, or without the id.
        assert identity.identity_of({"sub": "alice"}) is None
        assert identity.identity_of(
            {"provider": "ldap", "provider_user_id": "alice"}) is None
        assert identity.identity_of({"provider": "orcid"}) is None


def test_identity_without_issuer_is_the_id_at_the_provider(
        app, monkeypatch, logged_in):
    monkeypatch.setenv("OAUTH2_PROVIDER_NAME", "github")
    monkeypatch.setenv("OAUTH2_IDENTITY_SCHEME", "github-user")
    monkeypatch.delenv("OAUTH2_ISSUER", raising=False)
    monkeypatch.setattr(bp_module, "_config", None)
    logged_in("octocat", {"provider": "github", "provider_user_id": "12345"})
    with app.app_context():
        assert identity.identity_of(
            {"provider": "github", "provider_user_id": "12345"}
        ) == {"scheme": "github-user", "id": "12345"}
        assert not identity.provider_signs()
        assert signing.signing_url(URI) is None
        assert identity.signature_issuers() == ["http://localhost:5000"]


def test_plugin_is_an_identity_provider(orcid):
    from dservercore import IdentityProviderABC
    from dserver_token_generator_plugin_oauth2 import (
        OAuth2TokenGeneratorPlugin,
    )

    plugin = OAuth2TokenGeneratorPlugin()
    assert isinstance(plugin, IdentityProviderABC)
    with orcid.app_context():
        assert plugin.provider_signs is True
        assert plugin.signature_issuers() == [SERVER, ORCID]
        assert plugin.identity_of(
            {"provider": "orcid", "provider_user_id": ORCID_ID}
        ) == IDENTITY
        token = plugin.sign(IDENTITY, NONCE)
        assert plugin.verify_signature(token, NONCE, SUBJECT)["iss"] == SERVER
        assert [k["iss"] for k in plugin.signing_keys()] == [SERVER]


def test_provider_needs_openid_scope_to_sign(orcid, monkeypatch):
    with orcid.app_context():
        assert identity.provider_signs()
    monkeypatch.setenv("OAUTH2_SCOPE", "/authenticate")
    monkeypatch.setattr(bp_module, "_config", None)
    with orcid.app_context():
        assert not identity.provider_signs()
    monkeypatch.setenv("OAUTH2_SCOPE", "openid")
    monkeypatch.setenv("OAUTH2_PROVIDER_SIGNS", "false")
    monkeypatch.setattr(bp_module, "_config", None)
    with orcid.app_context():
        assert not identity.provider_signs()


# --- the server signs -----------------------------------------------------------

def test_server_signed_token(orcid):
    from dservercore import ValidationError

    with orcid.app_context():
        token = identity.sign(IDENTITY, NONCE)
        claims = identity.verify_signature(token, NONCE, SUBJECT)
        assert claims["iss"] == SERVER
        assert claims["sub"] == SUBJECT
        assert claims["nonce"] == NONCE
        assert claims["provider"] == "orcid"
        assert isinstance(claims["iat"], int)

        # The key to verify it with is published.
        (key,) = identity.signing_keys()
        assert key["iss"] == SERVER
        assert jwt.get_unverified_header(token)["kid"] == key["kid"]
        assert "d" not in key  # public part only

        with pytest.raises(ValidationError):
            identity.verify_signature(token, "other-statement", SUBJECT)
        with pytest.raises(ValidationError):
            identity.verify_signature(
                token, NONCE, f"{ORCID}/{OTHER_ORCID_ID}")


def test_server_does_not_sign_without_private_key(orcid, monkeypatch):
    monkeypatch.setenv("JWT_PRIVATE_KEY_FILE", "/does/not/exist")
    monkeypatch.setattr(bp_module, "_jwt_generator", None)
    with orcid.app_context():
        assert identity.sign(IDENTITY, NONCE) is None


def test_tokens_of_unknown_issuers_are_not_accepted(orcid, provider_key):
    from dservercore import ValidationError

    with orcid.app_context():
        with pytest.raises(ValidationError, match="not accepted"):
            identity.verify_signature(
                id_token(provider_key, iss="https://evil.example.org"),
                NONCE, SUBJECT)
        with pytest.raises(ValidationError):
            identity.verify_signature("not-a-token", NONCE, SUBJECT)


# --- the identity provider signs ------------------------------------------------

def test_provider_signed_token(db_app, orcid, provider_key, monkeypatch):
    from dservercore import ValidationError

    monkeypatch.setattr(
        identity, "fetch_provider_keys", lambda: jwks(provider_key))
    token = id_token(provider_key)

    claims = identity.verify_signature(token, NONCE, SUBJECT)
    assert claims["iss"] == ORCID
    assert claims["sub"] == ORCID_ID

    for bad in (
        id_token(provider_key, nonce="other-statement"),
        id_token(provider_key, sub=OTHER_ORCID_ID),
        id_token(rsa.generate_private_key(65537, 2048)),
        # Signed with the key of the provider, but naming the server.
        id_token(provider_key, iss=SERVER, sub=SUBJECT),
    ):
        with pytest.raises(ValidationError):
            identity.verify_signature(bad, NONCE, SUBJECT)


def test_provider_keys_are_archived(db_app, orcid, provider_key, monkeypatch):
    """Tokens stay verifiable after the provider has replaced its key."""
    from dservercore import ValidationError

    token = id_token(provider_key)
    new_key = rsa.generate_private_key(65537, 2048)

    # Never seen the key: nothing to verify with.
    monkeypatch.setattr(identity, "fetch_provider_keys", lambda: jwks(new_key))
    with pytest.raises(ValidationError):
        identity.verify_signature(token, NONCE, SUBJECT)

    monkeypatch.setattr(
        identity, "fetch_provider_keys", lambda: jwks(provider_key))
    assert identity.verify_signature(token, NONCE, SUBJECT)

    # The provider replaces its key ...
    monkeypatch.setattr(identity, "fetch_provider_keys", lambda: jwks(new_key))
    assert identity.verify_signature(token, NONCE, SUBJECT)

    # ... or cannot be reached.
    def unreachable():
        raise OSError("no route to host")

    monkeypatch.setattr(identity, "fetch_provider_keys", unreachable)
    assert identity.verify_signature(token, NONCE, SUBJECT)
    assert identity.verify_signature(id_token(new_key), NONCE, SUBJECT)

    # Both keys are published in the archive, naming their issuer.
    archived = [k for k in identity.signing_keys() if k["iss"] == ORCID]
    assert {k["kid"] for k in archived} == {
        k["kid"] for k in jwks(provider_key, new_key)["keys"]}
    assert all("first_seen_at" in k and "d" not in k for k in archived)
    assert [k["iss"] for k in identity.signing_keys()].count(SERVER) == 1


def test_missing_key_archive_does_not_break_verification(
        orcid, provider_key, monkeypatch):
    """Without the database table the provider's current keys still do."""
    monkeypatch.setattr(
        identity, "fetch_provider_keys", lambda: jwks(provider_key))
    monkeypatch.setattr(identity, "_archive", lambda jwks, issuer: None)
    monkeypatch.setattr(identity, "archived_keys", lambda issuer=None: [])
    with orcid.app_context():
        assert identity.verify_signature(
            id_token(provider_key), NONCE, SUBJECT)


# --- the round trip through the identity provider -------------------------------

class FakeOAuthSession:
    """Stands in for the token endpoint of the identity provider."""

    def __init__(self, token_response):
        self.token_response = token_response

    def create_authorization_url(self, url, **params):
        from urllib.parse import urlencode
        return url + "?" + urlencode(params), params.get("state")

    def fetch_token(self, url, **kwargs):
        return self.token_response


class Core:
    """Stands in for dservercore.signatures."""

    def __init__(self):
        self.stored = []
        self.may_sign_calls = []
        self.allowed = {(USERNAME, SUBJECT)}
        self.statement = dict(STATEMENT)

    def may_sign(self, username, identity_, uri, role="creator"):
        self.may_sign_calls.append((username, identity_["id"], uri))
        return (username, identity_["id"]) in self.allowed

    def statement_for_uri(self, uri, identity_, role="creator"):
        assert identity_["id"] == self.statement["subject"]
        return dict(self.statement)

    def store_signature(self, uri, statement_, issuer, token):
        self.stored.append((uri, statement_, issuer, token))


@pytest.fixture
def core(monkeypatch):
    """Stub out dservercore: who may sign, the statement, what is stored."""
    import dservercore.signatures

    core = Core()
    for name in ("may_sign", "statement_for_uri", "store_signature"):
        monkeypatch.setattr(dservercore.signatures, name, getattr(core, name))
    return core


@pytest.fixture
def logged_in(monkeypatch):
    """Stub out the dserver token of the current request."""
    import dservercore.utils_auth

    def login(username=USERNAME, claims=None):
        if claims is None:
            claims = {"provider": "orcid", "provider_user_id": ORCID_ID}
        monkeypatch.setattr(
            dservercore.utils_auth, "get_jwt_identity", lambda: username)
        monkeypatch.setattr(dservercore.utils_auth, "get_jwt", lambda: claims)

    return login


def ticket(app, username=USERNAME, identity_=IDENTITY, uri=URI):
    with app.app_context():
        return signing.issue_ticket(username, identity_, uri)


def start(app, client, next_url=None, expect=302, **query):
    query.setdefault("uri", URI)
    query.setdefault("ticket", ticket(app))
    if next_url:
        query["next"] = next_url
    response = client.get("/auth/oauth2/sign", query_string=query)
    assert response.status_code == expect, response.get_data(as_text=True)
    return response


def pending(client):
    with client.session_transaction() as session:
        return session.get(signing.SESSION_KEY)


def finish(client, monkeypatch, token_response, query="&code=auth-code",
           state=None):
    if state is None:
        state = pending(client)["state"]
    monkeypatch.setattr(
        bp_module, "create_oauth2_session",
        lambda: FakeOAuthSession(token_response))
    response = client.get(f"/auth/oauth2/callback?state={state}{query}")
    assert response.status_code == 302
    return response.headers["Location"]


def test_signing_url_is_for_the_logged_in_user(orcid, core, logged_in):
    from dserver_token_generator_plugin_oauth2 import (
        OAuth2TokenGeneratorPlugin,
    )
    plugin = OAuth2TokenGeneratorPlugin()

    with orcid.app_context():
        # Nobody is logged in.
        assert plugin.signing_url(URI) is None

        logged_in()
        url = urlsplit(plugin.signing_url(URI, return_url="/x"))
        assert f"{url.scheme}://{url.netloc}{url.path}" \
            == f"{SERVER}/auth/oauth2/sign"
        query = parse_qs(url.query)
        assert query["uri"] == [URI]
        assert query["next"] == ["/x"]
        assert signing.read_ticket(query["ticket"][0], URI) \
            == (USERNAME, IDENTITY)
        # The ticket is for this dataset only.
        assert signing.read_ticket(query["ticket"][0], URI + "x") is None

        # A login that is not one of this provider has no identity here.
        logged_in("alice", {})
        assert plugin.signing_url(URI) is None


def test_sign_sends_user_to_provider_with_nonce_of_statement(
        orcid, client, core):
    response = start(orcid, client, f"{FRONTEND}/datasets/x")

    target = urlsplit(response.headers["Location"])
    assert target.netloc == "provider.example"
    query = parse_qs(target.query)
    assert query["nonce"] == [NONCE]
    assert query["scope"] == ["openid"]
    assert query["client_id"] == ["client-id"]

    assert core.may_sign_calls == [(USERNAME, SUBJECT, URI)]
    with client.session_transaction() as session:
        kept = session[signing.SESSION_KEY]
        assert kept["state"] == query["state"][0]
        assert kept["uri"] == URI
        assert kept["next"] == f"{FRONTEND}/datasets/x"
        assert kept["username"] == USERNAME
        assert kept["identity"] == IDENTITY
        # The statement is kept as it is, not built again on return.
        assert kept["statement"] == STATEMENT
        assert kept["nonce"] == NONCE
        # Signing is no login.
        assert "oauth2_state" not in session


def test_callback_stores_statement_and_id_token(
        orcid, client, core, monkeypatch):
    start(orcid, client, f"{FRONTEND}/datasets/x?tab=info")
    # The README changes while the user is at the provider: what was signed
    # is the statement the user was sent there with.
    core.statement = dict(STATEMENT, readme_digest="0" * 64)
    token = id_token()

    location = finish(client, monkeypatch, {
        "access_token": "a", "id_token": token, "orcid": ORCID_ID})

    assert location == f"{FRONTEND}/datasets/x?tab=info&signature=signed"
    assert core.stored == [(URI, STATEMENT, ORCID, token)]
    # Who may sign was checked before leaving and on return.
    assert core.may_sign_calls == [(USERNAME, SUBJECT, URI)] * 2
    with client.session_transaction() as session:
        assert signing.SESSION_KEY not in session
        # No login resulted from it.
        assert "jwt_token" not in session
        assert "username" not in session
    assert "token=" not in location


def test_result_parameter_replaces_an_earlier_one(orcid, client, core,
                                                  monkeypatch):
    start(orcid, client, f"{FRONTEND}/datasets/x?signature=failed&tab=info")
    location = finish(client, monkeypatch, {"id_token": id_token()})
    assert location == f"{FRONTEND}/datasets/x?tab=info&signature=signed"


def test_user_who_may_not_sign_is_not_sent_to_the_provider(
        orcid, client, core):
    core.allowed = set()

    response = start(orcid, client, expect=403)

    assert "Location" not in response.headers
    assert core.may_sign_calls == [(USERNAME, SUBJECT, URI)]
    assert pending(client) is None
    assert core.stored == []


def test_sign_needs_a_ticket_of_this_server(orcid, client, core, monkeypatch):
    """A link somebody else made does not make a user sign, not even one
    with a session at this server."""
    with client.session_transaction() as session:
        session["username"] = USERNAME
        session["jwt_token"] = bp_module.get_jwt_generator().generate_token(
            username=USERNAME, additional_claims={
                "provider": "orcid", "provider_user_id": ORCID_ID})

    from itsdangerous import URLSafeTimedSerializer
    forged = URLSafeTimedSerializer(
        "another-secret", salt=signing.TICKET_SALT).dumps(
            {"username": USERNAME, "scheme": "orcid", "id": SUBJECT,
             "uri": URI})
    good = ticket(orcid)

    for bad in (None, "", "no-ticket", forged, good[:-2],
                # for another dataset
                ticket(orcid, uri=URI + "-other")):
        query = {"uri": URI}
        if bad is not None:
            query["ticket"] = bad
        response = client.get("/auth/oauth2/sign", query_string=query)
        assert response.status_code == 401, bad
        assert "Location" not in response.headers

    # Tickets expire.
    monkeypatch.setattr(signing, "TICKET_MAX_AGE", -1)
    assert client.get("/auth/oauth2/sign", query_string={
        "uri": URI, "ticket": good}).status_code == 401

    assert core.may_sign_calls == []
    assert pending(client) is None


def test_somebody_else_at_the_provider_does_not_sign(
        orcid, client, core, monkeypatch):
    """The ID token has to be for the identity of the dserver login."""
    cases = [
        # Another ORCID iD authenticated at the provider.
        id_token(sub=OTHER_ORCID_ID),
        # A token for the right identity, but another statement.
        id_token(nonce="nonce-of-another-statement"),
        id_token(nonce=statement_nonce(
            dict(STATEMENT, subject=f"{ORCID}/{OTHER_ORCID_ID}"))),
        # Not a token of the identity provider.
        id_token(iss=SERVER, sub=SUBJECT),
        "not-a-token",
    ]
    for token in cases:
        start(orcid, client)
        location = finish(client, monkeypatch, {"id_token": token})
        assert location == f"{FRONTEND}/?signature=failed"
    assert core.stored == []


def test_tampered_statement_or_nonce_is_refused(
        orcid, client, core, monkeypatch):
    """What comes back has to be the statement the provider was asked to
    sign, and the nonce the one of that statement."""
    other_subject = f"{ORCID}/{OTHER_ORCID_ID}"
    forged = dict(STATEMENT, subject=other_subject)

    def tamper(**changes):
        with client.session_transaction() as session:
            session[signing.SESSION_KEY] = dict(
                session[signing.SESSION_KEY], **changes)

    cases = [
        # The statement was replaced: it names somebody else, who did
        # authenticate at the provider (but for the original nonce) ...
        (dict(statement=forged), id_token(sub=OTHER_ORCID_ID)),
        # ... or for the nonce of the forged statement.
        (dict(statement=forged),
         id_token(sub=OTHER_ORCID_ID, nonce=statement_nonce(forged))),
        # Statement and nonce were both replaced: the statement is not one
        # of the identity the user is logged in with.
        (dict(statement=forged, nonce=statement_nonce(forged)),
         id_token(sub=OTHER_ORCID_ID, nonce=statement_nonce(forged))),
        # The statement is about other content.
        (dict(statement=dict(STATEMENT, content_digest="0" * 64)),
         id_token()),
        # The nonce was replaced.
        (dict(nonce="another-nonce"), id_token()),
        (dict(nonce="another-nonce"), id_token(nonce="another-nonce")),
        # Not a statement at all.
        (dict(statement={"subject": SUBJECT}), id_token()),
        (dict(statement=None), id_token()),
    ]
    for changes, token in cases:
        start(orcid, client)
        tamper(**changes)
        location = finish(client, monkeypatch, {"id_token": token})
        assert location == f"{FRONTEND}/?signature=failed", changes
    assert core.stored == []


def test_user_who_may_no_longer_sign_on_return_is_refused(
        orcid, client, core, monkeypatch):
    start(orcid, client)
    core.allowed = set()
    location = finish(client, monkeypatch, {"id_token": id_token()})
    assert location == f"{FRONTEND}/?signature=failed"
    assert core.stored == []


def test_callback_reports_failure(orcid, client, core, monkeypatch):
    import dservercore
    import dservercore.signatures

    def reject(uri, statement_, issuer, token):
        raise dservercore.ValidationError("not signed by the provider")

    cases = [
        # The core does not verify the signature.
        ({"id_token": id_token()}, "&code=c", reject),
        # The provider returns no ID token.
        ({"access_token": "a"}, "&code=c", None),
        # The user declined at the provider.
        ({"id_token": id_token()}, "&error=access_denied", None),
        ({"id_token": id_token()}, "", None),
    ]
    for token_response, query, store in cases:
        start(orcid, client)
        if store is not None:
            monkeypatch.setattr(
                dservercore.signatures, "store_signature", store)
        location = finish(client, monkeypatch, token_response, query=query)
        assert location == f"{FRONTEND}/?signature=failed"
    assert core.stored == []


def test_callback_with_other_state_is_not_a_signing(
        orcid, client, core, monkeypatch):
    """A forged callback cannot complete someone's pending signing."""
    start(orcid, client)

    location = finish(
        client, monkeypatch, {"id_token": id_token()}, state="forged")

    assert "error=auth_failed" in location
    assert core.stored == []


def test_callback_cannot_be_replayed(orcid, client, core, monkeypatch):
    start(orcid, client)
    state = pending(client)["state"]
    token = id_token()
    assert finish(client, monkeypatch, {"id_token": token}).endswith(
        "signature=signed")
    assert "error=auth_failed" in finish(
        client, monkeypatch, {"id_token": token}, state=state)
    assert len(core.stored) == 1


def test_sign_rejects_foreign_return_url(orcid, client, core):
    start(orcid, client, "https://evil.example/steal")
    assert "evil.example" not in pending(client)["next"]


def test_sign_needs_a_dataset(orcid, client, core, monkeypatch):
    import dservercore
    import dservercore.signatures

    assert client.get("/auth/oauth2/sign").status_code == 400

    def unknown(*args, **kwargs):
        raise dservercore.UnknownURIError()

    monkeypatch.setattr(dservercore.signatures, "may_sign", unknown)
    start(orcid, client, expect=404)

    def unreadable(*args, **kwargs):
        raise dservercore.ValidationError("could not read the dataset")

    monkeypatch.setattr(dservercore.signatures, "may_sign", core.may_sign)
    monkeypatch.setattr(
        dservercore.signatures, "statement_for_uri", unreadable)
    start(orcid, client, expect=400)
    assert pending(client) is None


def test_sign_not_offered_without_openid_provider(app, client, core):
    """The default test provider has no issuer."""
    start(app, client, expect=404)
    assert client.get("/auth/oauth2/info").get_json()[
        "provider_signs"] is False


def test_info_tells_that_the_provider_signs(orcid, client):
    info = client.get("/auth/oauth2/info").get_json()
    assert info["provider_signs"] is True


def test_presets_for_openid_providers():
    from dserver_token_generator_plugin_oauth2.config import PROVIDER_PRESETS

    assert PROVIDER_PRESETS["orcid"]["scope"] == "openid"
    assert PROVIDER_PRESETS["orcid"]["issuer"] == ORCID
    assert PROVIDER_PRESETS["orcid_sandbox"]["issuer"] \
        == "https://sandbox.orcid.org"
    assert "issuer" not in PROVIDER_PRESETS["github"]
