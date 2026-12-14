"""Confirming the identity of the creator of a dataset.

The identity provider signs the confirmation if it is an OpenID Connect
provider (ORCID): the user is sent through the provider with the nonce of
the dataset. Otherwise this server signs, vouching for the login.
"""

from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import dserver_token_generator_plugin_oauth2.blueprint as bp_module
from dserver_token_generator_plugin_oauth2 import confirmation, identity

from .conftest import FRONTEND

ORCID = "https://orcid.org"
SERVER = "https://dserver.example.org"
ORCID_ID = "0000-0002-1825-0097"
CREATOR_ID = f"{ORCID}/{ORCID_ID}"
URI = "s3://bucket/af6727bf-29c7-43dd-b42f-a5d7ede28337"
NONCE = "nonce-of-the-dataset"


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


def id_token(key, nonce=NONCE, sub=ORCID_ID, iss=ORCID):
    """An ID token as ORCID issues it."""
    import dtool_identity_oidc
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
        assert identity.identity_of(claims) == {
            "scheme": "orcid", "id": CREATOR_ID}
        # Tokens of another login method, or without the id.
        assert identity.identity_of({"sub": "alice"}) is None
        assert identity.identity_of(
            {"provider": "ldap", "provider_user_id": "alice"}) is None
        assert identity.identity_of({"provider": "orcid"}) is None


def test_identity_without_issuer_is_the_id_at_the_provider(app, monkeypatch):
    monkeypatch.setenv("OAUTH2_PROVIDER_NAME", "github")
    monkeypatch.setenv("OAUTH2_IDENTITY_SCHEME", "github-user")
    monkeypatch.delenv("OAUTH2_ISSUER", raising=False)
    monkeypatch.setattr(bp_module, "_config", None)
    with app.app_context():
        assert identity.identity_of(
            {"provider": "github", "provider_user_id": "12345"}
        ) == {"scheme": "github-user", "id": "12345"}
        assert not identity.provider_signs_confirmations()
        assert identity.confirmation_url(URI) is None
        assert identity.confirmation_issuers() == ["http://localhost:5000"]


def test_plugin_is_an_identity_provider(orcid):
    from dservercore import IdentityProviderABC
    from dserver_token_generator_plugin_oauth2 import (
        OAuth2TokenGeneratorPlugin,
    )

    plugin = OAuth2TokenGeneratorPlugin()
    assert isinstance(plugin, IdentityProviderABC)
    with orcid.app_context():
        assert plugin.provider_signs_confirmations is True
        assert plugin.confirmation_issuers() == [SERVER, ORCID]
        assert plugin.identity_of(
            {"provider": "orcid", "provider_user_id": ORCID_ID}
        )["id"] == CREATOR_ID
        url = urlsplit(plugin.confirmation_url(URI, return_url="/x"))
        assert f"{url.scheme}://{url.netloc}{url.path}" \
            == f"{SERVER}/auth/oauth2/confirm"
        assert parse_qs(url.query) == {"uri": [URI], "next": ["/x"]}


def test_provider_needs_openid_scope_to_sign(orcid, monkeypatch):
    with orcid.app_context():
        assert identity.provider_signs_confirmations()
    monkeypatch.setenv("OAUTH2_SCOPE", "/authenticate")
    monkeypatch.setattr(bp_module, "_config", None)
    with orcid.app_context():
        assert not identity.provider_signs_confirmations()
    monkeypatch.setenv("OAUTH2_SCOPE", "openid")
    monkeypatch.setenv("OAUTH2_PROVIDER_SIGNS_CONFIRMATIONS", "false")
    monkeypatch.setattr(bp_module, "_config", None)
    with orcid.app_context():
        assert not identity.provider_signs_confirmations()


# --- the server signs -----------------------------------------------------------

def test_server_signed_confirmation(orcid):
    from dservercore import ValidationError

    with orcid.app_context():
        token = identity.sign_confirmation(
            {"scheme": "orcid", "id": CREATOR_ID}, NONCE)
        claims = identity.verify_confirmation(token, NONCE, CREATOR_ID)
        assert claims["iss"] == SERVER
        assert claims["sub"] == CREATOR_ID
        assert claims["nonce"] == NONCE
        assert claims["provider"] == "orcid"

        # The key to verify it with is published.
        (key,) = identity.signing_keys()
        assert key["iss"] == SERVER
        assert jwt.get_unverified_header(token)["kid"] == key["kid"]
        assert "d" not in key  # public part only

        with pytest.raises(ValidationError):
            identity.verify_confirmation(token, "other-dataset", CREATOR_ID)
        with pytest.raises(ValidationError):
            identity.verify_confirmation(
                token, NONCE, f"{ORCID}/0000-0001-5109-3700")


def test_server_does_not_sign_without_private_key(orcid, monkeypatch):
    monkeypatch.setenv("JWT_PRIVATE_KEY_FILE", "/does/not/exist")
    monkeypatch.setattr(bp_module, "_jwt_generator", None)
    with orcid.app_context():
        assert identity.sign_confirmation(
            {"scheme": "orcid", "id": CREATOR_ID}, NONCE) is None


def test_tokens_of_unknown_issuers_are_not_accepted(orcid, provider_key):
    from dservercore import ValidationError

    with orcid.app_context():
        with pytest.raises(ValidationError, match="not accepted"):
            identity.verify_confirmation(
                id_token(provider_key, iss="https://evil.example.org"),
                NONCE, CREATOR_ID)
        with pytest.raises(ValidationError):
            identity.verify_confirmation("not-a-token", NONCE, CREATOR_ID)


# --- the identity provider signs ------------------------------------------------

def test_provider_signed_confirmation(db_app, orcid, provider_key, monkeypatch):
    from dservercore import ValidationError

    monkeypatch.setattr(
        identity, "fetch_provider_keys", lambda: jwks(provider_key))
    token = id_token(provider_key)

    claims = identity.verify_confirmation(token, NONCE, CREATOR_ID)
    assert claims["iss"] == ORCID
    assert claims["sub"] == ORCID_ID

    for bad in (
        id_token(provider_key, nonce="other-dataset"),
        id_token(provider_key, sub="0000-0001-5109-3700"),
        id_token(rsa.generate_private_key(65537, 2048)),
        # Signed with the key of the provider, but naming the server.
        id_token(provider_key, iss=SERVER, sub=CREATOR_ID),
    ):
        with pytest.raises(ValidationError):
            identity.verify_confirmation(bad, NONCE, CREATOR_ID)


def test_provider_keys_are_archived(db_app, orcid, provider_key, monkeypatch):
    """Tokens stay verifiable after the provider has replaced its key."""
    from dservercore import ValidationError

    token = id_token(provider_key)
    new_key = rsa.generate_private_key(65537, 2048)

    # Never seen the key: nothing to verify with.
    monkeypatch.setattr(identity, "fetch_provider_keys", lambda: jwks(new_key))
    with pytest.raises(ValidationError):
        identity.verify_confirmation(token, NONCE, CREATOR_ID)

    monkeypatch.setattr(
        identity, "fetch_provider_keys", lambda: jwks(provider_key))
    assert identity.verify_confirmation(token, NONCE, CREATOR_ID)

    # The provider replaces its key ...
    monkeypatch.setattr(identity, "fetch_provider_keys", lambda: jwks(new_key))
    assert identity.verify_confirmation(token, NONCE, CREATOR_ID)

    # ... or cannot be reached.
    def unreachable():
        raise OSError("no route to host")

    monkeypatch.setattr(identity, "fetch_provider_keys", unreachable)
    assert identity.verify_confirmation(token, NONCE, CREATOR_ID)
    assert identity.verify_confirmation(
        id_token(new_key), NONCE, CREATOR_ID)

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

    def no_table(*args, **kwargs):
        raise RuntimeError("no such table: oauth2_provider_key")

    monkeypatch.setattr(identity, "_archive", lambda jwks, issuer: None)
    monkeypatch.setattr(identity, "archived_keys", lambda issuer=None: [])
    with orcid.app_context():
        assert identity.verify_confirmation(
            id_token(provider_key), NONCE, CREATOR_ID)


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


@pytest.fixture
def core(monkeypatch):
    """Stub out dservercore: the nonce of the dataset, and what is stored."""
    import dservercore.identity

    stored = []
    monkeypatch.setattr(
        dservercore.identity, "creator_confirmation_nonce",
        lambda uri: NONCE)
    monkeypatch.setattr(
        dservercore.identity, "store_creator_confirmation",
        lambda uri, issuer, token: stored.append((uri, issuer, token)))
    return stored


def start(client, next_url=None):
    query = {"uri": URI}
    if next_url:
        query["next"] = next_url
    response = client.get("/auth/oauth2/confirm", query_string=query)
    assert response.status_code == 302, response.get_data(as_text=True)
    return response


def test_confirm_sends_user_to_provider_with_nonce(orcid, client, core):
    response = start(client, f"{FRONTEND}/datasets/x")

    target = urlsplit(response.headers["Location"])
    assert target.netloc == "provider.example"
    query = parse_qs(target.query)
    assert query["nonce"] == [NONCE]
    assert query["scope"] == ["openid"]
    assert query["client_id"] == ["client-id"]

    with client.session_transaction() as session:
        pending = session[confirmation.SESSION_KEY]
        assert pending["state"] == query["state"][0]
        assert pending["uri"] == URI
        assert pending["next"] == f"{FRONTEND}/datasets/x"
        # A confirmation is no login.
        assert "oauth2_state" not in session


def test_callback_stores_id_token(orcid, client, core, monkeypatch):
    start(client, f"{FRONTEND}/datasets/x?tab=info")
    with client.session_transaction() as session:
        state = session[confirmation.SESSION_KEY]["state"]
    monkeypatch.setattr(
        bp_module, "create_oauth2_session",
        lambda: FakeOAuthSession({"access_token": "a", "id_token": "ID.TO.KEN",
                                  "orcid": ORCID_ID}))

    response = client.get(
        f"/auth/oauth2/callback?state={state}&code=auth-code")

    assert response.status_code == 302
    assert response.headers["Location"] == \
        f"{FRONTEND}/datasets/x?tab=info&creator_confirmation=confirmed"
    assert core == [(URI, ORCID, "ID.TO.KEN")]
    with client.session_transaction() as session:
        assert confirmation.SESSION_KEY not in session
        # No login resulted from it.
        assert "jwt_token" not in session
        assert "username" not in session
    assert "token=" not in response.headers["Location"]


def test_callback_reports_failure(orcid, client, core, monkeypatch):
    import dservercore
    import dservercore.identity

    def reject(uri, issuer, token):
        raise dservercore.ValidationError("issued for someone else")

    cases = [
        # The token is for another identity, or another dataset.
        ({"id_token": "ID.TO.KEN"}, "&code=c", reject),
        # The provider returns no ID token.
        ({"access_token": "a"}, "&code=c", None),
        # The user declined at the provider.
        ({"id_token": "ID.TO.KEN"}, "&error=access_denied", None),
        ({"id_token": "ID.TO.KEN"}, "", None),
    ]
    for token_response, query, store in cases:
        start(client)
        with client.session_transaction() as session:
            state = session[confirmation.SESSION_KEY]["state"]
        monkeypatch.setattr(
            bp_module, "create_oauth2_session",
            lambda: FakeOAuthSession(token_response))
        if store is not None:
            monkeypatch.setattr(
                dservercore.identity, "store_creator_confirmation", store)

        response = client.get(f"/auth/oauth2/callback?state={state}{query}")

        assert response.status_code == 302
        assert response.headers["Location"] == \
            f"{FRONTEND}/?creator_confirmation=failed"
    assert core == []


def test_callback_with_other_state_is_not_a_confirmation(
        orcid, client, core, monkeypatch):
    """A forged callback cannot complete someone's pending confirmation."""
    start(client)
    monkeypatch.setattr(
        bp_module, "create_oauth2_session",
        lambda: FakeOAuthSession({"id_token": "ID.TO.KEN"}))

    response = client.get("/auth/oauth2/callback?state=forged&code=c")

    assert response.status_code == 302
    assert "error=auth_failed" in response.headers["Location"]
    assert core == []


def test_confirm_rejects_foreign_return_url(orcid, client, core):
    start(client, "https://evil.example/steal")
    with client.session_transaction() as session:
        assert "evil.example" not in session[confirmation.SESSION_KEY]["next"]


def test_confirm_needs_a_dataset_with_a_creator(orcid, client, monkeypatch):
    import dservercore
    import dservercore.identity

    assert client.get("/auth/oauth2/confirm").status_code == 400

    def unknown(uri):
        raise dservercore.UnknownURIError()

    monkeypatch.setattr(
        dservercore.identity, "creator_confirmation_nonce", unknown)
    assert client.get(
        "/auth/oauth2/confirm", query_string={"uri": URI}).status_code == 404

    def no_creator(uri):
        raise dservercore.ValidationError("no creator identity")

    monkeypatch.setattr(
        dservercore.identity, "creator_confirmation_nonce", no_creator)
    assert client.get(
        "/auth/oauth2/confirm", query_string={"uri": URI}).status_code == 400


def test_confirm_not_offered_without_openid_provider(app, client, core):
    """The default test provider has no issuer."""
    assert client.get(
        "/auth/oauth2/confirm", query_string={"uri": URI}).status_code == 404
    assert client.get("/auth/oauth2/info").get_json()[
        "provider_signs_confirmations"] is False


def test_info_advertises_confirmations(orcid, client):
    info = client.get("/auth/oauth2/info").get_json()
    assert info["provider_signs_confirmations"] is True


def test_presets_for_openid_providers():
    from dserver_token_generator_plugin_oauth2.config import PROVIDER_PRESETS

    assert PROVIDER_PRESETS["orcid"]["scope"] == "openid"
    assert PROVIDER_PRESETS["orcid"]["issuer"] == ORCID
    assert PROVIDER_PRESETS["orcid_sandbox"]["issuer"] \
        == "https://sandbox.orcid.org"
    assert "issuer" not in PROVIDER_PRESETS["github"]
