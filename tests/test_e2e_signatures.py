"""Signatures through a whole dserver: core, this plugin as its identity
provider, and datasets in storage.

Needs the MongoDB of the search and retrieve plugins: set TEST_MONGO_URI.
"""

import json
import os
import random
import string
from urllib.parse import parse_qs, quote, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import dserver_token_generator_plugin_oauth2.blueprint as bp_module
from dserver_token_generator_plugin_oauth2 import identity, signing

from .conftest import FRONTEND

TEST_MONGO_URI = os.environ.get("TEST_MONGO_URI")

pytestmark = pytest.mark.skipif(
    not TEST_MONGO_URI, reason="TEST_MONGO_URI is not set")

ORCID = "https://orcid.org"
SERVER = "https://dserver.example.org"
ALICE = "0000-0002-1825-0097"
BOB = "0000-0001-5109-3700"
SIGNED_AT = 1765486400
RETURN_URL = f"{FRONTEND}/dataset"


@pytest.fixture
def dserver(monkeypatch, rsa_key_files, tmp_path):
    """A dserver with this plugin configured for ORCID, and two users."""
    from flask import current_app
    from dservercore import create_app, sql_db
    from dservercore.utils import (
        register_base_uri,
        register_permissions,
        register_users,
    )
    import dtoolcore.utils

    private_path, public_path = rsa_key_files
    for key, value in {
        "OAUTH2_PROVIDER_NAME": "orcid",
        "OAUTH2_AUTHORIZATION_URL": f"{ORCID}/oauth/authorize",
        "OAUTH2_TOKEN_URL": f"{ORCID}/oauth/token",
        "OAUTH2_ISSUER": ORCID,
        "OAUTH2_SCOPE": "openid",
        "OAUTH2_CLIENT_ID": "APP-CLIENT",
        "OAUTH2_CLIENT_SECRET": "client-secret",
        "OAUTH2_BASE_URL": SERVER,
        "OAUTH2_FRONTEND_URL": FRONTEND,
        "OAUTH2_LOGIN_SUCCESS_REDIRECT": f"{FRONTEND}/",
        "OAUTH2_LOGIN_ERROR_REDIRECT": f"{FRONTEND}/login?error=auth_failed",
        "JWT_PRIVATE_KEY_FILE": private_path,
        "JWT_PUBLIC_KEY_FILE": public_path,
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(bp_module, "_config", None)
    monkeypatch.setattr(bp_module, "_jwt_generator", None)
    monkeypatch.setattr(bp_module, "_user_provisioner", None)

    db_name = "test_" + "".join(random.choices(string.ascii_lowercase, k=9))
    app = create_app({
        "CONFIG_SECRETS_TO_OBFUSCATE": [],
        "API_TITLE": "dservercore API",
        "API_VERSION": "v1",
        "OPENAPI_VERSION": "3.0.2",
        "SECRET_KEY": "secret",
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
        "SQLALCHEMY_TRACK_MODIFICATIONS": False,
        "RETRIEVE_MONGO_URI": TEST_MONGO_URI,
        "RETRIEVE_MONGO_DB": db_name,
        "RETRIEVE_MONGO_COLLECTION": "datasets",
        "SEARCH_MONGO_URI": TEST_MONGO_URI,
        "SEARCH_MONGO_DB": db_name,
        "SEARCH_MONGO_COLLECTION": "datasets",
        "MONGO_URI": TEST_MONGO_URI,
        "MONGO_DB": db_name,
        "MONGO_COLLECTION": "dependencies",
        "JWT_ALGORITHM": "RS256",
        "JWT_PUBLIC_KEY": open(public_path).read(),
        "JWT_TOKEN_LOCATION": "headers",
        "JWT_HEADER_NAME": "Authorization",
        "JWT_HEADER_TYPE": "Bearer",
        "JWT_DECODE_AUDIENCE": "dserver",
        "JWT_DECODE_ISSUER": "dserver",
    })

    context = app.app_context()
    context.push()
    sql_db.Model.metadata.create_all(sql_db.engine)

    register_users([dict(username=ALICE), dict(username=BOB)])
    base_uri = dtoolcore.utils.sanitise_uri(str(tmp_path))
    register_base_uri(base_uri)
    register_permissions(base_uri, {
        "users_with_search_permissions": [ALICE, BOB],
        "users_with_register_permissions": [ALICE],
    })
    app.base_uri = base_uri

    yield app

    current_app.retrieve.client.drop_database(db_name)
    current_app.retrieve.client.close()
    current_app.search.client.drop_database(db_name)
    current_app.search.client.close()
    sql_db.session.remove()
    context.pop()


class Orcid:
    """ORCID, played by the test: its key, and its token endpoint."""

    def __init__(self, monkeypatch):
        import dtool_identity_oidc

        self.monkeypatch = monkeypatch
        self.key = rsa.generate_private_key(65537, 2048)
        self.keys = {"keys": [
            dtool_identity_oidc.public_jwk(self.key.public_key())]}
        monkeypatch.setattr(identity, "fetch_provider_keys", lambda: self.keys)
        self.create_oauth2_session = bp_module.create_oauth2_session

    def id_token(self, sub, nonce, key=None):
        return jwt.encode(
            {"iss": ORCID, "sub": sub, "aud": "APP-CLIENT", "nonce": nonce,
             "iat": SIGNED_AT, "exp": SIGNED_AT + 86400,
             "given_name": "Josiah", "family_name": "Carberry"},
            key or self.key, algorithm="RS256",
            headers={"kid": self.keys["keys"][0]["kid"]})

    def authenticates(self, sub, nonce, key=None):
        """Let the token endpoint answer with an ID token for the user."""
        id_token = self.id_token(sub, nonce, key=key)

        def session():
            # Only the request to the token endpoint is answered here.
            session = self.create_oauth2_session()
            session.fetch_token = lambda url, **kwargs: {
                "access_token": "a", "id_token": id_token,
                "orcid": sub, "name": "Josiah Carberry"}
            return session

        self.monkeypatch.setattr(bp_module, "create_oauth2_session", session)
        return id_token


@pytest.fixture
def orcid(dserver, monkeypatch):
    return Orcid(monkeypatch)


def login(orcid_id):
    """Headers with the dserver token a login through ORCID results in."""
    token = bp_module.get_jwt_generator().generate_token(
        username=orcid_id,
        additional_claims={"provider": "orcid",
                           "provider_user_id": orcid_id})
    return {"Authorization": f"Bearer {token}",
            "Content-Type": "application/json"}


def upload(client, app, headers, name="e2e", creator=None):
    """Create a dataset in storage and register it, as a client does."""
    import dtoolcore
    from dservercore.utils import generate_dataset_info

    proto_dataset = dtoolcore.generate_proto_dataset(
        admin_metadata=dtoolcore.generate_admin_metadata(name, "fr_lp1029"),
        base_uri=app.base_uri)
    proto_dataset.create()
    proto_dataset.put_readme("---\ndescription: e2e")
    if creator is not None:
        # The creator is named before freezing, and frozen with the dataset.
        proto_dataset.put_creator("orcid", f"{ORCID}/{creator}")
    proto_dataset.freeze()
    dataset = dtoolcore.DataSet.from_uri(proto_dataset.uri)

    info = generate_dataset_info(dataset, app.base_uri)
    info["frozen_at"] = str(info["frozen_at"])
    info["created_at"] = str(info["created_at"])
    info.pop("dtoolcore_version", None)
    response = client.put(
        f"/uris/{quote(dataset.uri, safe='')}", data=json.dumps(info),
        headers=headers)
    assert response.status_code == 201, response.get_data(as_text=True)
    return dataset


def signatures(dataset, suffix=""):
    return f"/signatures/{quote(dataset.uri, safe='')}{suffix}"


def request_signature(client, headers, dataset, **body):
    return client.post(
        signatures(dataset, "/request"), headers=headers,
        data=json.dumps(body))


def listed(client, headers, dataset):
    r = client.get(signatures(dataset), headers=headers)
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()["signatures"]


def stored(dataset):
    """The signature records of the dataset in storage, by name."""
    import dtoolcore
    dataset = dtoolcore.DataSet.from_uri(dataset.uri)
    return {name: dataset.get_signature(name)
            for name in dataset.list_signature_names()}


def admin_metadata_bytes(dataset):
    with open(dataset._storage_broker.get_admin_metadata_key(), "rb") as fh:
        return fh.read()


def to_orcid(app, client, headers, dataset, browser=None):
    """Ask dserver to sign and follow the browser to ORCID.

    :returns: the browser, and the nonce and the state it arrived with
    """
    r = request_signature(client, headers, dataset, return_url=RETURN_URL)
    assert r.status_code == 202, r.get_data(as_text=True)
    assert r.get_json()["signature"] is None
    url = urlsplit(r.get_json()["signing_url"])
    assert f"{url.scheme}://{url.netloc}{url.path}" \
        == f"{SERVER}/auth/oauth2/sign"

    # The web browser carries no dserver token.
    browser = browser or app.test_client()
    r = browser.get(f"{url.path}?{url.query}")
    assert r.status_code == 302, r.get_data(as_text=True)
    at_orcid = urlsplit(r.headers["Location"])
    assert at_orcid.netloc == "orcid.org"
    query = parse_qs(at_orcid.query)
    assert query["scope"] == ["openid"]
    return browser, query["nonce"][0], query["state"][0]


def back_from_orcid(browser, state):
    """Follow the browser back from ORCID; return where it ends up."""
    r = browser.get(f"/auth/oauth2/callback?code=c&state={state}")
    assert r.status_code == 302
    return r.headers["Location"]


SIGNED = f"{RETURN_URL}?signature=signed"
FAILED = f"{RETURN_URL}?signature=failed"


def test_plugin_is_the_identity_provider_of_the_core(dserver):
    from dserver_token_generator_plugin_oauth2 import (
        OAuth2TokenGeneratorPlugin,
    )
    assert [type(p) for p in dserver.identity_providers] \
        == [OAuth2TokenGeneratorPlugin]

    client = dserver.test_client()
    me = client.get("/identity/me", headers=login(ALICE)).get_json()
    assert me == {"scheme": "orcid", "id": f"{ORCID}/{ALICE}",
                  "signing_methods": ["provider", "server"]}


def test_server_vouches_for_login(dserver):
    import dtoolcore

    client = dserver.test_client()
    alice = login(ALICE)
    dataset = upload(client, dserver, alice)
    before = admin_metadata_bytes(dataset)

    # The dataset names no creator: who uploaded it signs, nobody else.
    r = request_signature(client, login(BOB), dataset, method="server")
    assert r.status_code == 403
    assert stored(dataset) == {}

    r = request_signature(client, alice, dataset, method="server")
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["signing_url"] is None
    signature = r.get_json()["signature"]
    assert signature["issuer"] == SERVER
    assert signature["subject"] == f"{ORCID}/{ALICE}"
    assert signature["role"] == "creator"
    assert list(stored(dataset)) == [signature["name"]]
    assert admin_metadata_bytes(dataset) == before

    # Anyone can verify the dataset with the keys the server publishes,
    # without talking to the server about the dataset.
    keys = client.get("/identity/keys").get_json()
    assert [k["iss"] for k in keys["keys"]] == [SERVER]
    signed = dtoolcore.SignedDataSet.from_uri(dataset.uri, keys=keys)
    assert signed.signers == [f"{ORCID}/{ALICE}"]


def test_orcid_signs_in_web_browser(dserver, orcid, monkeypatch):
    """The whole round trip, with ORCID played by the test."""
    import dtoolcore
    import dtoolcore.signature

    client = dserver.test_client()
    alice = login(ALICE)
    dataset = upload(client, dserver, alice)
    before = admin_metadata_bytes(dataset)

    # 1. alice asks dserver to sign and gets a URL for the web browser,
    #    which is sent to ORCID with the nonce of the statement to sign.
    browser, nonce, state = to_orcid(dserver, client, alice, dataset)
    statement = dtoolcore.DataSet.from_uri(dataset.uri).signature_statement(
        "orcid", f"{ORCID}/{ALICE}")
    assert nonce == dtoolcore.signature.statement_nonce(statement)
    assert stored(dataset) == {}

    # 2. ORCID authenticates alice and issues an ID token with the nonce;
    #    the browser returns to the web app.
    id_token = orcid.authenticates(ALICE, nonce)
    assert back_from_orcid(browser, state) == SIGNED

    # 3. The signature is a record of its own in the dataset in storage ...
    name = dtoolcore.signature.signature_name(id_token)
    record = {"statement": statement, "issuer": ORCID, "token": id_token}
    assert stored(dataset) == {name: record}
    broker = dtoolcore.DataSet.from_uri(dataset.uri)._storage_broker
    with open(broker.get_signature_key(name)) as fh:
        assert json.load(fh) == record
    # ... that is written once: nothing replaces it,
    with pytest.raises(ValueError):
        broker.put_signature(name, dict(record, issuer=SERVER))
    assert stored(dataset) == {name: record}
    # ... and nothing else in the frozen dataset has changed.
    assert admin_metadata_bytes(dataset) == before
    assert dtoolcore.DataSet.from_uri(dataset.uri).creator == {}

    # 4. It verifies with the keys of ORCID alone, without this server,
    signed = dtoolcore.SignedDataSet.from_uri(dataset.uri, keys=orcid.keys)
    (verified,) = signed.signatures
    assert verified["name"] == name
    assert signed.signers == [f"{ORCID}/{ALICE}"]
    # ... and the server indexed it.
    (by_orcid,) = listed(client, login(BOB), dataset)
    assert by_orcid["name"] == name
    assert by_orcid["issuer"] == ORCID
    assert by_orcid["subject"] == f"{ORCID}/{ALICE}"
    assert by_orcid["signed_at"] == SIGNED_AT
    assert by_orcid["readme_changed"] is False
    assert by_orcid["statement"] == statement
    assert by_orcid["token"] == id_token
    hits = client.post(
        "/uris", data=json.dumps({}), headers=alice).get_json()
    (hit,) = [h for h in hits if h["uri"] == dataset.uri]
    assert [(s["name"], s["issuer"]) for s in hit["signatures"]] \
        == [(name, ORCID)]

    # 5. The server may sign too: a second signature is added next to the
    #    first, which stays as it is.
    r = request_signature(client, alice, dataset, method="server")
    assert r.status_code == 200, r.get_data(as_text=True)
    by_server = r.get_json()["signature"]
    assert by_server["issuer"] == SERVER
    assert by_server["name"] != name
    assert set(stored(dataset)) == {name, by_server["name"]}
    assert stored(dataset)[name] == record
    assert listed(client, alice, dataset) == [by_orcid, by_server]
    assert admin_metadata_bytes(dataset) == before

    # 6. The server archived the key of ORCID and publishes it.
    keys = client.get("/identity/keys").get_json()["keys"]
    assert {k["iss"] for k in keys} == {SERVER, ORCID}

    # 7. Re-indexing the dataset from storage keeps the signatures: the
    #    server verifies the token with the archived key, even if ORCID
    #    cannot be reached.
    from dservercore.utils import generate_dataset_info, register_dataset

    def unreachable():
        raise OSError("no route to host")

    monkeypatch.setattr(identity, "fetch_provider_keys", unreachable)
    register_dataset(generate_dataset_info(
        dtoolcore.DataSet.from_uri(dataset.uri), dserver.base_uri))
    assert listed(client, alice, dataset) == [by_orcid, by_server]


def test_nobody_signs_as_somebody_else(dserver, orcid):
    """The ID token has to be for the identity of the dserver login."""
    client = dserver.test_client()
    alice = login(ALICE)
    dataset = upload(client, dserver, alice)

    # alice is logged in to dserver; bob authenticates at ORCID.
    browser, nonce, state = to_orcid(dserver, client, alice, dataset)
    orcid.authenticates(BOB, nonce)
    assert back_from_orcid(browser, state) == FAILED

    # A token for alice that ORCID did not sign.
    browser, nonce, state = to_orcid(dserver, client, alice, dataset)
    orcid.authenticates(ALICE, nonce, key=rsa.generate_private_key(65537, 2048))
    assert back_from_orcid(browser, state) == FAILED

    assert stored(dataset) == {}
    assert listed(client, alice, dataset) == []


def test_user_who_may_not_sign_is_refused_before_the_provider(dserver, orcid):
    client = dserver.test_client()
    alice, bob = login(ALICE), login(BOB)
    # alice uploads a dataset that names nobody, and one that names bob.
    of_alice = upload(client, dserver, alice, "of-alice")
    of_bob = upload(client, dserver, alice, "of-bob", creator=BOB)

    for headers, dataset, username in (
            (bob, of_alice, BOB), (alice, of_bob, ALICE)):
        # The core does not hand out a URL for the web browser ...
        for method in (None, "provider"):
            r = request_signature(client, headers, dataset, method=method)
            assert r.status_code == 403

        # ... and a URL obtained otherwise does not lead to the provider.
        ticket = signing.issue_ticket(
            username, {"scheme": "orcid", "id": f"{ORCID}/{username}"},
            dataset.uri)
        browser = dserver.test_client()
        r = browser.get("/auth/oauth2/sign", query_string={
            "uri": dataset.uri, "ticket": ticket})
        assert r.status_code == 403
        assert "Location" not in r.headers
        with browser.session_transaction() as session:
            assert signing.SESSION_KEY not in session

    # A ticket naming an identity the user did not log in with: the dataset
    # names bob, but alice is not bob.
    ticket = signing.issue_ticket(
        ALICE, {"scheme": "orcid", "id": f"{ORCID}/{ALICE}"}, of_bob.uri)
    assert dserver.test_client().get("/auth/oauth2/sign", query_string={
        "uri": of_bob.uri, "ticket": ticket}).status_code == 403

    # Without a ticket nobody is sent anywhere.
    assert dserver.test_client().get("/auth/oauth2/sign", query_string={
        "uri": of_alice.uri}).status_code == 401
    assert stored(of_alice) == {} and stored(of_bob) == {}

    # bob, whom the dataset names, signs it.
    browser, nonce, state = to_orcid(dserver, client, bob, of_bob)
    orcid.authenticates(BOB, nonce)
    assert back_from_orcid(browser, state) == SIGNED
    (signature,) = listed(client, alice, of_bob)
    assert signature["subject"] == f"{ORCID}/{BOB}"
    assert signature["issuer"] == ORCID


def test_mismatching_statement_or_nonce_is_refused(dserver, orcid):
    import dtoolcore
    import dtoolcore.signature

    client = dserver.test_client()
    alice = login(ALICE)
    dataset = upload(client, dserver, alice)
    other = upload(client, dserver, alice, "other")
    statement = dtoolcore.DataSet.from_uri(dataset.uri).signature_statement(
        "orcid", f"{ORCID}/{ALICE}")
    statement_of_bob = dict(statement, subject=f"{ORCID}/{BOB}")
    statement_of_other = dtoolcore.DataSet.from_uri(
        other.uri).signature_statement("orcid", f"{ORCID}/{ALICE}")
    nonce_of = dtoolcore.signature.statement_nonce

    # ORCID signed another nonce: a login, or a statement about another
    # dataset.
    for wrong in ("nonce-of-a-login", nonce_of(statement_of_other)):
        browser, nonce, state = to_orcid(dserver, client, alice, dataset)
        assert nonce == nonce_of(statement)
        orcid.authenticates(ALICE, wrong)
        assert back_from_orcid(browser, state) == FAILED

    # The statement kept across the redirect is not the one ORCID was asked
    # to sign. (Rewriting the session takes the SECRET_KEY of the server.)
    def tamper(browser, **changes):
        with browser.session_transaction() as session:
            session[signing.SESSION_KEY] = dict(
                session[signing.SESSION_KEY], **changes)

    cases = [
        # (what is changed, who authenticates at ORCID, with which nonce)
        (dict(statement=statement_of_bob), BOB, nonce_of(statement)),
        (dict(statement=statement_of_bob), BOB, nonce_of(statement_of_bob)),
        (dict(statement=statement_of_bob, nonce=nonce_of(statement_of_bob)),
         BOB, nonce_of(statement_of_bob)),
        (dict(statement=statement_of_other), ALICE, nonce_of(statement)),
        (dict(statement=statement_of_other,
              nonce=nonce_of(statement_of_other)),
         ALICE, nonce_of(statement_of_other)),
        (dict(statement=dict(statement, content_digest="0" * 64)),
         ALICE, nonce_of(statement)),
        (dict(nonce="another-nonce"), ALICE, "another-nonce"),
    ]
    for changes, sub, signed_nonce in cases:
        browser, nonce, state = to_orcid(dserver, client, alice, dataset)
        tamper(browser, **changes)
        orcid.authenticates(sub, signed_nonce)
        assert back_from_orcid(browser, state) == FAILED, changes

    # The answer of ORCID to one browser does not complete the signing
    # another browser started.
    browser, nonce, state = to_orcid(dserver, client, alice, dataset)
    orcid.authenticates(ALICE, nonce)
    assert "error=auth_failed" in back_from_orcid(dserver.test_client(), state)

    assert stored(dataset) == {} and stored(other) == {}
    assert listed(client, alice, dataset) == []

    # Untampered, the same round trip signs.
    assert back_from_orcid(browser, state) == SIGNED
    assert len(stored(dataset)) == 1
