"""The creator identity through a whole dserver: core, this plugin as its
identity provider, and a dataset in storage.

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
from dserver_token_generator_plugin_oauth2 import identity

from .conftest import FRONTEND

TEST_MONGO_URI = os.environ.get("TEST_MONGO_URI")

pytestmark = pytest.mark.skipif(
    not TEST_MONGO_URI, reason="TEST_MONGO_URI is not set")

ORCID = "https://orcid.org"
SERVER = "https://dserver.example.org"
ALICE = "0000-0002-1825-0097"
BOB = "0000-0001-5109-3700"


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


def login(orcid_id):
    """Headers with the dserver token a login through ORCID results in."""
    token = bp_module.get_jwt_generator().generate_token(
        username=orcid_id,
        additional_claims={"provider": "orcid",
                           "provider_user_id": orcid_id})
    return {"Authorization": f"Bearer {token}",
            "Content-Type": "application/json"}


def upload(client, app, headers, name="e2e"):
    """Create a dataset in storage and register it, as a client does."""
    import dtoolcore
    from dservercore.utils import generate_dataset_info

    proto_dataset = dtoolcore.generate_proto_dataset(
        admin_metadata=dtoolcore.generate_admin_metadata(name, "fr_lp1029"),
        base_uri=app.base_uri)
    proto_dataset.create()
    proto_dataset.put_readme("---\ndescription: e2e")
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


def creators(dataset, suffix=""):
    return f"/creators/{quote(dataset.uri, safe='')}{suffix}"


def stored(dataset):
    import dtoolcore
    return dtoolcore.DataSet.from_uri(dataset.uri)


def test_plugin_is_the_identity_provider_of_the_core(dserver):
    from dserver_token_generator_plugin_oauth2 import (
        OAuth2TokenGeneratorPlugin,
    )
    assert [type(p) for p in dserver.identity_providers] \
        == [OAuth2TokenGeneratorPlugin]

    client = dserver.test_client()
    me = client.get("/identity/me", headers=login(ALICE)).get_json()
    assert me == {"scheme": "orcid", "id": f"{ORCID}/{ALICE}",
                  "confirmation_methods": ["provider", "server"]}


def test_server_vouches_for_login(dserver):
    client = dserver.test_client()
    alice = login(ALICE)
    dataset = upload(client, dserver, alice)

    r = client.put(creators(dataset), headers=alice, data=json.dumps(
        {"scheme": "orcid", "id": f"{ORCID}/{ALICE}"}))
    assert r.status_code == 200, r.get_data(as_text=True)

    # bob logged in with another ORCID iD.
    r = client.post(creators(dataset, "/confirmation"), headers=login(BOB),
                    data=json.dumps({"method": "server"}))
    assert r.status_code == 403

    r = client.post(creators(dataset, "/confirmation"), headers=alice,
                    data=json.dumps({"method": "server"}))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()["creator_confirmation_issuer"] == SERVER

    # Anyone can verify the dataset with the keys the server publishes,
    # without talking to the server about the dataset.
    keys = client.get("/identity/keys").get_json()
    assert [k["iss"] for k in keys["keys"]] == [SERVER]
    claims = stored(dataset).verify_creator(keys=keys)
    assert claims["iss"] == SERVER
    assert claims["sub"] == f"{ORCID}/{ALICE}"


def test_orcid_signs_in_web_browser(dserver, monkeypatch):
    """The whole round trip, with ORCID played by the test."""
    import dtool_identity_oidc

    orcid_key = rsa.generate_private_key(65537, 2048)
    orcid_keys = {"keys": [
        dtool_identity_oidc.public_jwk(orcid_key.public_key())]}
    monkeypatch.setattr(identity, "fetch_provider_keys", lambda: orcid_keys)

    client = dserver.test_client()
    alice = login(ALICE)
    dataset = upload(client, dserver, alice)
    client.put(creators(dataset), headers=alice, data=json.dumps(
        {"scheme": "orcid", "id": f"{ORCID}/{ALICE}"}))

    # 1. The client asks how to confirm, and gets a URL for the browser.
    r = client.post(
        creators(dataset, "/confirmation"), headers=alice,
        data=json.dumps({"return_url": f"{FRONTEND}/dataset"}))
    assert r.status_code == 202, r.get_data(as_text=True)
    url = urlsplit(r.get_json()["confirmation_url"])
    assert url.netloc == "dserver.example.org"

    # 2. The browser opens it (no dserver token) and is sent to ORCID with
    #    the nonce of the dataset.
    browser = dserver.test_client()
    r = browser.get(f"{url.path}?{url.query}")
    assert r.status_code == 302
    at_orcid = urlsplit(r.headers["Location"])
    assert at_orcid.netloc == "orcid.org"
    request_to_orcid = parse_qs(at_orcid.query)
    nonce = request_to_orcid["nonce"][0]
    assert nonce == stored(dataset).creator_confirmation_nonce()
    assert request_to_orcid["scope"] == ["openid"]

    # 3. ORCID authenticates the user and issues an ID token with the nonce.
    def orcid_token_endpoint(sub):
        kid = orcid_keys["keys"][0]["kid"]
        id_token = jwt.encode(
            {"iss": ORCID, "sub": sub, "aud": "APP-CLIENT", "nonce": nonce,
             "iat": 1765486400, "exp": 1765486400 + 86400,
             "given_name": "Josiah", "family_name": "Carberry"},
            orcid_key, algorithm="RS256", headers={"kid": kid})

        class Session:
            def create_authorization_url(self, url, **params):
                from urllib.parse import urlencode
                return url + "?" + urlencode(params), params["state"]

            def fetch_token(self, url, **kwargs):
                return {"access_token": "a", "id_token": id_token,
                        "orcid": sub, "name": "Josiah Carberry"}
        return Session

    # Someone else logging in at ORCID does not confirm alice's dataset.
    monkeypatch.setattr(
        bp_module, "create_oauth2_session", orcid_token_endpoint(BOB))
    r = browser.get(
        f"/auth/oauth2/callback?code=c&state={request_to_orcid['state'][0]}")
    assert r.headers["Location"] \
        == f"{FRONTEND}/dataset?creator_confirmation=failed"
    assert "creator_confirmation_token" not in stored(dataset).creator

    # alice does.
    r = browser.get(f"{url.path}?{url.query}")
    state = parse_qs(urlsplit(r.headers["Location"]).query)["state"][0]
    monkeypatch.setattr(
        bp_module, "create_oauth2_session", orcid_token_endpoint(ALICE))
    r = browser.get(f"/auth/oauth2/callback?code=c&state={state}")
    assert r.headers["Location"] \
        == f"{FRONTEND}/dataset?creator_confirmation=confirmed"

    # 4. The dataset carries the signature of ORCID ...
    creator = stored(dataset).creator
    assert creator["creator_id"] == f"{ORCID}/{ALICE}"
    assert creator["creator_confirmation_issuer"] == ORCID
    assert creator["creator_confirmed_at"] == 1765486400
    # ... which verifies with the keys of ORCID alone,
    claims = stored(dataset).verify_creator(keys=orcid_keys)
    assert claims["sub"] == ALICE
    # ... and the server lists the identity as confirmed.
    r = client.get(creators(dataset), headers=login(BOB))
    assert r.get_json()["creator_confirmation_issuer"] == ORCID
    hits = client.post(
        "/uris", data=json.dumps({}), headers=alice).get_json()
    (hit,) = [h for h in hits if h["uri"] == dataset.uri]
    assert hit["creator_id"] == f"{ORCID}/{ALICE}"
    assert hit["creator_confirmed_at"] == 1765486400

    # 5. The server archived the key of ORCID and publishes it.
    keys = client.get("/identity/keys").get_json()["keys"]
    assert {k["iss"] for k in keys} == {SERVER, ORCID}

    # 6. Re-indexing the dataset from storage keeps it confirmed: the
    #    server verifies the token with the archived key, even if ORCID
    #    cannot be reached.
    from dservercore.sql_models import Dataset
    from dservercore.utils import generate_dataset_info, register_dataset

    def unreachable():
        raise OSError("no route to host")

    monkeypatch.setattr(identity, "fetch_provider_keys", unreachable)
    register_dataset(generate_dataset_info(stored(dataset), dserver.base_uri))
    row = Dataset.query.filter_by(uri=dataset.uri).first()
    assert row.creator_confirmation_issuer == ORCID
    assert row.creator_confirmation_token \
        == creator["creator_confirmation_token"]
