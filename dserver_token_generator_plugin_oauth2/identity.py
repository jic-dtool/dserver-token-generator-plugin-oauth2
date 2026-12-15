"""Identities of users, and signatures made with them.

A user who logs in proves to the identity provider that they hold an
identity, e.g. an ORCID iD. With it the user can sign a frozen dataset, e.g.
as its creator: a *signature* is a statement about the dataset together
with a token an issuer signed for that statement (see
``dtoolcore.signature`` and ``dservercore.signatures``). This module
implements ``dservercore.IdentityProviderABC`` for the plugin:

- The identity of a user is ``<issuer>/<id at the provider>`` for OpenID
  Connect providers (``OAUTH2_ISSUER``), e.g.
  ``https://orcid.org/0000-0002-1825-0097``, and the id at the provider
  otherwise.
- The identity provider signs itself, if it is an OpenID Connect provider:
  the user is sent through the provider with the nonce of the statement,
  and the ID token that comes back carries it (see the signing module).
  Such a signature is a statement by the provider and does not depend on
  this server.
- This server signs with the key it signs its own tokens with, vouching for
  a login. Its public key is published at
  ``<OAUTH2_BASE_URL>/identity/keys``.
- The keys of the identity provider are archived when seen, so that tokens
  can still be verified after the provider has replaced its keys.
"""

import logging
from datetime import datetime, timezone

import dtool_identity_oidc
from dservercore import ValidationError

logger = logging.getLogger(__name__)


def _config():
    from .blueprint import get_config
    return get_config()


def _jwt_generator():
    from .blueprint import get_jwt_generator
    return get_jwt_generator()


def server_issuer():
    """Return the issuer of signatures made by this server."""
    return _config().base_url.rstrip("/")


def provider_issuer():
    """Return the issuer of the identity provider, or None."""
    return _config().oauth2.issuer.rstrip("/") or None


def provider_signs():
    """Return True if the identity provider signs datasets itself.

    That takes an OpenID Connect provider: it issues ID tokens, signed with
    keys it publishes, that repeat the nonce of the request.
    """
    oauth2 = _config().oauth2
    return bool(
        oauth2.provider_signs
        and provider_issuer()
        and oauth2.authorization_url
        and "openid" in oauth2.scope.split()
    )


def identity_id(provider_user_id):
    """Return the identity of the user with the given id at the provider."""
    issuer = provider_issuer()
    if issuer:
        return "{}/{}".format(issuer, provider_user_id)
    return str(provider_user_id)


def identity_of(jwt_claims):
    """Return the identity a dserver token was issued for, or None."""
    oauth2 = _config().oauth2
    if jwt_claims.get("provider") != oauth2.name:
        return None
    provider_user_id = jwt_claims.get("provider_user_id")
    if not provider_user_id:
        return None
    return {
        "scheme": oauth2.identity_scheme or oauth2.name,
        "id": identity_id(provider_user_id),
    }


def signature_issuers():
    """Return the issuers whose signatures this server verifies."""
    issuers = [server_issuer()]
    if provider_issuer():
        issuers.append(provider_issuer())
    return issuers


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------

def server_key():
    """Return the public key of this server as a JSON Web Key, or None."""
    try:
        return dtool_identity_oidc.public_jwk(
            _jwt_generator().public_key, issuer=server_issuer())
    except Exception as e:
        logger.warning("No public key of this server: %s", e)
        return None


def _archive(jwks, issuer):
    """Remember the keys of the identity provider."""
    from dservercore import sql_db
    from .sql_models import ProviderKey

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        for jwk in jwks.get("keys", []):
            kid = jwk.get("kid")
            if not kid:
                continue
            entry = ProviderKey.query.filter_by(
                issuer=issuer, kid=kid).first()
            if entry is None:
                sql_db.session.add(ProviderKey(
                    issuer=issuer, kid=kid, jwk=dict(jwk),
                    first_seen_at=now, last_seen_at=now))
            else:
                entry.last_seen_at = now
        sql_db.session.commit()
    except Exception as e:  # e.g. the table has not been migrated in
        sql_db.session.rollback()
        logger.warning("Could not archive the keys of %s: %s", issuer, e)


def archived_keys(issuer=None):
    """Return the archived keys of the identity provider."""
    from dservercore import sql_db
    from .sql_models import ProviderKey

    try:
        query = ProviderKey.query
        if issuer is not None:
            query = query.filter_by(issuer=issuer)
        return [
            dict(entry.jwk, iss=entry.issuer, kid=entry.kid,
                 first_seen_at=entry.first_seen_at.replace(
                     tzinfo=timezone.utc).timestamp(),
                 last_seen_at=entry.last_seen_at.replace(
                     tzinfo=timezone.utc).timestamp())
            for entry in query.order_by(ProviderKey.first_seen_at).all()
        ]
    except Exception as e:
        sql_db.session.rollback()
        logger.warning("Could not read the key archive: %s", e)
        return []


def fetch_provider_keys():
    """Return the key set the identity provider publishes now."""
    jwks_url = _config().oauth2.jwks_url
    if jwks_url:
        return dtool_identity_oidc._get_json(jwks_url)
    return dtool_identity_oidc.fetch_keys(provider_issuer(), use_cache=False)


def provider_keys(kid=None):
    """Return the keys to verify a token of the identity provider with.

    The provider is asked for its keys, which are archived; a key it no
    longer publishes is taken from the archive.
    """
    issuer = provider_issuer()
    published = []
    try:
        jwks = fetch_provider_keys()
        _archive(jwks, issuer)
        published = list(jwks.get("keys", []))
    except Exception as e:
        logger.warning("No keys from %s: %s", issuer, e)
    if kid is not None and any(k.get("kid") == kid for k in published):
        return published
    known = {k.get("kid") for k in published}
    return published + [
        k for k in archived_keys(issuer) if k.get("kid") not in known]


def signing_keys():
    """Return the key of this server and the archived provider keys."""
    keys = []
    key = server_key()
    if key is not None:
        keys.append(key)
    keys.extend(archived_keys())
    return keys


# --------------------------------------------------------------------------
# Signatures
# --------------------------------------------------------------------------

def verify_signature(token, nonce, expected_id):
    """Return the claims of the token of a signature; raise ValidationError.

    The token has to be signed by this server or by the identity provider,
    for the identity and with the nonce.
    """
    try:
        header, unverified = dtool_identity_oidc.unverified_token(token)
        issuer = str(unverified.get("iss", "")).rstrip("/")
        if issuer == server_issuer():
            key = server_key()
            keys = [key] if key is not None else []
        elif provider_issuer() and issuer == provider_issuer():
            keys = provider_keys(header.get("kid"))
        else:
            raise ValidationError(
                "Signatures issued by {} are not accepted".format(
                    issuer or "nobody"))
        return dtool_identity_oidc.verify_token(
            token, nonce=nonce, expected_id=expected_id, issuer=issuer,
            keys={"keys": keys})
    except dtool_identity_oidc.TokenVerificationError as e:
        raise ValidationError(str(e))


def sign(identity, nonce):
    """Return a token for the identity signed by this server, or None."""
    oauth2 = _config().oauth2
    try:
        private_key = _jwt_generator().private_key
    except Exception as e:
        logger.warning("This server cannot sign: %s", e)
        return None
    return dtool_identity_oidc.sign_token(
        private_key, server_issuer(), identity["id"], nonce,
        claims={
            "scheme": identity.get("scheme"),
            # How the server knows: the user logged in with this provider.
            "provider": oauth2.name,
        })
