Changelog
=========

All notable changes to this project will be documented in this file.

The format is based on `Keep a Changelog <https://keepachangelog.com/en/1.0.0/>`_,
and this project adheres to `Semantic Versioning <https://semver.org/spec/v2.0.0.html>`_.


[0.1.1] - 2026-11-29
--------------------

Fixed
~~~~~

- Declare the dependency on ``requests``: the plugin uses authlib's
  ``requests_client``, and authlib does not install ``requests``. Without
  it dserver failed at startup with ``ModuleNotFoundError: No module named
  'requests'`` unless another package happened to install it


[0.1.0] - 2026-11-30
--------------------

First release of the OAuth 2.0 / OpenID Connect token generator plugin for
dserver. Users log in with an external identity provider (e.g. ORCID,
GitHub, Google) and receive a dserver JWT.

Added
~~~~~

- Browser login with the OAuth 2.0 authorization code flow under
  ``/auth/oauth2``:

  - ``GET /auth/oauth2/login`` (optional ``next`` return URL) and
    ``GET /auth/oauth2/callback``; the OAuth2 ``state`` parameter protects
    against CSRF
  - ``GET``/``POST /auth/oauth2/logout`` - clears the session; redirects
    browsers to the frontend and returns JSON to clients that ask for it
  - ``GET /auth/oauth2/token`` - the JWT of the current session
  - ``POST /auth/oauth2/refresh`` and ``POST /auth/oauth2/verify``
  - ``GET /auth/oauth2/info`` - provider name, login URL and whether the
    plugin is configured

- After login the JWT is passed to the webapp in the URL fragment
  (``#token=...``) of the redirect, which is never sent to servers. With
  ``OAUTH2_DELIVER_TOKEN_IN_FRAGMENT=false`` the token stays out of all URLs
  and a same-origin webapp fetches it from ``GET /auth/oauth2/token``.
  Return URLs are accepted only as relative paths or on the origins of the
  configured frontend, redirect and base URLs
- Device authorization flow (RFC 8628) for command-line clients such as
  ``dtool dserver login``: ``POST /auth/oauth2/device``,
  ``POST /auth/oauth2/device/token``, and ``GET /auth/oauth2/device/<user_code>``
  plus ``POST .../approve`` / ``.../deny`` for the webapp (Bearer token
  required). Pending requests are stored in the ``oauth2_device_authorization``
  table; run ``flask db migrate`` and ``flask db upgrade`` after installing
- Bounded sessions: tokens record the login time (``auth_time``); refresh
  and device approval never extend a session beyond
  ``JWT_MAX_SESSION_HOURS`` after the login
- Tokens carry audience (``aud``) and issuer (``iss``) claims matching
  dserver's ``JWT_DECODE_AUDIENCE`` / ``JWT_DECODE_ISSUER`` (default
  ``dserver``)
- Users are not created on login: they must be registered in dserver with
  the username the provider reports; their display name is filled in from
  the provider if not set
- ``flask oauth2`` commands: ``show-config``, ``validate-config``,
  ``test-connection``, ``test-jwt``, ``list-presets`` and ``show-preset``
  (presets for ORCID, ORCID sandbox, GitHub and Google)
- Configuration (environment variables):

  - Required: ``OAUTH2_AUTHORIZATION_URL``, ``OAUTH2_TOKEN_URL``,
    ``OAUTH2_CLIENT_ID``, ``OAUTH2_CLIENT_SECRET``, and Flask
    ``SECRET_KEY`` (dserver refuses to start without it outside
    development mode)
  - Provider: ``OAUTH2_PROVIDER_NAME`` (default ``oauth2``),
    ``OAUTH2_BASE_URL`` (default ``http://localhost:5000``),
    ``OAUTH2_USERINFO_URL``, ``OAUTH2_SCOPE`` (default ``openid``),
    ``OAUTH2_REDIRECT_URI`` (default
    ``{OAUTH2_BASE_URL}/auth/oauth2/callback``), ``OAUTH2_ATTRIBUTE_MAP``,
    ``OAUTH2_USERNAME_FIELD`` (default ``user_id``)
  - Tokens: ``JWT_PRIVATE_KEY_FILE``, ``JWT_PUBLIC_KEY_FILE``,
    ``JWT_ALGORITHM`` (default ``RS256``), ``JWT_ISSUER``,
    ``JWT_AUDIENCE``, ``JWT_TOKEN_EXPIRY_HOURS`` (default 24),
    ``JWT_MAX_SESSION_HOURS`` (default 168)
  - Redirects: ``OAUTH2_FRONTEND_URL`` (default ``/``),
    ``OAUTH2_LOGIN_SUCCESS_REDIRECT`` (default ``/``),
    ``OAUTH2_LOGIN_ERROR_REDIRECT`` (default ``/login?error=auth_failed``),
    ``OAUTH2_DELIVER_TOKEN_IN_FRAGMENT`` (default ``true``)
  - Device login: ``OAUTH2_DEVICE_VERIFICATION_URL`` (default: the
    frontend URL if absolute, else the base URL),
    ``OAUTH2_DEVICE_CODE_LIFETIME_SECONDS`` (default 600),
    ``OAUTH2_DEVICE_POLL_INTERVAL`` (default 5)

Dependencies
~~~~~~~~~~~~

- Python 3.10 or later
- ``dservercore>=0.23.0`` (audience/issuer checks, user display names)
