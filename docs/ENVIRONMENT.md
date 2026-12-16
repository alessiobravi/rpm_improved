# Environment reference

Generated from `core/internal/config/config.go` by
`scripts/gen-docs.py` on 2026-12-16. Do not edit by hand.

Some of these are now **also settings in the panel**, under Settings:
the status page, ACME (whether it is on, the account e-mail, the
directory URL) and the WAF fail mode. Where a panel setting has been
given a value it wins, and the variable below is the default used until
it is. Setting one of those variables on an installation whose panel
setting is already set will appear to do nothing — change it in the
panel instead.

67 variables. A blank default means the feature is off until
the variable is set.

| Variable | Default |
|---|---|
| `RPM_ACME_DIRECTORY` | `"https://acme-v02.api.letsencrypt.org/directory"` |
| `RPM_ACME_EMAIL` | `—` |
| `RPM_ACME_ENABLED` | `"" (true when "true")` |
| `RPM_ACME_UPSTREAM` | `"rpm-core:8081"` |
| `RPM_APPSEC_ENDPOINT` | `—` |
| `RPM_BLOCK_PAGE` | `true, unless set to exactly "false"` |
| `RPM_BRAND_HIDE_AUTHOR` | `"" (true when "true")` |
| `RPM_BRAND_LOGO_URL` | `—` |
| `RPM_BRAND_NAME` | `—` |
| `RPM_BRAND_TAGLINE` | `—` |
| `RPM_CORS_ORIGINS` | `—` |
| `RPM_CROWDSEC_BOUNCER_KEY` | `—` |
| `RPM_CROWDSEC_ENABLED` | `"" (true when "true")` |
| `RPM_CROWDSEC_INTERVAL` | `"10s"` |
| `RPM_CROWDSEC_LAPI_URL` | `—` |
| `RPM_CROWDSEC_LOG_SINK` | `—` |
| `RPM_CROWDSEC_MACHINE` | `—` |
| `RPM_CROWDSEC_PASSWORD` | `—` |
| `RPM_CROWDSEC_TTL` | `"3600s"` |
| `RPM_CROWDSEC_ZONE` | `"16M"` |
| `RPM_DB_DSN` | `—` |
| `RPM_EVENTS_LISTEN` | `":1514"` |
| `RPM_EVENTS_TARGET` | `—` |
| `RPM_KEEP_ATTACKS_DAYS` | `90` |
| `RPM_KEEP_AUDIT_DAYS` | `365` |
| `RPM_KEEP_LOGINS_DAYS` | `90` |
| `RPM_KEEP_METRICS_DAYS` | `30` |
| `RPM_KEEP_UNBLOCK_DAYS` | `90` |
| `RPM_LISTEN` | `":8081"` |
| `RPM_LOGIN_LOCKOUT` | `15*time.Minute` |
| `RPM_LOGIN_MAX_ATTEMPTS` | `8` |
| `RPM_LOG_LEVEL` | `"info"` |
| `RPM_OIDC_ALLOW_INSECURE_ISSUER` | `"" (true when "true")` |
| `RPM_OIDC_ALLOW_SIGNUP` | `"" (true when "true")` |
| `RPM_OIDC_CLIENT_ID` | `—` |
| `RPM_OIDC_CLIENT_SECRET` | `—` |
| `RPM_OIDC_DEFAULT_ROLES` | `—` |
| `RPM_OIDC_GROUPS_CLAIM` | `"groups"` |
| `RPM_OIDC_ISSUER` | `—` |
| `RPM_OIDC_LABEL` | `"single sign-on"` |
| `RPM_OIDC_REDIRECT_URL` | `—` |
| `RPM_OIDC_ROLE_MAP` | `—` |
| `RPM_OIDC_SCOPES` | `"openid,profile,email"` |
| `RPM_RESOLVER` | `"127.0.0.11"` |
| `RPM_SESSION_IDLE` | `2*time.Hour` |
| `RPM_SESSION_MAX` | `12*time.Hour` |
| `RPM_SMTP_FROM` | `—` |
| `RPM_SMTP_HELO` | `—` |
| `RPM_SMTP_HOST` | `—` |
| `RPM_SMTP_INSECURE` | `"" (true when "true")` |
| `RPM_SMTP_PASSWORD` | `—` |
| `RPM_SMTP_PORT` | `—` |
| `RPM_SMTP_TLS` | `"" (true when "implicit")` |
| `RPM_SMTP_USERNAME` | `—` |
| `RPM_STATUS_PAGE` | `"" (true when "true")` |
| `RPM_STATUS_PAGE_TITLE` | `—` |
| `RPM_TENANT` | `"default"` |
| `RPM_TRUST_PROXY_HEADERS` | `"" (true when "true")` |
| `RPM_UI_ENABLED` | `true, unless set to exactly "false"` |
| `RPM_UNBLOCK_EXPIRE_DAYS` | `5` |
| `RPM_UNBLOCK_FORM` | `"" (true when "true")` |
| `RPM_UNBLOCK_PER_HOUR` | `5` |
| `RPM_UNBLOCK_URL` | `—` |
| `RPM_UPDATE_CHECK` | `true, unless set to exactly "false"` |
| `RPM_UPDATE_REPO` | `—` |
| `RPM_WEBAUTHN_ORIGIN` | `—` |
| `RPM_WEBAUTHN_RPID` | `—` |
