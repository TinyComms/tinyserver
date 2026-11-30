# passkey-auto-upgrade

Verifies that when a server accepts built-in passkeys alongside an OIDC provider
(`sign_in_methods = "any"`):

1. A member signing in via the OIDC provider without a passkey is automatically served the
   built-in passkey setup screen inside `/v1/auth/callback` (no owner-sent claim link needed),
   can retry if cancelled, receives 10 recovery codes, and continues straight back to tinyclient.
2. Once they have a passkey, subsequent provider sign-ins redirect immediately without re-prompting.
3. A member who skips for now still gets signed in, and can later create their first passkey from
   an active session via `POST /v1/me/passkeys/link` without hitting `recent_sign_in_required`.
