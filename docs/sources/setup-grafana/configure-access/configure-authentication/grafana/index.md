---
aliases:
  - ../../../auth/grafana/ # /docs/grafana/next/auth/grafana/
  - ../../configure-security/setup-grafana/configure-security/configure-authentication/grafana/ # /docs/grafana/next/setup-grafana/configure-security/setup-grafana/configure-security/configure-authentication/grafana/
  - ../../configure-security/configure-authentication/grafana/ # /docs/grafana/next/setup-grafana/configure-security/configure-authentication/grafana/
description: Learn how to configure basic authentication in Grafana
labels:
  products:
    - enterprise
    - oss
menuTitle: Basic auth
title: Configure basic authentication
weight: 200
---

# Configure basic authentication

Grafana provides a basic authentication system with password authentication enabled by default. This document details configuration options to manage and enhance basic authentication.

## Disable basic authentication

To disable basic authentication, use the following configuration:

```bash
[auth.basic]
enabled = false
```

## Password policy

By default, Grafana’s password policy requires a minimum of four characters for basic auth users. For a stronger password policy, enable the `password_policy` configuration option.

With the `password_policy` option enabled, new and updated passwords must meet the following criteria:

- At least 12 characters
- At least one uppercase letter
- At least one lowercase letter
- At least one number
- At least one special character

```bash
[auth.basic]
password_policy = true
```

{{< admonition type="note" >}}
Existing passwords that do not comply with the new password policy will not be affected until the user updates their password.
{{< /admonition >}}

## Enable optional two-factor authentication for local users

On a self-managed, single-tenant instance, you can let users enroll a time-based one-time password (TOTP) authenticator for local password sign-in.
The option is off by default. It requires the login form and leaves external identity providers and existing sessions unchanged.

```ini
[auth.basic]
totp_enabled = true
```

{{< admonition type="warning" >}}
Use the same setting on every Grafana server. A server with this option disabled accepts passwords alone even for enrolled users.
Enrolled users can't use HTTP Basic authentication while the option is enabled. Migrate automation to service account tokens before enrolling.
{{< /admonition >}}

1. Open the password page in your profile and enter your current password under **Two-factor authentication**.
1. Select **Set up authenticator** and scan the QR code or enter the key in your authenticator app.
1. Enter a code and select **Enable two-factor authentication** within ten minutes.
1. Save your recovery codes securely. Grafana shows them once. Each code works once in place of an authenticator code.

On your next sign-in, enter your password and then a fresh code.
After five incorrect codes, wait five minutes before trying again.
To disable two-factor authentication, return to the same page and enter your current password and an unused code.

## Disable login form

To hide the Grafana login form, use the following configuration setting:

```bash
[auth]
disable_login_form = true
```

This can be helpful in setups where authentication is handled entirely through external mechanisms or single sign-on (SSO).
