# FortiGate SSL VPN SSO and MFA Verification

## Purpose

This guide helps assess whether SSL VPN is enabled on a FortiGate running FortiOS 7.4.5, identify its authentication method, and determine whether multifactor authentication (MFA) is enforced for all permitted SSL VPN users.

**Key distinction:** SAML/SSO configuration is not evidence that MFA is enforced. MFA may be enforced by an external identity provider such as Microsoft Entra ID or a RADIUS service, and must be verified separately.

## Prerequisites

- A FortiGate configuration export (examples use `firewall.conf`).
- Terminal with `grep` (macOS/Linux).
- Read-only access to FortiGate CLI if effective/default settings need checking.
- Identity-provider administrative or audit access for external MFA verification.

> Configuration exports may contain sensitive data. Handle and redact them appropriately. The commands below only inspect configuration; they do not change the firewall.

## 1. Check whether SSL VPN is enabled

```bash
grep -n -A 100 '^config vpn ssl settings' firewall.conf
```

Look for `set status enable` within the `config vpn ssl settings` block. **Do not assume SSL VPN is disabled just because the status line is absent**: regular configuration exports can omit default values. Confirm effective settings on the FortiGate:

```text
show full-configuration vpn ssl settings
```

Also examine the SSL VPN listening interface, port, authentication rules and portals to establish exposure and use. An enabled setting alone does not prove users can connect successfully.

## 2. Check for SAML SSO configuration

```bash
grep -n -A 35 '^config user saml' firewall.conf
```

Typical indicators include:

```text
config user saml
    edit "Azure-SSO"
        set entity-id "https://..."
        set single-sign-on-url "https://..."
        set idp-entity-id "https://sts.windows.net/..."
        set idp-single-sign-on-url "https://login.microsoftonline.com/..."
    next
end
```

These are **illustrative values**, not evidence from the assessed firewall. An Entra ID identity-provider URL suggests Entra-backed SAML authentication, but the existence of a SAML object does not prove SSL VPN uses it.

## 3. Trace SSL VPN rules to their user groups

Inspect SSL VPN authentication rules:

```bash
grep -n -A 120 '^config vpn ssl settings' firewall.conf
```

Look for `config authentication-rule`, `set groups`, `set users` and `set portal`.

Then inspect user groups:

```bash
grep -n -A 150 '^config user group' firewall.conf
```

Example relationship:

```text
config vpn ssl settings
    config authentication-rule
        edit 1
            set groups "VPN-SSO-Users"
            set portal "full-access"
        next
    end
end

config user group
    edit "VPN-SSO-Users"
        set member "Azure-SSO"
    next
end
```

If a permitted SSL VPN group references a SAML server object, that is evidence of a SAML authentication path. Review **all** rules, groups, direct users and other permitted paths; do not assume SAML is the only method.

## 4. Check local-user MFA configuration

```bash
grep -n -A 150 '^config user local' firewall.conf
```

Look within each relevant user block for `set two-factor` and associated token settings, for example:

```text
edit "vpnuser1"
    set two-factor fortitoken
    set fortitoken "FTKXXXXXXXX"
next
```

A local-user MFA setting only applies to that user; first establish whether the account is actually authorized for SSL VPN. Missing `set two-factor` does **not** prove MFA is absent when authentication occurs externally.

## 5. Identify other authentication providers

```bash
grep -n -A 45 '^config user radius' firewall.conf
grep -n -A 45 '^config user ldap' firewall.conf
grep -n -A 45 '^config user saml' firewall.conf
```

- **SAML:** MFA may be enforced at the identity provider.
- **RADIUS:** MFA may be enforced by a RADIUS provider, proxy or upstream identity platform.
- **LDAP:** LDAP configuration alone does not demonstrate MFA.
- **Local users:** Review FortiGate two-factor settings for each authorized user.

## 6. Verify MFA in Microsoft Entra ID (if used)

In the Microsoft Entra admin center:

1. Identify the enterprise application used for FortiGate SSL VPN.
2. Review **Protection > Conditional Access > Policies**.
3. Confirm an **enabled** policy targets the VPN application and all relevant users/groups.
4. Confirm grant controls require MFA or a suitable authentication strength.
5. Review exclusions, break-glass accounts, other policies and any alternate authentication paths.
6. Check **sign-in logs** and the Conditional Access evaluation for representative successful VPN sign-ins, including whether the MFA requirement was satisfied.

A policy in **report-only** mode does not enforce MFA. An MFA registration or a successful SSO login alone does not establish enforcement. Check with the identity administrator if policy access is unavailable.

## 7. Quick triage with line numbers

```bash
grep -nE 'config vpn ssl settings|set status enable|config authentication-rule|set groups|set users|config user local|set two-factor|set fortitoken|config user (saml|radius|ldap)' firewall.conf
```

**Limitation:** This output loses configuration-block context and may match unrelated settings. Use the full relevant blocks above before making an assessment.

## 8. Useful read-only FortiGate CLI commands

```text
show full-configuration vpn ssl settings
show user local
show user group
show user radius
show user saml
show user ldap
```

Redact secrets, tokens, usernames, internal addresses, certificates and identity-provider identifiers before sharing output.

## 9. Audit decision guide

| Check | Evidence required | Outcome if unverified |
| --- | --- | --- |
| SSL VPN enabled | Effective SSL VPN status and relevant configuration | Not determined |
| SSL VPN authentication path | Authentication rules, permitted groups/users and provider mapping | Manual review |
| Local-account MFA | Relevant local user two-factor settings | Manual review |
| SAML/RADIUS MFA | Identity-provider/RADIUS policy and successful sign-in evidence | Manual review |
| MFA bypass paths | Review of all authorized authentication paths and exclusions | Manual review |

### Suggested finding (only when supported by evidence)

**Title:** Multi-Factor Authentication Not Enforced for Remote Access VPN Users

**Description:** Remote access VPN authentication permits one or more authorized users to connect without an enforced additional authentication factor, increasing the risk of unauthorized access following credential compromise.

**Recommendation:** Enforce MFA for every remote-access VPN authentication path, including local and federated users. Review identity-provider policy scope and exclusions, remove or protect bypass paths, and validate enforcement using representative sign-in tests and logs.

**Classification:** Security best-practice finding, not automatically a failure of a specific CIS FortiGate 7.4.x Benchmark v1.0.1 VPN recommendation. Determine severity from exposure, exploitability and compensating controls.

**Do not raise a confirmed missing-MFA finding solely because `set two-factor` is absent in the FortiGate export.** Record an evidence-backed manual-verification item until external enforcement is checked.

## Evidence capture checklist

- [ ] SSL VPN effective status captured.
- [ ] Authentication rules and relevant line numbers captured.
- [ ] All permitted VPN users/groups identified.
- [ ] SAML, RADIUS, LDAP or local authentication paths mapped.
- [ ] MFA enforcement verified for each path.
- [ ] Identity-provider policy exclusions reviewed.
- [ ] Successful sign-in logs or controlled tests support the conclusion.
- [ ] Sensitive configuration values redacted from report evidence.
