#!/usr/bin/env python3
"""
FortiGate Configuration Security Audit Script
=============================================
Parses FortiGate .conf files and performs a comprehensive CIS Benchmark /
Nipper-style security assessment covering:

- Firewall rule analysis (excessive ranges, port ranges, cleartext, risky services)
- Policy hygiene (comments, disabled rules, schedules)
- Management plane exposure and admin controls
- VPN hardening (SSL VPN, IPsec)
- System hardening (crypto, TLS, banners, NTP, DNS, hostname)
- Logging, security profiles, DoS protection, SNMP, local-in policies

Every finding includes description, evidence (paste-ready), and remediation.

Usage:
    python fortigate_audit.py <config.conf> [config2.conf ...] [--output-dir DIR]
    python fortigate_audit.py /path/to/configs/ [--output-dir DIR]

Each .conf is audited independently. Individual reports are written to a
separate subdirectory per file. A single combined report (JSON, text, CSV)
is also produced in the base output directory covering all devices.

Outputs:
    - JSON report with full findings + evidence
    - Text summary report (evidence formatted for copy/paste)
    - CSV findings list
"""

import argparse
import csv
import shutil
import json
import re
import sys
from collections import defaultdict
from datetime import datetime
from ipaddress import ip_network, IPv4Network
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class FortiGateParser:
    """Stack-based parser for FortiGate .conf hierarchical format."""

    def __init__(self):
        self.root: Dict[str, Any] = {}
        self.stack: List[Dict[str, Any]] = [self.root]
        self.path: List[str] = []
        self.current_section: Optional[str] = None
        self.current_edit: Optional[str] = None

    def parse(self, filepath: Path) -> Dict[str, Any]:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for raw_line in f:
                line = raw_line.rstrip("\n")
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                self._process_line(stripped)
        return self.root

    def _process_line(self, stripped: str):
        if stripped.startswith("config "):
            section = stripped[7:].strip()
            self._enter_config(section)
        elif stripped.startswith("edit "):
            name = self._extract_quoted(stripped[5:].strip())
            self._enter_edit(name)
        elif stripped.startswith("set "):
            self._process_set(stripped[4:].strip())
        elif stripped == "next":
            self._exit_edit()
        elif stripped == "end":
            self._exit_config()

    def _enter_config(self, section: str):
        key = section.replace(" ", "_")
        if key not in self.stack[-1]:
            self.stack[-1][key] = {}
        self.stack.append(self.stack[-1][key])
        self.path.append(key)
        self.current_section = key

    def _enter_edit(self, name: str):
        if self.current_section is None:
            return
        if name not in self.stack[-1]:
            self.stack[-1][name] = {}
        self.stack.append(self.stack[-1][name])
        self.path.append(name)
        self.current_edit = name

    def _exit_edit(self):
        if len(self.stack) > 1 and self.current_edit is not None:
            self.stack.pop()
            self.path.pop()
            self.current_edit = None

    def _exit_config(self):
        if len(self.stack) > 1:
            self.stack.pop()
            if self.path:
                self.path.pop()
            self.current_section = self.path[-1] if self.path else None

    def _process_set(self, rest: str):
        parts = self._split_set(rest)
        if not parts:
            return
        key = parts[0]
        value = parts[1] if len(parts) > 1 else ""
        if value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        self.stack[-1][key] = value

    @staticmethod
    def _extract_quoted(s: str) -> str:
        s = s.strip()
        if s.startswith('"') and s.endswith('"'):
            return s[1:-1]
        return s

    @staticmethod
    def _split_set(s: str) -> List[str]:
        parts = []
        current = []
        in_quote = False
        for ch in s:
            if ch == '"':
                in_quote = not in_quote
                current.append(ch)
            elif ch.isspace() and not in_quote:
                if current:
                    parts.append("".join(current))
                    current = []
            else:
                current.append(ch)
        if current:
            parts.append("".join(current))
        return parts


# ---------------------------------------------------------------------------
# Findings model
# ---------------------------------------------------------------------------

GUIDANCE={
'CIS-1.3':('Administrative access exposed on an untrusted interface can permit password attacks and exploitation of management services. The risk depends on actual reachable addresses, trusted hosts, local-in policies and routing.', 'Restrict management to a dedicated management network and trusted source addresses. Confirm connectivity from an authorised host before removing an existing access method.', 'config system interface\n    edit "<interface>"\n        set allowaccess ping https ssh\n    next\nend\nconfig system admin\n    edit "<admin-user>"\n        set trusthost1 <trusted-ip> <netmask>\n    next\nend'),
'CIS-2.4':('Administrative accounts with broad trusted-host access increase the attack surface for password guessing and unauthorised management access. Confirm which administrative interfaces are reachable and whether other network controls compensate.', 'Set trusted hosts for each relevant administrator and use dedicated management networks. Ensure a tested recovery path exists before restricting remote access.', 'config system admin\n    edit "<admin-user>"\n        set trusthost1 <trusted-network> <netmask>\n    next\nend'),
'RULE-DST-EXCESSIVE':('The firewall rule permits traffic towards a destination address or group covering a large network. This increases the potential lateral-movement scope if the permitted service is abused.', 'Replace broad destination objects with the smallest required hosts or subnets, then update the affected policy after checking group membership and business dependencies.', 'config firewall policy\n    edit <policy-id>\n        set dstaddr "<restricted-destination-object>"\n    next\nend'),
'RULE-SRC-EXCESSIVE':('The firewall rule permits connections from a source address or group covering a large network. This can allow more clients than necessary to access protected services.', 'Restrict source address objects to approved networks or hosts. Validate NAT, dynamic address groups and existing business traffic before deployment.', 'config firewall policy\n    edit <policy-id>\n        set srcaddr "<approved-source-object>"\n    next\nend'),
'RULE-PORT-EXCESSIVE':('A custom service or port range permits more destination ports than the application requires. Unnecessary ports increase reachable attack surface and complicate policy review.', 'Create narrowly scoped service objects for required TCP/UDP destination ports, then replace the broad service in affected policies.', 'config firewall service custom\n    edit "<restricted-service>"\n        set tcp-portrange <required-port>\n    next\nend\nconfig firewall policy\n    edit <policy-id>\n        set service "<restricted-service>"\n    next\nend'),
'RULE-CLEARTEXT':('A permitted service is associated with a protocol that may transmit credentials or application data without encryption. A port match alone does not prove plaintext communication; verify the application and any secure variants.', 'Remove unused services, migrate to encrypted equivalents such as SSH/SFTP or HTTPS, and restrict unavoidable legacy services to specific trusted peers.', 'config firewall policy\n    edit <policy-id>\n        set service "<approved-encrypted-service>"\n    next\nend'),
'CIS-3.2':('A policy allowing the ALL service potentially permits traffic to arbitrary ports and protocols within the defined source and destination scope. This violates least privilege unless the scope is narrowly justified.', 'Replace ALL with explicit service objects or service groups and confirm policy ordering and required applications.', 'config firewall policy\n    edit <policy-id>\n        set service "<approved-service-or-group>"\n    next\nend'),
'LOG-DISABLED':('Traffic matching this policy may not produce sufficient audit records for detection, incident investigation or accountability. Check whether device-level or security-profile logging provides equivalent visibility.', 'Enable appropriate policy traffic logging and verify the logs arrive at the approved collector; assess storage and privacy requirements.', 'config firewall policy\n    edit <policy-id>\n        set logtraffic all\n    next\nend'),
'UTM-MISSING':('A traffic-accepting policy may not apply the intended security inspection profiles, leaving relevant threats undetected. Applicability depends on the traffic type, inspection mode and licensed features.', 'Apply approved IPS, antivirus, web filtering or application control profiles to applicable policies after testing traffic compatibility and SSL inspection requirements.', 'config firewall policy\n    edit <policy-id>\n        set utm-status enable\n        set ips-sensor "<approved-ips-profile>"\n        set av-profile "<approved-av-profile>"\n    next\nend'),
'CIS-2.1.9':('Disabling global strong cryptography can permit weaker cryptographic operation for applicable management or security functions, depending on the FortiOS build and negotiated protocol.', 'Enable global strong cryptography and validate affected management, VPN and integration clients.', 'config system global\n    set strong-crypto enable\nend'),
'CIS-2.1.10':('Legacy administrative HTTPS protocol versions may expose sessions to weaknesses in obsolete TLS implementations. The actual risk depends on which versions and suites can be negotiated.', 'Allow TLS 1.2 and TLS 1.3 only, where supported, and validate clients before applying the change.', 'config system global\n    set admin-https-ssl-versions tlsv1-2 tlsv1-3\nend'),
'CIS-2.4.4':('An extended administrative inactivity timeout leaves authenticated management sessions available on unattended workstations and increases the opportunity for unauthorised use. Administrator access-profile overrides can change the effective value.', 'Enforce a maximum of five minutes under this assessment policy; review administrator access-profile overrides and assignments.', 'config system global\n    set admintimeout 5\nend\nconfig system accprofile\n    edit "<admin-profile>"\n        set admintimeout-override enable\n        set admintimeout 5\n    next\nend'),
'CIS-2.1.7':('Automatic installation of configuration or firmware from removable media can enable unintended configuration changes when physical or console access is not adequately controlled.', 'Disable automatic USB installation unless a documented operational requirement exists; maintain controlled, verified recovery procedures.', 'config system auto-install\n    set auto-install-config disable\n    set auto-install-image disable\nend'),
'SNMP-V2':('SNMPv1/v2c community-based access may expose management information and lacks the authentication and confidentiality protections of SNMPv3. Source restrictions and read/write access must also be assessed.', 'Migrate monitoring to SNMPv3 with strong authentication and privacy, restrict permitted management hosts, and retire unnecessary communities.', 'config system snmp community\n    delete <community-id>\nend\nconfig system snmp user\n    edit "<monitoring-user>"\n        set security-level auth-priv\n        set auth-proto sha256\n        set priv-proto aes256\n    next\nend'),
'CIS-2.4.6':('Local-in policies provide an additional means of restricting traffic destined for the firewall itself. Their absence does not prove unrestricted access, because interface access and trusted hosts also apply.', 'Review management exposure and implement appropriate local-in restrictions only where required. Confirm the policy sequence and retain an administrative recovery path.', 'config firewall local-in-policy\n    edit <policy-id>\n        set intf "<management-interface>"\n        set srcaddr "<trusted-source-object>"\n        set dstaddr "all"\n        set service "HTTPS" "SSH"\n        set action accept\n        set schedule "always"\n    next\nend'),
'SSLVPN-SRC':('An unrestricted SSL VPN source-address setting can expose the authentication service to unnecessary networks, increasing opportunities for password spraying and other attacks. Validate the actual listener, VIPs and upstream filtering.', 'Limit SSL VPN sources to approved regions or address objects where feasible, require MFA, and validate user connectivity after changing restrictions.', 'config vpn ssl settings\n    set source-address "<approved-source-object>"\nend'),
'ADMIN-DEFAULT':('A default-named administrator account is easily identified by attackers and may be targeted for credential attacks. The presence of the account alone does not prove compromise or a weak password.', 'Create a named administrator with appropriate privileges and tested recovery access, then disable or remove the default account where operationally supported.', 'config system admin\n    edit "<named-admin>"\n        set accprofile "<approved-admin-profile>"\n    next\nend\n# After verifying the replacement account, review removal of the default admin.'),
'ADMIN-SUPER':('An account with super-administrator privileges can modify all security settings. Excessive privileged accounts increase the impact of credential compromise and reduce separation of duties.', 'Review every super_admin assignment, enforce least privilege and MFA, and use a dedicated emergency account with monitoring.', 'config system admin\n    edit "<admin-user>"\n        set accprofile "<least-privilege-profile>"\n    next\nend'),
'RULE-RISKY-SERVICE':('The policy permits a service commonly associated with sensitive management, database or file-sharing access. Exposure depends on source/destination scope, NAT, routing and service implementation.', 'Restrict access to approved management networks and required destinations; validate actual external reachability before classifying the service as publicly exposed.', 'config firewall policy\n    edit <policy-id>\n        set srcaddr "<approved-source-object>"\n        set dstaddr "<approved-destination-object>"\n        set service "<approved-service>"\n    next\nend'),
'RULE-NO-COMMENT':('A policy without a clear purpose or ownership description is harder to review and may remain unnecessarily permissive after its business requirement ends.', 'Document the business purpose, owner, ticket and review date; retire obsolete policies after verifying traffic and dependencies.', 'config firewall policy\n    edit <policy-id>\n        set comments "Owner: <team>; Purpose: <business-requirement>; Review: <date>"\n    next\nend'),
'RULE-DISABLED':('Disabled firewall rules can indicate obsolete configuration or intentionally staged changes. They do not currently permit traffic, so treat them as configuration hygiene rather than active exposure.', 'Confirm whether each disabled rule is required for rollback or staging and remove obsolete rules through change control.', 'config firewall policy\n    delete <obsolete-policy-id>\nend'),
'RULE-ALWAYS-SCHEDULE':('A policy scheduled to remain active continuously may provide access outside operationally necessary periods. Many production services legitimately require continuous access.', 'For time-limited services, define and apply a schedule; otherwise document why continuous access is required.', 'config firewall policy\n    edit <policy-id>\n        set schedule "<approved-schedule-object>"\n    next\nend'),
'CIS-2.1.1':('Without a pre-login warning, users may not receive the required notice about authorised access and monitoring before authentication.', 'Enable the pre-login banner and verify the configured warning message is appropriate and displayed.', 'config system global\n    set pre-login-banner enable\nend'),
'CIS-2.1.2':('Without a post-login warning, administrators may not receive the organisation’s required authorised-use and monitoring notice after authentication.', 'Enable the post-login banner and verify its actual content and display.', 'config system global\n    set post-login-banner enable\nend'),
'CIS-2.1.5':('A generic or default hostname makes it harder to identify a device reliably in logs, monitoring, change records and incident investigations.', 'Set a unique hostname consistent with the asset inventory and naming convention.', 'config system global\n    set hostname "<approved-firewall-hostname>"\nend'),
'CIS-2.1.4':('Without reliable time synchronisation, firewall events may be incorrectly ordered, complicating incident response and correlation with other security systems.', 'Configure trusted NTP sources, enable synchronisation and confirm time and timezone against the organisation’s authoritative time service.', 'config system ntp\n    set ntpsync enable\n    set type custom\n    config ntpserver\n        edit 1\n            set server "<trusted-ntp-server>"\n        next\n    end\nend'),
'CIS-1.1':('Missing or unsuitable DNS resolvers can affect security updates, FortiGuard connectivity and reliable name resolution. An omitted setting may inherit a default, so verify effective DNS.', 'Configure approved resolvers and verify resolution and reachability.', 'config system dns\n    set primary <trusted-dns-ip>\n    set secondary <secondary-dns-ip>\nend'),
'IPSEC-AGGRESSIVE':('IKE aggressive mode can expose identity information and may increase opportunities for offline attacks against weak pre-shared keys in applicable configurations.', 'Use IKEv2 with modern proposals and strong authentication where supported, and migrate existing peers in a controlled maintenance window.', 'config vpn ipsec phase1-interface\n    edit "<tunnel-name>"\n        set ike-version 2\n    next\nend'),
'IPSEC-WEAK-DH':('Weak Diffie-Hellman groups reduce the strength of IPsec key exchange and may not meet current organisational cryptographic requirements.', 'Replace weak groups with approved modern DH groups supported by both VPN peers, then verify tunnel establishment.', 'config vpn ipsec phase1-interface\n    edit "<tunnel-name>"\n        set dhgrp 14 19 20\n    next\nend'),
'DOS-MISSING':('An absence of configured DoS policies may leave exposed services without device-specific anomaly thresholds. The need for these policies depends on upstream protection and the deployment.', 'Assess externally exposed services and existing DDoS controls; create tested DoS policies where required, with thresholds based on observed traffic.', 'config firewall DoS-policy\n    edit <policy-id>\n        set interface "<wan-interface>"\n        set srcaddr "all"\n        set dstaddr "<protected-address-object>"\n        set service "ALL"\n        set status enable\n    next\nend'),
'POLICY-INVENTORY':('This is an inventory of firewall policy objects, not necessarily a vulnerability. The inventory supports rule review, identification of unused policies and confirmation of the effective policy set.', 'Review enabled policies, owners, hit counts and object definitions; remove obsolete entries through change control. No automatic remediation is appropriate for an inventory observation.', 'show firewall policy\nget firewall policy'),
}

# Extend guidance for manual review findings by their topic without changing status.
MANUAL_TOPICS = [
 ('SSLVPN-IDLE', 'SSL VPN inactivity settings may leave an authenticated remote-access tunnel established after the user stops interacting. Background traffic can reset the timer.', 'If SSL VPN is enabled, enforce 300 seconds or less and test inactivity with FortiClient.', 'config vpn ssl settings\n    set idle-timeout 300\nend'),
 ('SSLVPN-AUTH', 'Authentication lifetime and tunnel setup timeout are distinct from inactivity. Incorrect values can cause overly persistent sessions or unreliable VPN establishment.', 'Review maximum session duration and tunnel establishment independently; retain the five-minute requirement for idle-timeout only.', 'config vpn ssl settings\n    set auth-timeout <approved-seconds>\n    set login-timeout 30\nend'),
 ('SSLVPN-CIPHER', 'SSL VPN cipher and protocol settings require validation against the versions actually negotiated by supported clients.', 'Use modern TLS and a strong cipher policy, and verify negotiated ciphers. Do not treat SHA256/SHA384 bans alone as weakness.', 'config vpn ssl settings\n    set ssl-min-proto-ver tls1-2\n    set ssl-max-proto-ver tls1-3\n    set algorithm high\nend'),
 ('SSLVPN', 'SSL VPN exposure, access groups and authentication settings can increase the risk of unauthorised remote access when broadly configured.', 'Confirm SSL VPN is required, restrict sources and portals, require MFA, and validate the effective configuration.', 'config vpn ssl settings\n    set source-address "<approved-source-object>"\n    set idle-timeout 300\nend'),
 ('ADMIN-OVERRIDE', 'Administrator-profile overrides can make the effective session timeout differ from the global value.', 'Review access-profile assignments and enforce at most five minutes for every administrative session.', 'config system accprofile\n    edit "<profile>"\n        set admintimeout-override enable\n        set admintimeout 5\n    next\nend'),
 ('TIMEOUT', 'An excessive inactivity timeout can leave authenticated management sessions available after the user stops working.', 'Enforce no more than five minutes, considering global and profile-specific settings.', 'config system global\n    set admintimeout 5\nend'),
 ('TRUSTED-HOST', 'Administrative access without trusted-host restrictions may be reachable from more networks than required.', 'Restrict every administrator to approved management source networks and verify recovery access.', 'config system admin\n    edit "<admin-user>"\n        set trusthost1 <trusted-ip> <netmask>\n    next\nend'),
 ('SNMP', 'SNMP may expose device configuration and telemetry if legacy community authentication or broad management access is used.', 'Prefer SNMPv3 authentication/privacy and restrict management hosts; verify monitoring compatibility.', 'show system snmp sysinfo\nshow system snmp user\nshow system snmp community'),
 ('LOG', 'Insufficient traffic or event logging can hinder investigation and detection even when traffic is correctly blocked or allowed.', 'Enable effective policy and system logging, then verify collector receipt and retention.', 'config firewall policy\n    edit <policy-id>\n        set logtraffic all\n    next\nend\nshow log syslogd setting'),
 ('BANNER', 'Login warnings may be missing, disabled or not displayed on all relevant management channels.', 'Enable the required banners and verify their wording and presentation.', 'config system global\n    set pre-login-banner enable\n    set post-login-banner enable\nend'),
 ('TLS', 'TLS configuration may allow obsolete protocol versions or weak cipher suites, but an offline export does not establish negotiated settings.', 'Restrict supported TLS versions and validate with a permitted handshake test.', 'config system global\n    set admin-https-ssl-versions tlsv1-2 tlsv1-3\nend'),
 ('PUBLIC', 'A WAN-facing policy or service object is not proof that a service is publicly reachable; NAT and routing determine effective exposure.', 'Verify public IPs, VIPs, routes and reachability, then restrict unnecessary inbound access.', 'show firewall vip\nshow firewall policy'),
 ('POLICY', 'Policy scope and ordering can permit unintended traffic or prevent intended restrictions from taking effect.', 'Review effective policy order, address groups and service objects, then tighten overly broad rules.', 'config firewall policy\n    edit <policy-id>\n        set srcaddr "<approved-source>"\n        set dstaddr "<approved-destination>"\n        set service "<approved-service>"\n    next\nend'),
 ('RULE', 'A firewall rule may be broader than necessary or lack adequate operational justification.', 'Review policy purpose, ordering, address and service scope and logging before changing it.', 'show firewall policy'),
 ('IPSEC', 'IPsec cryptographic and authentication settings require review of both tunnel endpoints and effective proposals.', 'Use approved IKEv2, PFS and cryptographic proposals where supported; coordinate changes with the remote peer.', 'show vpn ipsec phase1-interface\nshow vpn ipsec phase2-interface'),
 ('FIRMWARE', 'Firmware support and patch currency cannot be established solely from an exported version header.', 'Check the model, exact build, Fortinet PSIRT advisories and supported release recommendations.', 'get system status'),
 ('SUPPORT', 'Hardware support and lifecycle affect security patch availability and incident response options.', 'Verify model, serial number, contract status and end-of-support dates with Fortinet.', 'get system status'),
 ('HASH', 'Password or hash presence in a configuration is not evidence that credentials are weak or crackable.', 'Verify password policy and use an authorised offline strength review; never disclose hashes in reports.', 'show system password-policy'),
 ('URPF', 'Unicast reverse-path verification helps reject spoofed sources but can be affected by asymmetric routing.', 'Review strict-src-check, interface source checking and routing before enabling strict validation.', 'config system global\n    set strict-src-check enable\nend'),
 ('DNS', 'Incorrect DNS resolver settings can affect threat intelligence and name resolution.', 'Configure trusted resolvers and verify connectivity.', 'config system dns\n    set primary <trusted-dns-ip>\n    set secondary <backup-dns-ip>\nend'),
 ('NTP', 'Inaccurate timestamps impair event correlation and forensic reconstruction.', 'Enable NTP and verify trusted time sources.', 'config system ntp\n    set ntpsync enable\nend'),
 ('HA', 'An untested HA configuration may fail to preserve service availability during a device fault.', 'Verify heartbeat, monitored interfaces, configuration sync and controlled failover.', 'get system ha status\nshow system ha'),
 ('DOS', 'DoS controls require traffic-specific thresholds and validation to avoid ineffective protection or false positives.', 'Review upstream controls and tune DoS policy thresholds using observed baselines.', 'show firewall DoS-policy'),
 ('PROFILE', 'Inspection profiles may not be attached to policies where they are needed, leaving traffic without expected protection.', 'Verify policy inspection mode and apply approved profiles where required.', 'config firewall policy\n    edit <policy-id>\n        set utm-status enable\n        set ips-sensor "<approved-profile>"\n    next\nend'),
 ('DEFAULT-DENY', 'An explicit deny-all rule may be absent because FortiGate uses implicit deny; absence alone is not a vulnerability.', 'Verify unmatched traffic is denied and confirm whether implicit deny logging is required.', 'show firewall policy'),
]

def expand_finding_text(check_id, title, category, description, remediation):
    """Enhance report narrative without changing checks, evidence, or status."""
    detail = GUIDANCE.get(check_id)
    if detail is None:
        haystack = (check_id + ' ' + title + ' ' + category).upper()
        detail = next((d for token, *d in MANUAL_TOPICS if token in haystack), None)
    if detail is None:
        detail = (
            'The reported configuration should be reviewed against the intended security baseline and operational requirements. An offline observation may not establish effective exposure or exploitability.',
            'Validate the actual configuration, applicable defaults, business purpose and any compensating controls before raising a confirmed vulnerability.',
            'show full-configuration',
        )
    risk, advice, cli = detail
    expanded_description = description.rstrip() + '\n\nSecurity impact and context: ' + risk
    expanded_remediation = (remediation.rstrip() + '\n\nRecommended actions: ' + advice +
                            '\n\nFortiOS CLI example (review placeholders and test before applying):\n' + cli)
    return expanded_description, expanded_remediation


class Finding:
    def __init__(
        self,
        check_id: str,
        title: str,
        severity: str,
        category: str,
        description: str,
        remediation: str,
        evidence: Any,
        cis_ref: str = "",
    ):
        self.check_id = check_id
        self.title = title
        self.severity = severity
        self.category = category
        self.description, self.remediation = expand_finding_text(
            check_id, title, category, description, remediation
        )
        self.evidence = evidence
        self.cis_ref = cis_ref

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
            "cis_reference": self.cis_ref,
            "evidence": self.evidence,
        }


# ---------------------------------------------------------------------------
# Audit checks with strong rule analysis
# ---------------------------------------------------------------------------

class FortiGateAuditor:
    CLEARTEXT_NAMES = {
        "HTTP", "FTP", "TELNET", "SNMP", "TFTP", "POP3", "IMAP",
        "SMTP", "NFS", "SMB", "NETBIOS", "LDAP", "RSH", "RLOGIN",
    }
    MANAGEMENT_PROTOCOLS = {"http", "telnet", "https", "ssh", "snmp"}

    # Thresholds for "excessive" (tuned for typical assessments)
    MAX_CIDR_PREFIX = 20          # /20 or larger (more than ~4k addresses) is excessive
    MAX_PORT_RANGE_SIZE = 50      # more than 50 ports is excessive
    LARGE_RANGE_IPS = 4096        # more than this many IPs is excessive

    def __init__(self, config: Dict[str, Any], source_file: str):
        self.config = config
        self.source_file = source_file
        self.findings: List[Finding] = []
        self.meta: Dict[str, Any] = {}
        self.addresses = self._get_section("firewall_address") or {}
        self.addr_groups = self._get_section("firewall_addrgrp") or {}
        self.services = self._get_section("firewall_service_custom") or {}
        self.service_groups = self._get_section("firewall_service_group") or {}

    def run(self) -> List[Finding]:
        self._extract_meta()
        self._check_management_access()
        self._check_admin_trusted_hosts()
        self._check_admin_accounts()
        self._check_policies_excessive_ranges()
        self._check_policies_excessive_ports_and_cleartext()
        self._check_policies_all_service()
        self._check_policies_risky_services()
        self._check_policies_hygiene()
        self._check_policy_overlap_and_segregation()
        self._check_policy_inventory()
        self._check_logging()
        self._check_security_profiles()
        self._check_global_hardening()
        self._check_system_banners_ntp_dns()
        self._check_snmp()
        self._check_local_in()
        self._check_ssl_vpn()
        self._check_ipsec_vpn()
        self._check_dos_policies()
        self._check_methodology()
        return self.findings

    def _check_methodology(self):
        """Evidence-led methodology checks. Missing config != confirmed failure."""
        checks = []
        def add(key, title, status, evidence, note):
            checks.append(dict(check_id="METH-" + key, title=title, status=status,
                               evidence=evidence, notes=note))
        def tokens(value):
            return [x.upper() for x in self._resolve_address_names(str(value))]
        def enabled(pol):
            return str(pol.get("status", "enable")).lower() != "disable"
        def accepted(pol):
            return enabled(pol) and str(pol.get("action", "accept")).lower() == "accept"
        def port_match(name, ports, seen=None):
            seen = seen or set()
            name = name.strip('"')
            if name.upper() in ("ALL", "ALL_TCP", "ALL_UDP"):
                return True
            builtin = {"FTP":(20,21),"TELNET":(23,),"SMTP":(25,),"HTTP":(80,),
                       "POP3":(110,),"IMAP":(143,),"IMAP4":(143,),"NETBIOS":(139,445),
                       "SMB":(445,),"SNMP":(161,162),"SQLNET":(1521,),"ORACLE":(1521,),
                       "RDP":(3389,),"SSH":(22,),"MYSQL":(3306,)}
            if set(builtin.get(name.upper(), ())) & ports:
                return True
            if name in seen:
                return False
            seen.add(name)
            group = self.service_groups.get(name, {})
            if isinstance(group, dict) and group.get("member"):
                return any(port_match(n, ports, seen) for n in self._resolve_address_names(group["member"]))
            obj = self.services.get(name, {})
            if not isinstance(obj, dict):
                return False
            for key in ("tcp-portrange", "udp-portrange", "sctp-portrange"):
                # FortiOS supports destination:source syntax, e.g. 80:1024-65535.
                for term in str(obj.get(key, "")).split():
                    dst = term.split(":", 1)[0]
                    try:
                        bounds = [int(x) for x in dst.split("-", 1)]
                        lo, hi = (bounds[0], bounds[-1])
                        if any(lo <= port <= hi for port in ports):
                            return True
                    except ValueError:
                        continue
            return False
        def services(pol, ports):
            return any(port_match(n, ports) for n in self._resolve_address_names(pol.get("service", "")))
        def is_wan(name):
            interfaces = self._get_section("system_interface") or {}
            for n in self._resolve_address_names(name):
                iface = interfaces.get(n, {})
                role = str(iface.get("role", "")).lower() if isinstance(iface, dict) else ""
                if role == "wan" or any(x in n.lower() for x in ("wan", "outside", "internet")):
                    return True
            return False
        policies = self._get_section("firewall_policy") or {}
        active = [(pid,p) for pid,p in policies.items() if isinstance(p,dict) and accepted(p)]
        source = Path(self.source_file)
        add("01", "Configuration exports collected", "PASS" if source.is_file() else "MANUAL REVIEW",
            {"source":str(source)}, "File received for offline analysis; verify export completeness and VDOM scope.")
        text = source.read_text(encoding="utf-8", errors="replace") if source.is_file() else ""
        readable = "config " in text and "end" in text and "\x00" not in text
        add("02", "Human-readable configuration", "PASS" if readable else "MANUAL REVIEW",
            {"text_format_detected":readable}, "Confirm export is complete, not truncated or encrypted.")
        add("03", "Nipper automated analysis", "MANUAL REVIEW", {"nipper_invoked":False},
            "Nipper was not invoked. Existing Python configuration audit is the automated alternative; run Nipper separately if required.")
        clear_ports = {20,21,23,25,80,110,143,139,445,161,162,1521}
        clear = [pid for pid,p in active if services(p,clear_ports)]
        add("04", "Clear-text protocol services in enabled accept policies",
            "FAIL" if clear else "MANUAL REVIEW", {"policy_ids":clear},
            "Port/service association is potential exposure, not proof of unencrypted traffic. Review built-in services, service groups, application overrides and policy order.")
        risky = [pid for pid,p in active if is_wan(p.get("srcintf", "")) and services(p,{22,3389,139,445,3306})]
        add("05", "Potential public access to SSH, RDP, SMB or MySQL", "MANUAL REVIEW",
            {"wan_source_policy_candidates":risky},
            "Validate public IPs, VIP/DNAT, source address, routing, local-in and policy ordering. No live reachability test performed.")
        g = self._get_section("system_global") or {}
        timeout = g.get("admintimeout")
        try:
            timeout_n = int(str(timeout))
            timeout_status = "PASS" if 0 < timeout_n <= 10 else "FAIL"
        except (TypeError,ValueError):
            timeout_status = "MANUAL REVIEW"
        add("06", "Console, SSH and HTTPS admin inactivity timeout <= 10 minutes", timeout_status,
            {"admintimeout_minutes":timeout}, "Global admin timeout is shared by admin sessions; confirm platform defaults and any separate web/SSH authentication settings.")
        interfaces = self._get_section("system_interface") or {}
        unsafe = {n:str(v.get("allowaccess", "")) for n,v in interfaces.items()
                  if isinstance(v,dict) and set(str(v.get("allowaccess", "")).lower().split()) & {"http","telnet","snmp"}}
        snmp = self._get_section("system_snmp_community") or self._get_section("system_snmp", "community") or {}
        add("07", "Unsafe management protocols and SNMP communities", "FAIL" if unsafe or snmp else "MANUAL REVIEW",
            {"interfaces":unsafe,"snmp_community_ids":list(snmp)},
            "HTTP/Telnet or SNMP management requires review; SNMPv1/v2c community existence does not establish weak credential strength.")
        tls = str(g.get("admin-https-ssl-versions", "")).lower()
        weak = any(x in tls for x in ("tlsv1-0", "tlsv1-1", "sslv3")) or str(g.get("strong-crypto", "")).lower() == "disable"
        add("08", "Supported TLS versions and strong cipher configuration", "FAIL" if weak else "MANUAL REVIEW",
            {"admin-https-ssl-versions":tls,"strong-crypto":g.get("strong-crypto")},
            "Verify effective HTTPS, SSL-VPN and other TLS service settings, firmware defaults and negotiated ciphers.")
        banners = {k:g.get(k) for k in ("pre-login-banner","post-login-banner")}
        add("09", "Management logon warning banners", "FAIL" if any(str(v).lower()=="disable" for v in banners.values()) else "MANUAL REVIEW",
            banners, "Check that enabled services display an appropriate warning message; absent settings may inherit defaults.")
        broad = []
        for pid,p in active:
            fields = [k for k in ("srcaddr","dstaddr","srcintf","dstintf","service")
                      if any(v in ("ALL","ANY") for v in tokens(p.get(k,"")))]
            if fields:
                broad.append({"policy":pid,"fields":fields})
        add("10", "Overly permissive accept policies (ANY/ALL)", "FAIL" if broad else "MANUAL REVIEW",
            {"policies":broad}, "Review group expansion, subnet breadth, custom port ranges, policy ordering and justified exceptions.")
        unlogged = [pid for pid,p in active if str(p.get("logtraffic", "")).lower() == "disable"]
        missing_log = [pid for pid,p in active if "logtraffic" not in p]
        add("11", "Traffic logging on enabled accept policies", "FAIL" if unlogged else "MANUAL REVIEW",
            {"explicitly_disabled":unlogged,"setting_absent":missing_log},
            "Absent logtraffic requires checking defaults and device-level logging; UTM logging may be acceptable.")
        denies = [pid for pid,p in policies.items() if isinstance(p,dict) and enabled(p) and str(p.get("action", "")).lower() in ("deny","drop")]
        add("12", "Deny-all or implicit deny for unmatched traffic", "MANUAL REVIEW",
            {"explicit_deny_policy_ids":denies,"fortigate_implicit_deny":True},
            "FortiGate normally uses implicit deny. Verify effective policy set and VDOM scope; explicit deny-all is not mandatory.")
        add("13", "Manufacturer support status", "MANUAL REVIEW", {"firmware":self.meta.get("firmware","not established")},
            "Confirm exact FortiGate model, serial and Fortinet lifecycle/support contract externally.")
        version = re.findall(r"(?m)^#config-version=([^\s]+)",text)[:3]
        add("14", "Firmware current and patched", "MANUAL REVIEW", {"config_version_header":version},
            "Compare exact model/build against Fortinet PSIRT and supported firmware releases. No online lookup performed.")
        # Never export hashes or credentials into generated reports.
        hash_lines = [i for i,line in enumerate(text.splitlines(),1) if re.match(r"\s*set\s+(passwd|password|passwd-enc)\s+",line)]
        add("15", "Password hash exposure and cracking feasibility", "MANUAL REVIEW",
            {"credential_setting_line_numbers":hash_lines[:100],"count":len(hash_lines)},
            "No password hashes are copied or cracked. Use an explicitly authorized offline password audit if required.")
        admins = self._get_section("system_admin") or {}
        admin_names = [name for name in admins if "admin" in name.lower()]
        add("16", "Administrator usernames containing Admin", "FAIL" if admin_names else "PASS" if admins else "MANUAL REVIEW",
            {"matching_usernames":admin_names}, "Case-insensitive substring match; confirm all VDOM/global administrators are included.")
        strict = g.get("strict-src-check")
        asym = g.get("asymroute")
        iface_src = {n:v.get("src-check") for n,v in interfaces.items() if isinstance(v,dict) and "src-check" in v}
        add("17", "Unicast RPF / source verification", "FAIL" if str(asym).lower()=="enable" or any(str(v).lower()=="disable" for v in iface_src.values()) else "MANUAL REVIEW",
            {"strict-src-check":strict,"asymroute":asym,"interface_src_check":iface_src},
            "Strict and feasible-path RPF differ. Confirm FortiOS defaults, routes and interfaces; strict-src-check absent is not automatically disabled.")
        for item in checks:
            expanded, recommendation = expand_finding_text(
                item["check_id"], item["title"], "Manual Verification",
                item["notes"], "Review the effective setting and confirm applicability."
            )
            item["notes"] = expanded
            item["recommendation"] = recommendation
        self.meta["methodology_checks"] = checks

    def _extract_meta(self):
        global_cfg = self._get_section("system_global") or {}
        self.meta["hostname"] = global_cfg.get("hostname", "unknown")
        self.meta["source_file"] = self.source_file
        self.meta["audit_time"] = datetime.utcnow().isoformat() + "Z"

    def _get_section(self, *keys) -> Optional[dict]:
        node = self.config
        for k in keys:
            if not isinstance(node, dict) or k not in node:
                return None
            node = node[k]
        return node if isinstance(node, dict) else None

    def _add(self, *args, **kwargs):
        self.findings.append(Finding(*args, **kwargs))

    # ----- Helpers for resolving objects -----

    def _resolve_address_names(self, addr_str: str) -> List[str]:
        """Split a space-separated address/group list into names."""
        if not addr_str:
            return []
        # Remove quotes if present and split
        cleaned = addr_str.replace('"', '').strip()
        return [a.strip() for a in cleaned.split() if a.strip()]

    def _get_address_details(self, name: str) -> dict:
        """Return details for an address or group (recursive for groups)."""
        if name.lower() == "all":
            return {"name": "all", "type": "any", "summary": "any (0.0.0.0/0)"}
        if name in self.addresses:
            obj = self.addresses[name]
            return {"name": name, "type": "address", "definition": obj}
        if name in self.addr_groups:
            members = self._resolve_address_names(str(self.addr_groups[name].get("member", "")))
            return {
                "name": name,
                "type": "group",
                "members": members,
                "definition": self.addr_groups[name],
            }
        return {"name": name, "type": "unknown", "definition": {}}

    def _estimate_address_size(self, name: str) -> Tuple[str, int]:
        """Return a human summary and approximate IP count for an address/group.

        Conservative: only flag clearly large objects. Unknown or unparseable objects
        return a small count so they do not produce false positives.
        """
        details = self._get_address_details(name)
        if details["type"] == "any":
            return "any (entire Internet)", 2**32
        if details["type"] == "address":
            obj = details["definition"]
            subnet = str(obj.get("subnet", "")).strip()
            if subnet:
                try:
                    if "/" in subnet:
                        net = ip_network(subnet, strict=False)
                    else:
                        parts = subnet.split()
                        if len(parts) == 2:
                            # FortiGate often stores as "ip mask" e.g. "10.0.0.0 255.255.0.0"
                            net = ip_network(f"{parts[0]}/{parts[1]}", strict=False)
                        else:
                            return subnet, 1
                    return str(net), net.num_addresses
                except Exception:
                    return subnet, 1
            if obj.get("start-ip") and obj.get("end-ip"):
                # Rough estimate only; do not over-flag
                return f"{obj['start-ip']}-{obj['end-ip']}", 256
            return str(obj), 1
        if details["type"] == "group":
            total = 0
            for m in details.get("members", []):
                _, c = self._estimate_address_size(m)
                total += c
            return f"group({len(details.get('members', []))} members)", total
        # Unknown object: do not treat as excessive
        return name, 1

    def _parse_port_range(self, rng: str) -> List[Tuple[int, int]]:
        """Parse FortiGate port range string into list of (start, end)."""
        ranges = []
        if not rng:
            return ranges
        for part in rng.split():
            part = part.strip()
            if "-" in part:
                try:
                    a, b = part.split("-", 1)
                    ranges.append((int(a), int(b)))
                except ValueError:
                    continue
            else:
                try:
                    p = int(part)
                    ranges.append((p, p))
                except ValueError:
                    continue
        return ranges

    def _port_range_size(self, rng: str) -> int:
        total = 0
        for start, end in self._parse_port_range(rng):
            total += max(0, end - start + 1)
        return total

    def _is_cleartext_service(self, name: str, definition: dict) -> bool:
        """Return True only for cleartext protocols. Exact name match preferred to avoid false positives."""
        upper = name.upper().strip()
        # Exact match against known cleartext service names
        exact_cleartext = {
            "HTTP", "FTP", "TELNET", "SNMP", "TFTP", "POP3", "IMAP",
            "SMTP", "NFS", "SMB", "NETBIOS", "LDAP", "RSH", "RLOGIN",
            "MS-SQL", "MYSQL", "POSTGRES", "VNC",
        }
        if upper in exact_cleartext:
            return True
        # Custom service: only flag if the defined ports are clearly cleartext
        tcp = str(definition.get("tcp-portrange", ""))
        udp = str(definition.get("udp-portrange", ""))
        clear_ports = {21, 23, 25, 69, 80, 110, 143, 161, 389, 445, 1433, 3306, 3389, 5900}
        for rng in (tcp, udp):
            for start, end in self._parse_port_range(rng):
                # Single cleartext port
                if start == end and start in clear_ports:
                    return True
                # Narrow range that is dominated by a cleartext port (avoid huge ranges)
                if end - start <= 10 and any(start <= p <= end for p in clear_ports):
                    return True
        return False

    # ----- Checks -----

    def _check_management_access(self):
        interfaces = self._get_section("system_interface") or {}
        wan_roles = {"wan", "outside", "external", "internet"}
        for name, iface in interfaces.items():
            if not isinstance(iface, dict):
                continue
            role = str(iface.get("role", "")).lower()
            allow = str(iface.get("allowaccess", "")).lower()
            if any(r in role for r in wan_roles) or "wan" in name.lower():
                bad = [p for p in self.MANAGEMENT_PROTOCOLS if p in allow]
                if bad:
                    self._add(
                        "CIS-1.3",
                        f"Management access enabled on WAN/external interface '{name}'",
                        "Critical",
                        "Management Plane",
                        f"Interface '{name}' (role: {role}) allows administrative protocols: {', '.join(bad)}. "
                        "This exposes the management plane to untrusted networks.",
                        "Remove http, https, ssh, snmp and telnet from allowaccess on WAN interfaces. "
                        "Restrict management to a dedicated interface or use FortiManager (fgfm only).",
                        {
                            "interface": name,
                            "role": role,
                            "allowaccess": allow,
                            "exposed_protocols": bad,
                            "full_interface": iface,
                        },
                        "CIS FortiGate 1.3",
                    )

    def _check_admin_trusted_hosts(self):
        admins = self._get_section("system_admin") or {}
        for name, admin in admins.items():
            if not isinstance(admin, dict):
                continue
            has_trust = any(k.startswith("trusthost") and admin.get(k) for k in admin)
            if not has_trust:
                self._add(
                    "CIS-2.4",
                    f"Administrator '{name}' has no trusted host restriction",
                    "High",
                    "Admin Access",
                    f"Admin account '{name}' does not define any trusthost entries. "
                    "Authentication is possible from any source address.",
                    "Configure at least one trusthost for each administrator to restrict source IPs.",
                    {"admin": name, "settings": {k: v for k, v in admin.items() if k != "password"}},
                    "CIS FortiGate 2.4.x",
                )

    def _check_policies_excessive_ranges(self):
        """Assess policies for excessive source or destination ranges."""
        policies = self._get_section("firewall_policy") or {}
        for pid, pol in policies.items():
            if not isinstance(pol, dict):
                continue
            if str(pol.get("action", "")).lower() != "accept":
                continue

            src_names = self._resolve_address_names(str(pol.get("srcaddr", "")))
            dst_names = self._resolve_address_names(str(pol.get("dstaddr", "")))
            srcintf = str(pol.get("srcintf", ""))
            dstintf = str(pol.get("dstintf", ""))

            # Check destination
            for name in dst_names:
                summary, size = self._estimate_address_size(name)
                is_excessive = (
                    name.lower() == "all"
                    or size >= self.LARGE_RANGE_IPS
                    or (isinstance(summary, str) and "/" in summary and int(summary.split("/")[-1]) <= self.MAX_CIDR_PREFIX)
                )
                if is_excessive:
                    sev = "Critical" if ("wan" in srcintf.lower() or "wan" in dstintf.lower()) else "High"
                    self._add(
                        "RULE-DST-EXCESSIVE",
                        f"Policy {pid} has excessive destination range",
                        sev,
                        "Firewall Policy",
                        f"Policy {pid} ({pol.get('name', 'unnamed')}) permits traffic to an overly broad destination "
                        f"('{name}' = {summary}, ~{size} addresses). This violates least privilege.",
                        "Replace the destination with a specific address object or group that matches only the required hosts/networks.",
                        {
                            "policy_id": pid,
                            "policy_name": pol.get("name"),
                            "srcintf": srcintf,
                            "dstintf": dstintf,
                            "srcaddr": pol.get("srcaddr"),
                            "dstaddr": pol.get("dstaddr"),
                            "service": pol.get("service"),
                            "action": pol.get("action"),
                            "excessive_destination": {
                                "name": name,
                                "summary": summary,
                                "approx_ip_count": size,
                                "details": self._get_address_details(name),
                            },
                            "full_policy": pol,
                        },
                        "CIS / Nipper / Least Privilege",
                    )

            # Check source similarly
            for name in src_names:
                summary, size = self._estimate_address_size(name)
                is_excessive = (
                    name.lower() == "all"
                    or size >= self.LARGE_RANGE_IPS
                    or (isinstance(summary, str) and "/" in summary and int(summary.split("/")[-1]) <= self.MAX_CIDR_PREFIX)
                )
                if is_excessive:
                    sev = "Critical" if "wan" in srcintf.lower() else "High"
                    self._add(
                        "RULE-SRC-EXCESSIVE",
                        f"Policy {pid} has excessive source range",
                        sev,
                        "Firewall Policy",
                        f"Policy {pid} ({pol.get('name', 'unnamed')}) accepts traffic from an overly broad source "
                        f"('{name}' = {summary}, ~{size} addresses).",
                        "Restrict the source to specific trusted networks or address objects.",
                        {
                            "policy_id": pid,
                            "policy_name": pol.get("name"),
                            "srcintf": srcintf,
                            "dstintf": dstintf,
                            "srcaddr": pol.get("srcaddr"),
                            "dstaddr": pol.get("dstaddr"),
                            "service": pol.get("service"),
                            "excessive_source": {
                                "name": name,
                                "summary": summary,
                                "approx_ip_count": size,
                                "details": self._get_address_details(name),
                            },
                            "full_policy": pol,
                        },
                        "CIS / Nipper / Least Privilege",
                    )

    def _check_policies_excessive_ports_and_cleartext(self):
        """Check services used by accept policies for wide port ranges and cleartext."""
        policies = self._get_section("firewall_policy") or {}
        for pid, pol in policies.items():
            if not isinstance(pol, dict):
                continue
            if str(pol.get("action", "")).lower() != "accept":
                continue

            svc_names = self._resolve_address_names(str(pol.get("service", "")))
            for sname in svc_names:
                if sname.upper() in ("ALL", "ALL_TCP", "ALL_UDP", "ALL_ICMP"):
                    continue  # handled elsewhere

                svc_def = self.services.get(sname, {})
                tcp = str(svc_def.get("tcp-portrange", ""))
                udp = str(svc_def.get("udp-portrange", ""))

                # Excessive port range
                for proto, rng in (("tcp", tcp), ("udp", udp)):
                    size = self._port_range_size(rng)
                    if size > self.MAX_PORT_RANGE_SIZE:
                        self._add(
                            "RULE-PORT-EXCESSIVE",
                            f"Policy {pid} uses service '{sname}' with excessive {proto.upper()} port range",
                            "High",
                            "Firewall Policy",
                            f"Policy {pid} permits service '{sname}' which defines a {proto.upper()} range of {rng} "
                            f"({size} ports). This is broader than necessary.",
                            "Create a tighter custom service limited to the required ports only.",
                            {
                                "policy_id": pid,
                                "policy_name": pol.get("name"),
                                "service_name": sname,
                                "protocol": proto,
                                "port_range": rng,
                                "port_count": size,
                                "service_definition": svc_def,
                                "full_policy": pol,
                            },
                            "CIS / Nipper / Least Privilege",
                        )

                # Cleartext
                if self._is_cleartext_service(sname, svc_def):
                    self._add(
                        "RULE-CLEARTEXT",
                        f"Policy {pid} permits cleartext protocol via service '{sname}'",
                        "Medium",
                        "Firewall Policy",
                        f"Policy {pid} allows service '{sname}', which is associated with a cleartext protocol. "
                        "Credentials or data may be exposed in transit.",
                        "Replace with an encrypted alternative (e.g. HTTPS instead of HTTP, SNMPv3, SFTP, etc.) "
                        "or ensure the traffic is otherwise protected.",
                        {
                            "policy_id": pid,
                            "policy_name": pol.get("name"),
                            "service_name": sname,
                            "service_definition": svc_def,
                            "srcintf": pol.get("srcintf"),
                            "dstintf": pol.get("dstintf"),
                            "full_policy": pol,
                        },
                        "CIS / Nipper / Industry Best Practice",
                    )

    def _check_policies_all_service(self):
        policies = self._get_section("firewall_policy") or {}
        for pid, pol in policies.items():
            if not isinstance(pol, dict):
                continue
            if str(pol.get("action", "")).lower() != "accept":
                continue
            svc = str(pol.get("service", "")).upper()
            if svc in ("ALL", "ALL_TCP", "ALL_UDP", "ALL_ICMP"):
                self._add(
                    "CIS-3.2",
                    f"Policy {pid} uses service '{svc}'",
                    "High",
                    "Firewall Policy",
                    f"Policy {pid} ({pol.get('name', '')}) permits service {svc}, allowing all ports/protocols.",
                    "Define and use specific custom services or service groups limited to required ports.",
                    {
                        "policy_id": pid,
                        "policy_name": pol.get("name"),
                        "service": svc,
                        "srcintf": pol.get("srcintf"),
                        "dstintf": pol.get("dstintf"),
                        "srcaddr": pol.get("srcaddr"),
                        "dstaddr": pol.get("dstaddr"),
                        "full_policy": pol,
                    },
                    "CIS FortiGate 3.2",
                )

    def _check_logging(self):
        policies = self._get_section("firewall_policy") or {}
        for pid, pol in policies.items():
            if not isinstance(pol, dict):
                continue
            if str(pol.get("action", "")).lower() != "accept":
                continue
            log = str(pol.get("logtraffic", "disable")).lower()
            if log in ("disable", "none", ""):
                self._add(
                    "LOG-DISABLED",
                    f"Policy {pid} has logging disabled",
                    "Medium",
                    "Logging",
                    f"Accept policy {pid} ({pol.get('name', '')}) does not log traffic, reducing visibility.",
                    "Set logtraffic to 'all' (or 'utm' when security profiles are applied).",
                    {"policy_id": pid, "policy_name": pol.get("name"), "logtraffic": log, "full_policy": pol},
                    "Best Practice / Nipper",
                )

    def _check_security_profiles(self):
        policies = self._get_section("firewall_policy") or {}
        for pid, pol in policies.items():
            if not isinstance(pol, dict):
                continue
            if str(pol.get("action", "")).lower() != "accept":
                continue
            utm = str(pol.get("utm-status", "disable")).lower()
            if utm != "enable":
                self._add(
                    "UTM-MISSING",
                    f"Policy {pid} has no security profiles",
                    "Medium",
                    "Security Profiles",
                    f"Policy {pid} does not have utm-status enabled; traffic is not inspected.",
                    "Enable utm-status and attach appropriate IPS, AV, web filter or application control profiles.",
                    {"policy_id": pid, "policy_name": pol.get("name"), "utm-status": utm, "full_policy": pol},
                    "Best Practice",
                )

    def _check_global_hardening(self):
        g = self._get_section("system_global") or {}
        if str(g.get("strong-crypto", "disable")).lower() != "enable":
            self._add(
                "CIS-2.1.9",
                "Global strong-crypto is not enabled",
                "High",
                "System Hardening",
                "strong-crypto is disabled, allowing weaker ciphers and protocols.",
                "Enable strong-crypto under config system global.",
                {"strong-crypto": g.get("strong-crypto"), "relevant_settings": g},
                "CIS FortiGate 2.1.9",
            )
        tls = str(g.get("admin-https-ssl-versions", "")).lower()
        if "tlsv1-0" in tls or "tlsv1-1" in tls:
            self._add(
                "CIS-2.1.10",
                "Weak TLS versions allowed for administrative HTTPS",
                "High",
                "System Hardening",
                f"admin-https-ssl-versions includes weak protocols: {tls}",
                "Restrict to tlsv1-2 and/or tlsv1-3 only.",
                {"admin-https-ssl-versions": tls},
                "CIS FortiGate 2.1.10",
            )
        timeout = g.get("admintimeout")
        try:
            if timeout and int(timeout) > 10:
                self._add(
                    "CIS-2.4.4",
                    f"Administrative idle timeout is high ({timeout} minutes)",
                    "Medium",
                    "Admin Access",
                    f"admintimeout is set to {timeout}. Recommended value is 5 minutes or less.",
                    "Set admintimeout to 5 or lower.",
                    {"admintimeout": timeout},
                    "CIS FortiGate 2.4.4",
                )
        except (ValueError, TypeError):
            pass
        if str(g.get("auto-install-config", "enable")).lower() == "enable":
            self._add(
                "CIS-2.1.7",
                "USB auto-install of config is enabled",
                "Medium",
                "System Hardening",
                "auto-install-config is enabled.",
                "Disable auto-install-config and auto-install-image.",
                {"auto-install-config": g.get("auto-install-config")},
                "CIS FortiGate 2.1.7",
            )

    def _check_snmp(self):
        communities = (
            self._get_section("system_snmp", "community")
            or self._get_section("system_snmp_community")
            or {}
        )
        for name, comm in communities.items():
            if isinstance(comm, dict):
                self._add(
                    "SNMP-V2",
                    f"SNMP community '{name}' is configured (v1/v2c)",
                    "High",
                    "SNMP",
                    f"SNMP community '{name}' uses cleartext SNMPv1/v2c.",
                    "Migrate to SNMPv3 with authentication and privacy. Remove v1/v2c communities.",
                    {"community": name, "settings": comm},
                    "CIS / Best Practice",
                )

    def _check_local_in(self):
        local_in = (
            self._get_section("firewall_local-in-policy")
            or self._get_section("firewall_local_in_policy")
            or {}
        )
        if not local_in:
            self._add(
                "CIS-2.4.6",
                "No local-in policies configured",
                "Medium",
                "Management Plane",
                "No local-in policies were found. These provide an additional control layer for traffic to the FortiGate itself.",
                "Configure local-in policies to restrict management and other local services to trusted sources.",
                {"local_in_policies": "none found"},
                "CIS FortiGate 2.4.6",
            )

    def _check_ssl_vpn(self):
        ssl = self._get_section("vpn_ssl", "settings") or self._get_section("vpn_ssl_settings") or {}
        src = str(ssl.get("source-address", "")).lower()
        if src == "all" or not src:
            self._add(
                "SSLVPN-SRC",
                "SSL VPN source-address is unrestricted",
                "High",
                "VPN",
                "SSL VPN accepts connections from any source address.",
                "Restrict source-address to known client ranges and enforce MFA.",
                {"source-address": ssl.get("source-address", "not set"), "ssl_settings": ssl},
                "Best Practice",
            )

    # ----- Expanded best-practice checks -----

    def _check_admin_accounts(self):
        """Default admin, overly privileged accounts, missing comments."""
        admins = self._get_section("system_admin") or {}
        for name, admin in admins.items():
            if not isinstance(admin, dict):
                continue
            # Default admin account
            if name.lower() == "admin":
                self._add(
                    "ADMIN-DEFAULT",
                    "Default 'admin' account is present",
                    "High",
                    "Admin Access",
                    "The default administrator account 'admin' still exists. This is a well-known target.",
                    "Rename or disable the default admin account and use named accounts with least privilege.",
                    {"admin": name, "settings": {k: v for k, v in admin.items() if k != "password"}},
                    "CIS / Best Practice",
                )
            # Super admin profile
            profile = str(admin.get("accprofile", "")).lower()
            if profile in ("super_admin", "super-admin"):
                self._add(
                    "ADMIN-SUPER",
                    f"Administrator '{name}' has super_admin privileges",
                    "Medium",
                    "Admin Access",
                    f"Account '{name}' is assigned the super_admin profile, granting unrestricted access.",
                    "Use custom admin profiles with least privilege wherever possible.",
                    {"admin": name, "accprofile": profile},
                    "Best Practice",
                )

    def _check_policies_risky_services(self):
        """Policies permitting high-risk services (RDP, SMB, etc.) from potentially untrusted zones."""
        RISKY = {"RDP", "SMB", "NETBIOS", "TELNET", "FTP", "VNC", "SSH", "MS-SQL", "MYSQL", "POSTGRES"}
        policies = self._get_section("firewall_policy") or {}
        for pid, pol in policies.items():
            if not isinstance(pol, dict):
                continue
            if str(pol.get("action", "")).lower() != "accept":
                continue
            srcintf = str(pol.get("srcintf", "")).lower()
            svc_raw = str(pol.get("service", "")).upper()
            svc_names = {s.strip() for s in svc_raw.replace('"', '').split() if s.strip()}
            if svc_names & RISKY and ("wan" in srcintf or "outside" in srcintf or "external" in srcintf):
                matched = ", ".join(sorted(svc_names & RISKY))
                self._add(
                    "RULE-RISKY-SERVICE",
                    f"Policy {pid} permits high-risk service from untrusted interface",
                    "High",
                    "Firewall Policy",
                    f"Policy {pid} ({pol.get('name', '')}) allows high-risk service(s) '{matched}' from interface '{srcintf}'. "
                    "Services such as RDP, SMB, and Telnet are frequent attack targets when exposed.",
                    "Restrict these services to specific internal sources, use jump hosts, or replace with more secure alternatives. Prefer VPN access.",
                    {
                        "policy_id": pid,
                        "policy_name": pol.get("name"),
                        "srcintf": pol.get("srcintf"),
                        "dstintf": pol.get("dstintf"),
                        "service": pol.get("service"),
                        "srcaddr": pol.get("srcaddr"),
                        "dstaddr": pol.get("dstaddr"),
                        "full_policy": pol,
                    },
                    "Nipper / Industry Best Practice",
                )

    def _check_policies_hygiene(self):
        """Policies missing comments, disabled policies, always schedule on sensitive rules."""
        policies = self._get_section("firewall_policy") or {}
        for pid, pol in policies.items():
            if not isinstance(pol, dict):
                continue
            action = str(pol.get("action", "")).lower()
            status = str(pol.get("status", "enable")).lower()
            comments = str(pol.get("comments", "")).strip()
            schedule = str(pol.get("schedule", "")).lower()

            # Missing comments on accept policies
            if action == "accept" and not comments:
                self._add(
                    "RULE-NO-COMMENT",
                    f"Policy {pid} has no comment/description",
                    "Low",
                    "Firewall Policy",
                    f"Accept policy {pid} ({pol.get('name', '')}) lacks a comment. "
                    "This reduces auditability and makes intent unclear.",
                    "Add a meaningful comment describing the business purpose, owner, and ticket/reference.",
                    {"policy_id": pid, "policy_name": pol.get("name"), "full_policy": pol},
                    "Best Practice",
                )

            # Disabled policies (potential cruft)
            if status == "disable":
                self._add(
                    "RULE-DISABLED",
                    f"Policy {pid} is disabled",
                    "Info",
                    "Firewall Policy",
                    f"Policy {pid} ({pol.get('name', '')}) is disabled. Review whether it can be removed.",
                    "Remove unused disabled policies after confirming they are no longer required.",
                    {"policy_id": pid, "policy_name": pol.get("name"), "status": status, "full_policy": pol},
                    "Best Practice",
                )

            # Always schedule on potentially sensitive accept policies
            if action == "accept" and schedule in ("always", "") and ("wan" in str(pol.get("srcintf", "")).lower() or "wan" in str(pol.get("dstintf", "")).lower()):
                self._add(
                    "RULE-ALWAYS-SCHEDULE",
                    f"Policy {pid} uses 'always' schedule on WAN-facing rule",
                    "Low",
                    "Firewall Policy",
                    f"Policy {pid} permits traffic with schedule 'always'. Consider time-based restrictions where appropriate.",
                    "Apply a specific schedule if the access is only required during certain hours.",
                    {"policy_id": pid, "schedule": schedule, "full_policy": pol},
                    "Best Practice",
                )

    def _check_system_banners_ntp_dns(self):
        """Banners, NTP, DNS, hostname checks (CIS)."""
        g = self._get_section("system_global") or {}
        # Pre/post login banners
        if str(g.get("pre-login-banner", "disable")).lower() != "enable":
            self._add(
                "CIS-2.1.1",
                "Pre-login banner is not enabled",
                "Low",
                "System Hardening",
                "pre-login-banner is disabled. Legal banners are recommended before authentication.",
                "Enable and configure a pre-login banner.",
                {"pre-login-banner": g.get("pre-login-banner")},
                "CIS FortiGate 2.1.1",
            )
        if str(g.get("post-login-banner", "disable")).lower() != "enable":
            self._add(
                "CIS-2.1.2",
                "Post-login banner is not enabled",
                "Low",
                "System Hardening",
                "post-login-banner is disabled.",
                "Enable and configure a post-login banner.",
                {"post-login-banner": g.get("post-login-banner")},
                "CIS FortiGate 2.1.2",
            )
        # Hostname
        hostname = str(g.get("hostname", "")).lower()
        if not hostname or "fgt" in hostname or "fortigate" in hostname or hostname.isdigit():
            self._add(
                "CIS-2.1.5",
                "Hostname appears to be default or model-based",
                "Low",
                "System Hardening",
                f"Hostname is '{g.get('hostname')}'. CIS recommends a meaningful hostname that is not the serial or model.",
                "Set a unique, descriptive hostname.",
                {"hostname": g.get("hostname")},
                "CIS FortiGate 2.1.5",
            )
        # NTP
        ntp = self._get_section("system_ntp") or {}
        if not ntp or str(ntp.get("ntpsync", "disable")).lower() != "enable":
            self._add(
                "CIS-2.1.4",
                "NTP synchronization is not enabled",
                "Medium",
                "System Hardening",
                "NTP is not properly configured. Accurate time is essential for logging and certificates.",
                "Enable NTP and configure reliable NTP servers.",
                {"ntp_settings": ntp},
                "CIS FortiGate 2.1.4",
            )
        # DNS
        dns = self._get_section("system_dns") or {}
        if not dns.get("primary") and not dns.get("secondary"):
            self._add(
                "CIS-1.1",
                "No DNS servers configured",
                "Medium",
                "System Hardening",
                "Primary/secondary DNS servers are not set. This can affect name resolution for updates and services.",
                "Configure primary and secondary DNS servers.",
                {"dns_settings": dns},
                "CIS FortiGate 1.1",
            )

    def _check_ipsec_vpn(self):
        """Basic IPsec phase1 checks for weak proposals or aggressive mode indicators."""
        phase1 = self._get_section("vpn_ipsec_phase1-interface") or self._get_section("vpn_ipsec_phase1") or {}
        for name, p1 in phase1.items():
            if not isinstance(p1, dict):
                continue
            # Aggressive mode
            if str(p1.get("mode", "")).lower() == "aggressive":
                self._add(
                    "IPSEC-AGGRESSIVE",
                    f"IPsec phase1 '{name}' uses aggressive mode",
                    "High",
                    "VPN",
                    f"Phase1 '{name}' is configured for aggressive mode, which is less secure than main mode.",
                    "Use main mode where possible and ensure strong authentication.",
                    {"phase1": name, "settings": p1},
                    "Best Practice / Nipper",
                )
            # Weak DH groups (common weak ones)
            dhgrp = str(p1.get("dhgrp", "")).lower()
            if any(w in dhgrp for w in ("1", "2", "5")) and "14" not in dhgrp and "15" not in dhgrp and "19" not in dhgrp and "20" not in dhgrp:
                self._add(
                    "IPSEC-WEAK-DH",
                    f"IPsec phase1 '{name}' may use weak Diffie-Hellman groups",
                    "Medium",
                    "VPN",
                    f"Phase1 '{name}' dhgrp is '{dhgrp}'. Prefer groups 14+ or 19/20.",
                    "Update proposals to use stronger DH groups (14, 15, 19, 20).",
                    {"phase1": name, "dhgrp": dhgrp, "settings": p1},
                    "Best Practice",
                )

    def _check_dos_policies(self):
        """Presence of DoS policies."""
        dos = self._get_section("firewall_DoS-policy") or self._get_section("firewall_dos-policy") or {}
        if not dos:
            self._add(
                "DOS-MISSING",
                "No DoS policies configured",
                "Medium",
                "Protection",
                "No firewall DoS policies were found. DoS policies help mitigate volumetric and protocol attacks.",
                "Configure DoS policies on external-facing interfaces with appropriate thresholds and logging.",
                {"dos_policies": "none found"},
                "Best Practice / CIS",
            )


    def _check_policy_overlap_and_segregation(self):
        """Conservative policy-pair and segmentation review.

        These are candidate findings (Info) rather than proven violations:
        FortiOS policy order, address/service groups, NAT, schedules, VDOMs,
        routing and policy modes can affect effective matches.
        """
        import re
        from pathlib import Path
        policies = self._get_section("firewall_policy") or {}
        interfaces = self._get_section("system_interface") or {}
        zones = self._get_section("system_zone") or {}
        text = Path(self.source_file).read_text(encoding="utf-8-sig", errors="replace").splitlines()
        policy_lines = {}
        in_policy = False
        current = None
        for n, raw in enumerate(text, 1):
            line = raw.strip()
            if line == "config firewall policy":
                in_policy = True
                current = None
                continue
            if in_policy and line == "end":
                in_policy = False
                current = None
                continue
            if in_policy and line.startswith("edit "):
                current = line[5:].strip('"')
            if in_policy and current and (line.startswith("edit ") or line.startswith("set ")):
                if re.match(r"set\s+(passwd|password|secret|psksecret)\b", line, re.I):
                    line = re.sub(r"^(set\s+\S+)\s+.*$", r"\1 [REDACTED]", line)
                policy_lines.setdefault(current, []).append({"line": n, "configuration": line})
        def words(value):
            return frozenset(x.lower() for x in self._resolve_address_names(str(value or "")))
        def attr(pol, field, default=""):
            return words(pol.get(field, default))
        def active(pol):
            return str(pol.get("status", "enable")).lower() != "disable"
        def action(pol):
            return str(pol.get("action", "accept")).lower()
        def same_match(a, b):
            return all(attr(a,k)==attr(b,k) for k in
                       ("srcintf", "dstintf", "srcaddr", "dstaddr", "service", "schedule"))
        def broad_covers(a, b):
            # Conservative: same interfaces/schedule, and only exact objects or
            # literal ALL/ANY; do not guess group membership or CIDR inclusion.
            if any(attr(a,k)!=attr(b,k) for k in ("srcintf", "dstintf", "schedule")):
                return False
            def covers(left, right):
                return left == right or (left in (frozenset({"all"}), frozenset({"any"})) and bool(right))
            return all(covers(attr(a,k),attr(b,k)) for k in ("srcaddr","dstaddr","service"))
        def emit(check_id, title, reason, ids, remediation):
            self._add(check_id, title, "Info", "Firewall Policy Review",
                "MANUAL REVIEW: " + reason,
                remediation,
                {"assessment_status":"MANUAL REVIEW", "policy_ids":ids,
                 "configuration_lines": [line for pid in ids for line in policy_lines.get(str(pid), [])],
                 "note":"Candidate only. Confirm actual order, objects, schedules, NAT and VDOM scope."},
                "Manual methodology")
        ordered = [(str(pid), pol) for pid,pol in policies.items() if isinstance(pol,dict) and active(pol)]
        # FortiOS config export usually preserves policy sequence; do not sort by ID.
        for index, (pid, p) in enumerate(ordered):
            for earlier_id, q in ordered[:index]:
                if same_match(q,p):
                    if action(q)==action(p):
                        emit("POLICY-DUPLICATE", "Potential duplicate firewall policies",
                             "Policies {} and {} have identical match fields and actions. The later rule may be redundant.".format(earlier_id,pid),
                             [earlier_id,pid], "Confirm effective matching and remove redundant policies through change control.")
                    else:
                        emit("POLICY-CONTRADICTION", "Potential conflicting firewall policy actions",
                             "Policies {} and {} have identical match fields but different actions. The earlier policy may prevent the later policy from matching.".format(earlier_id,pid),
                             [earlier_id,pid], "Review policy intent and order; reconcile conflicting allow/deny decisions.")
                elif broad_covers(q,p):
                    emit("POLICY-SHADOWED", "Potentially shadowed firewall policy",
                         "Earlier policy {} appears to cover the match scope of policy {}. The later policy may not be reached.".format(earlier_id,pid),
                         [earlier_id,pid], "Verify policy lookup and narrow or reorder the earlier policy where appropriate.")
                elif broad_covers(p,q) and action(p)==action(q):
                    emit("POLICY-REDUNDANT", "Potential redundant firewall policy",
                         "Policy {} has a broader match scope than earlier policy {} with the same action. Review whether the earlier rule remains necessary.".format(pid,earlier_id),
                         [earlier_id,pid], "Confirm policy usage and remove unnecessary rules only after validating traffic dependencies.")
        # Segregation: flag only broad ACCEPT candidates crossing distinct
        # interfaces/zones, not a definitive network-segmentation failure.
        for pid,pol in ordered:
            if action(pol)!="accept":
                continue
            src=attr(pol,"srcintf")
            dst=attr(pol,"dstintf")
            if not src or not dst or src==dst:
                continue
            broad=[]
            for key in ("srcaddr","dstaddr","service"):
                if attr(pol,key) in (frozenset({"all"}),frozenset({"any"})):
                    broad.append(key)
            if broad:
                emit("SEGREGATION-BROAD", "Potential cross-segment access without least privilege",
                     "Policy {} permits traffic between different interfaces with broad {} definitions. Confirm the required trust boundaries and permitted flows.".format(pid,", ".join(broad)),
                     [pid], "Restrict source/destination objects and services to authorised inter-segment flows; verify routing and exceptions.")
        for name,zone in zones.items():
            if isinstance(zone,dict) and str(zone.get("intrazone", "")).lower()=="allow":
                self._add("SEGREGATION-INTRAZONE", "Intra-zone traffic permitted by default", "Info",
                    "Firewall Policy Review", "MANUAL REVIEW: Zone {} explicitly permits intra-zone traffic. Confirm this is consistent with segmentation requirements.".format(name),
                    "Where intra-zone isolation is required, use intrazone deny and explicit permitted policies after impact assessment.",
                    {"assessment_status":"MANUAL REVIEW","zone":name,"intrazone":"allow"},"Manual methodology")

    def _check_policy_inventory(self):
        """Always report how many policies were evaluated so reviewers can confirm rules were checked."""
        policies = self._get_section("firewall_policy") or {}
        accept_count = 0
        deny_count = 0
        for pol in policies.values():
            if not isinstance(pol, dict):
                continue
            action = str(pol.get("action", "")).lower()
            if action == "accept":
                accept_count += 1
            elif action in ("deny", "drop"):
                deny_count += 1
        self._add(
            "POLICY-INVENTORY",
            f"Firewall policy inventory ({len(policies)} policies evaluated)",
            "Info",
            "Firewall Policy",
            f"Parsed {len(policies)} firewall policies ({accept_count} accept, {deny_count} deny/drop). "
            "Rule analysis (excessive ranges, port ranges, cleartext, risky services, logging, UTM) was applied to all accept policies.",
            "No action required. Use this to confirm the policy set was fully assessed.",
            {
                "total_policies": len(policies),
                "accept_policies": accept_count,
                "deny_policies": deny_count,
                "policy_ids_sample": list(policies.keys())[:20],
            },
            "Assessment Coverage",
        )


# CIS 7.4.x v1.0.2 topic crosswalk; recommendation IDs are not verified.
CIS_TOPICS = {'Management Plane':'Management access','Admin Access':'Administrator security','System Hardening':'System hardening','Logging':'Logging','SNMP':'SNMP security','VPN':'VPN security','Firewall Policy':'Firewall policy','Protection':'DoS protection','Security Profiles':'Security profiles'}

def generate_html_report(findings, meta, output_path, combined=False):
    from collections import Counter
    import html
    esc = lambda v: html.escape(str(v), quote=True)
    rows = [(f,m) if combined else (f,meta) for f,m in findings] if combined else [(f,meta) for f in findings]
    counts = Counter(f.severity for f,m in rows)
    blocks=[]
    for f,m in rows:
        evidence=esc(json.dumps(f.evidence,indent=2,default=str))
        blocks.append('<article class="finding" data-sev="'+esc(f.severity)+'"><h3>'+esc(f.check_id)+' | '+esc(f.title)+'</h3><p><b>Severity:</b> '+esc(f.severity)+' | <b>Device:</b> '+esc(m.get('hostname','unknown'))+' | <b>Category:</b> '+esc(f.category)+'</p><p><b>Provisional CIS topic:</b> '+esc(CIS_TOPICS.get(f.category,'Additional hardening'))+' (official v1.0.2 ID unverified)</p><p>'+esc(f.description)+'</p><p><b>Remediation:</b> '+esc(f.remediation)+'</p><details><summary>Evidence</summary><pre>'+evidence+'</pre></details></article>')
    methodology_rows = []
    sources = {m.get("source_file", ""):m for f,m in rows} if combined else {meta.get("source_file", ""):meta}
    for m in sources.values():
        for check in m.get("methodology_checks", []):
            evidence = esc(json.dumps(check["evidence"], indent=2, default=str))
            methodology_rows.append('<article class="finding" data-sev="Info"><h3>'+esc(check["check_id"])+': '+esc(check["title"])+
                '</h3><p><b>Device:</b> '+esc(m.get("hostname", "unknown"))+' | <b>Assessment:</b> '+esc(check["status"])+
                '</p><p>'+esc(check["notes"])+ '</p><details><summary>Evidence</summary><pre>'+evidence+'</pre></details></article>')
    blocks.extend(methodology_rows)
    title='Combined FortiGate Findings'  if combined else 'FortiGate Findings: '+str(meta.get('hostname','unknown'))
    page='''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'''+esc(title)+'''</title><style>body{font:15px system-ui;max-width:1050px;margin:30px auto;padding:0 20px;background:#f4f7fb;color:#20304a}h1{color:#183d6a}.notice{background:#fff1d5;padding:15px;border-left:4px solid #a60}.finding{background:white;padding:17px;margin:12px 0;border:1px solid #d6deea;border-radius:10px;overflow-wrap:anywhere}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#eef2f8;padding:12px}input,select{font:inherit;padding:8px;margin:12px 8px 12px 0}summary{cursor:pointer}@media print{.controls{display:none}}</style><h1>'''+esc(title)+'''</h1><p>FortiOS 7.4.5 | CIS FortiGate 7.4.x Benchmark v1.0.2 reference</p><p class="notice"><b>Coverage limitation:</b> Existing findings-based checks only, not a complete CIS audit. Existing CIS-labelled IDs are unverified against v1.0.2. No finding does not imply PASS. Confirm against the official benchmark before client compliance claims.</p><p>'''+esc(dict(counts))+'''</p><div class="controls"><label>Search <input id="q" type="search"></label><label>Severity <select id="s"><option value="">All</option>'''+''.join('<option>'+x+'</option>' for x in ('Critical','High','Medium','Low','Info'))+'''</select></label><span id="count"></span></div>'''+''.join(blocks)+'''<p>Official source: <a href="https://www.cisecurity.org/benchmark/Fortinet">CIS Fortinet Benchmarks</a></p><script>const q=document.getElementById('q'),s=document.getElementById('s'),a=[...document.querySelectorAll('.finding')],c=document.getElementById('count');function update(){let n=0;for(const e of a){const ok=(!s.value||e.dataset.sev===s.value)&&e.textContent.toLowerCase().includes(q.value.toLowerCase());e.hidden=!ok;if(ok)n++;}c.textContent=n+' of '+a.length+' findings'}q.addEventListener('input',update);s.addEventListener('change',update);update();</script></html>'''
    output_path.write_text(page,encoding='utf-8')
    print('[+] HTML report:',output_path)
    return output_path

# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def generate_methodology_reports(meta, output_dir, base):
    checks = meta.get("methodology_checks", [])
    with open(output_dir / (base + "_methodology.json"), "w", encoding="utf-8") as stream:
        json.dump({"hostname":meta.get("hostname"),"checks":checks},stream,indent=2)
    with open(output_dir / (base + "_methodology.csv"), "w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["check_id","title","status","evidence","notes"])
        for c in checks:
            writer.writerow([c["check_id"],c["title"],c["status"],json.dumps(c["evidence"]),c["notes"]])
    with open(output_dir / (base + "_methodology.txt"), "w", encoding="utf-8") as stream:
        for c in checks:
            stream.write("[{check_id}] {title}: {status}\n{notes}\nEvidence: {evidence}\n\n".format(
                **{**c,"evidence":json.dumps(c["evidence"],default=str)}))

def generate_reports(findings: List[Finding], meta: dict, output_dir: Path):
    output_dir.mkdir(parents=True, exist_ok=True)
    base = meta.get("hostname", "fortigate").replace(" ", "_").replace("/", "_")

    # JSON
    json_path = output_dir / f"{base}_audit.json"
    report = {
        "metadata": meta,
        "summary": {
            "total_findings": len(findings),
            "by_severity": {},
        },
        "findings": [f.to_dict() for f in findings],
        "methodology_checks": meta.get("methodology_checks", []),
    }
    sev_count = defaultdict(int)
    for f in findings:
        sev_count[f.severity] += 1
    report["summary"]["by_severity"] = dict(sev_count)

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"[+] JSON report: {json_path}")

    # Text (formatted for easy copy/paste into reports)
    txt_path = output_dir / f"{base}_audit.txt"
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("FortiGate Security Audit Report\n")
        f.write("=" * 80 + "\n")
        f.write(f"Source:      {meta.get('source_file')}\n")
        f.write(f"Hostname:    {meta.get('hostname')}\n")
        f.write(f"Audit time:  {meta.get('audit_time')}\n")
        f.write(f"Total findings: {len(findings)}\n")
        f.write("=" * 80 + "\n\n")

        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            group = [x for x in findings if x.severity == sev]
            if not group:
                continue
            f.write(f"\n{'#' * 80}\n")
            f.write(f"# {sev.upper()} ({len(group)} findings)\n")
            f.write(f"{'#' * 80}\n\n")
            for finding in group:
                f.write(f"[{finding.check_id}] {finding.title}\n")
                f.write(f"Category: {finding.category}\n")
                if finding.cis_ref:
                    f.write(f"Reference: {finding.cis_ref}\n")
                f.write("\nDescription:\n")
                f.write(f"  {finding.description}\n")
                f.write("\nRemediation:\n")
                f.write(f"  {finding.remediation}\n")
                f.write("\nEvidence:\n")
                f.write(json.dumps(finding.evidence, indent=2, default=str))
                f.write("\n" + "-" * 80 + "\n\n")
    print(f"[+] Text report: {txt_path}")

    # CSV
    csv_path = output_dir / f"{base}_findings.csv"
    with open(csv_path, "w", encoding="utf-8") as f:
        f.write("check_id,severity,category,title,description,remediation,cis_reference\n")
        for finding in findings:
            row = [
                finding.check_id,
                finding.severity,
                finding.category,
                finding.title.replace(",", ";"),
                finding.description.replace(",", ";").replace("\n", " "),
                finding.remediation.replace(",", ";").replace("\n", " "),
                finding.cis_ref,
            ]
            f.write(",".join(f'"{x}"' for x in row) + "\n")
    print(f"[+] CSV report: {csv_path}")

    generate_methodology_reports(meta, output_dir, base)
    generate_html_report(findings, meta, output_dir / f"{base}_audit.html")
    return json_path, txt_path, csv_path


def generate_combined_reports(findings_with_meta: List[Tuple[Finding, dict]], output_dir: Path):
    """Generate single combined JSON, text, and CSV reports across all devices.

    Findings are grouped by check so each unique finding lists all affected hosts
    instead of repeating the finding once per host.
    """
    output_dir.mkdir(parents=True, exist_ok=True)

    # Enrich each finding with source info
    enriched = []
    for finding, meta in findings_with_meta:
        d = finding.to_dict()
        d["source_file"] = meta.get("source_file")
        d["hostname"] = meta.get("hostname", "unknown")
        enriched.append(d)

    # Group by check_id + title (titles can vary slightly per policy, so include both)
    # Use a stable key: check_id is primary; for policy-specific titles we still group
    # by the base check so hosts are collected together.
    groups: Dict[str, dict] = {}
    for d in enriched:
        # Key on check_id so the same check across hosts is one entry.
        # For checks whose title includes a policy ID we still want one group per check type.
        key = d["check_id"]
        if key not in groups:
            groups[key] = {
                "check_id": d["check_id"],
                "title": d["title"],
                "severity": d["severity"],
                "category": d["category"],
                "description": d["description"],
                "remediation": d["remediation"],
                "cis_reference": d.get("cis_reference", ""),
                "affected_hosts": [],
                "instances": [],
            }
        host = d.get("hostname", "unknown")
        if host not in groups[key]["affected_hosts"]:
            groups[key]["affected_hosts"].append(host)
        groups[key]["instances"].append({
            "hostname": host,
            "source_file": d.get("source_file"),
            "title": d["title"],
            "evidence": d["evidence"],
        })

    # Sort hosts for readability
    for g in groups.values():
        g["affected_hosts"].sort()

    # Combined JSON (grouped)
    combined_json = {
        "metadata": {
            "report_type": "combined_grouped",
            "audit_time": datetime.utcnow().isoformat() + "Z",
            "devices": sorted({m.get("hostname", "unknown") for _, m in findings_with_meta}),
            "source_files": sorted({m.get("source_file", "") for _, m in findings_with_meta}),
            "unique_findings": len(groups),
            "total_instances": len(enriched),
        },
        "summary": {
            "by_severity": {},
            "by_hostname": {},
        },
        "findings": list(groups.values()),
    }
    sev_count = defaultdict(int)
    host_count = defaultdict(int)
    for g in groups.values():
        sev_count[g["severity"]] += 1
    for d in enriched:
        host_count[d.get("hostname", "unknown")] += 1
    combined_json["summary"]["by_severity"] = dict(sev_count)
    combined_json["summary"]["by_hostname"] = dict(host_count)

    json_path = output_dir / "combined_audit.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(combined_json, f, indent=2, default=str)
    print(f"[+] Combined JSON (grouped): {json_path}")

    # Combined text report — condensed: one finding, list of affected hosts
    txt_path = output_dir / "combined_audit.txt"
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("FortiGate Combined Security Audit Report (Grouped by Finding)\n")
        f.write("=" * 80 + "\n")
        f.write(f"Devices:          {', '.join(combined_json['metadata']['devices'])}\n")
        f.write(f"Unique findings:  {len(groups)}\n")
        f.write(f"Total instances:  {len(enriched)}\n")
        f.write(f"Generated:        {combined_json['metadata']['audit_time']}\n")
        f.write("=" * 80 + "\n\n")

        for sev in ("Critical", "High", "Medium", "Low", "Info"):
            sev_groups = [g for g in groups.values() if g["severity"] == sev]
            if not sev_groups:
                continue
            f.write(f"\n{'#' * 80}\n")
            f.write(f"# {sev.upper()} ({len(sev_groups)} unique findings)\n")
            f.write(f"{'#' * 80}\n\n")
            for g in sev_groups:
                hosts_str = ", ".join(g["affected_hosts"])
                f.write(f"[{g['check_id']}] {g['title']}\n")
                f.write(f"Category: {g['category']}\n")
                if g.get("cis_reference"):
                    f.write(f"Reference: {g['cis_reference']}\n")
                f.write(f"Affected hosts ({len(g['affected_hosts'])}): {hosts_str}\n")
                f.write("\nDescription:\n")
                f.write(f"  {g['description']}\n")
                f.write("\nRemediation:\n")
                f.write(f"  {g['remediation']}\n")
                f.write("\nEvidence by host:\n")
                for inst in g["instances"]:
                    f.write(f"  --- {inst['hostname']} ---\n")
                    # Compact evidence: show key fields rather than full dump when possible
                    ev = inst["evidence"]
                    if isinstance(ev, dict):
                        # Prefer a short summary of policy-related evidence
                        summary_bits = []
                        for k in ("policy_id", "policy_name", "srcintf", "dstintf", "service", "srcaddr", "dstaddr"):
                            if k in ev and ev[k]:
                                summary_bits.append(f"{k}={ev[k]}")
                        if summary_bits:
                            f.write(f"    {'; '.join(summary_bits)}\n")
                        else:
                            f.write(f"    {json.dumps(ev, default=str)[:500]}\n")
                    else:
                        f.write(f"    {ev}\n")
                f.write("\n" + "-" * 80 + "\n\n")
    print(f"[+] Combined text (grouped): {txt_path}")

    # Combined CSVs: stable Dradis Issue ID and source-backed evidence.
    import csv as _csv
    def _redact(text):
        return re.sub(r"(?im)^(\s*set\s+(?:passwd|password|passwd-enc|secret|psksecret|private-key|auth-pwd|priv-pwd)\b)\s+.*$",r"\1 [REDACTED]",text)
    def _safe_json(value):
        def clean(obj):
            if isinstance(obj,dict):
                return {k:('[REDACTED]' if re.search(r'(?i)passwd|password|secret|private.key|psksecret',k) else clean(v)) for k,v in obj.items() if k!='source_file'}
            if isinstance(obj,list):return [clean(v) for v in obj]
            if isinstance(obj,str):return _redact(obj)
            return obj
        return json.dumps(clean(value),indent=2,default=str,ensure_ascii=False)
    _cache={}
    def _source_evidence(d):
        source=d.get('source_file','')
        if not source or not Path(source).is_file():return ''
        if source not in _cache:
            _cache[source]=Path(source).read_text(encoding='utf-8-sig',errors='replace').splitlines()
        lines=_cache[source]
        ev=d.get('evidence',{})
        exact=[];settings=set();policies=set()
        def walk(obj):
            if isinstance(obj,dict):
                if isinstance(obj.get('line'),int) and isinstance(obj.get('configuration'),str):
                    n=obj['line'];text=obj['configuration'].strip()
                    if 1<=n<=len(lines) and lines[n-1].strip()==text:exact.append((n,text))
                for k,v in obj.items():
                    if k in ('policy_id','policy') and isinstance(v,(int,str)):policies.add(str(v))
                    if k in ('policy_ids','explicitly_disabled') and isinstance(v,list):policies.update(str(x) for x in v)
                    if '-' in k and isinstance(v,(int,str)) and not re.search(r'(?i)password|passwd|secret',k):
                        settings.add((k,str(v).strip('"')))
                    walk(v)
            elif isinstance(obj,list):
                for x in obj:walk(x)
        walk(ev)
        for n,line in enumerate(lines,1):
            t=line.strip()
            if t.startswith('set '):
                for key,value in settings:
                    if t.startswith('set '+key+' ') and t[len('set '+key+' '):].strip('"')==value:
                        exact.append((n,t));break
        if policies:
            active=False;policy=None
            for n,line in enumerate(lines,1):
                t=line.strip()
                if t=='config firewall policy':active=True;policy=None;continue
                if active and t=='end':active=False;policy=None;continue
                if active and t.startswith('edit '):policy=t[5:].strip('"')
                if active and policy in policies and (t.startswith('edit ') or t.startswith('set ')):
                    exact.append((n,t))
        exact=list(dict.fromkeys(exact))[:100]
        return '\n'.join('{} | Line {}: {}'.format(d.get('hostname','unknown'),n,_redact(t)) for n,t in exact)
    for d in enriched:
        d['_csv_evidence']=_source_evidence(d) or _safe_json(d.get('evidence',{}))
    fields=['ID','check_id','severity','category','title','affected_hosts','host_count','description','remediation','cis_reference','evidence']
    with open(output_dir/'combined_findings.csv','w',newline='',encoding='utf-8') as stream:
        writer=_csv.DictWriter(stream,fieldnames=fields);writer.writeheader()
        for g in groups.values():
            instances=[d for d in enriched if d['check_id']==g['check_id']]
            writer.writerow({'ID':g['check_id'],'check_id':g['check_id'],
                'severity':g['severity'],'category':g['category'],'title':g['title'],
                'affected_hosts':'; '.join(g['affected_hosts']),
                'host_count':len(g['affected_hosts']),'description':g['description'],
                'remediation':g['remediation'],'cis_reference':g.get('cis_reference',''),
                'evidence':'\n\n'.join(d['_csv_evidence'] for d in instances)})
    print('[+] Combined CSV (grouped):',output_dir/'combined_findings.csv')
    detail_fields=['ID','hostname','source_file','check_id','severity','category','title','description','remediation','cis_reference','evidence']
    with open(output_dir/'combined_findings_detail.csv','w',newline='',encoding='utf-8') as stream:
        writer=_csv.DictWriter(stream,fieldnames=detail_fields);writer.writeheader()
        for d in enriched:
            writer.writerow({k:(d['check_id'] if k=='ID' else d['_csv_evidence'] if k=='evidence' else d.get(k,'')) for k in detail_fields})
    print('[+] Combined detail CSV:',output_dir/'combined_findings_detail.csv')
    generate_html_report(findings_with_meta, {}, output_dir / "combined_audit.html", combined=True)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="FortiGate .conf security audit (supports multiple configs)"
    )
    parser.add_argument(
        "configs",
        nargs="+",
        help="One or more FortiGate .conf files (or directories containing .conf files)",
    )
    parser.add_argument(
        "--output-dir",
        default="audit_output",
        help="Base directory for reports (a subdirectory is created per config)",
    )
    args = parser.parse_args()

    # Expand any directories into .conf files
    conf_files = []
    for item in args.configs:
        p = Path(item)
        if p.is_dir():
            conf_files.extend(sorted(p.glob("*.conf")))
            conf_files.extend(sorted(p.glob("*.CONF")))
        elif p.is_file():
            conf_files.append(p)
        else:
            print(f"Warning: {p} not found, skipping", file=sys.stderr)

    if not conf_files:
        print("Error: No .conf files found", file=sys.stderr)
        sys.exit(1)

    base_out = Path(args.output_dir)
    base_out.mkdir(parents=True, exist_ok=True)

    all_summaries = []
    all_findings_with_meta: List[Tuple[Finding, dict]] = []

    for conf_path in conf_files:
        print(f"\n[*] Processing {conf_path}...")
        try:
            fgt_parser = FortiGateParser()
            config = fgt_parser.parse(conf_path)

            auditor = FortiGateAuditor(config, str(conf_path))
            findings = auditor.run()

            # Per-file output directory to keep findings isolated
            safe_name = conf_path.stem.replace(" ", "_")
            file_out = base_out / safe_name
            print(f"[*] Found {len(findings)} findings")
            generate_reports(findings, auditor.meta, file_out)

            # Collect for combined report
            for finding in findings:
                all_findings_with_meta.append((finding, auditor.meta))

            all_summaries.append({
                "file": str(conf_path),
                "hostname": auditor.meta.get("hostname"),
                "findings": len(findings),
                "output_dir": str(file_out),
            })
        except Exception as e:
            print(f"Error processing {conf_path}: {e}", file=sys.stderr)
            all_summaries.append({
                "file": str(conf_path),
                "error": str(e),
            })

    # Write overall summary
    summary_path = base_out / "summary.json"
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump({
            "audit_time": datetime.utcnow().isoformat() + "Z",
            "files_processed": len(conf_files),
            "results": all_summaries,
        }, f, indent=2)
    print(f"\n[+] Overall summary: {summary_path}")

    # Combined reports (single view across all devices)
    if all_findings_with_meta:
        generate_combined_reports(all_findings_with_meta, base_out)

    print("[+] Audit complete. Individual reports per device + combined reports generated.")


if __name__ == "__main__":
    main()
