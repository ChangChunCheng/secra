# SECRA

SECRA is an enterprise vulnerability intelligence platform that aggregates regional, vendor, and user-submitted security advisories, matches them against team asset inventories, alerts teams proactively, and exposes structured intelligence to LLM Agents.

## Core Intelligence

**Vulnerability**:
A canonical security flaw identified by a standard identifier (primarily a CVE ID) that consolidates scoring, exploitation status, affected product ranges, and internal **Triage Status** across all linked **Advisories**.
_Avoid_: CVE record, bug, issue

**Advisory**:
An individual security notice published by a single **Source** (a national CERT, a security vendor, a user, or an **Agent**) carrying its own identifier, region, content, and metadata; an **Advisory** may reference zero, one, or many **Vulnerabilities**.
_Avoid_: Bulletin, report, alert, feed item

**Pre-CVE Advisory**:
An **Advisory** describing an emerging or zero-day threat that has not yet been assigned a CVE ID, which links to a **Vulnerability** automatically once a CVE ID is published.
_Avoid_: Unnumbered CVE, orphan advisory, draft CVE

**Dossier**:
The consolidated, cross-source view of a single **Vulnerability**, presenting its **Canonical Score**, per-**Source** score comparisons, publication timeline across regions and vendors, exploitation signals, affected ranges, and internal **Triage Notes**.
_Avoid_: Detail page, summary card, full report

**Canonical Score**:
The headline severity and CVSS value assigned to a **Vulnerability** by applying the configured **Source** priority hierarchy across all linked **Advisories**.
_Avoid_: Final score, master severity, base CVSS

**Exploitation Signal**:
Evidence that a **Vulnerability** is actively exploited in the wild, such as inclusion in CISA KEV or an EPSS score.
_Avoid_: Threat tag, urgency flag

## Ingestion & Trust

**Source**:
An external or internal origin of **Advisories** (such as NVD, CISA, ENISA EUVD, JVN, TWCERT/CC, Cisco, Fortinet, F5, or human/agent submissions).
_Avoid_: Provider, vendor feed, channel

**Collector**:
An automated ingestion worker that fetches, normalizes, and deduplicates **Advisories** from one **Source** or standard feed protocol (such as CSAF 2.0 or RSS).
_Avoid_: Importer, scraper, crawler, syncer

**Trust Tier**:
The publication authority granted to a **Source**, user, or **Agent**, determining whether a submitted **Advisory** publishes immediately or enters the **Review Queue**.
_Avoid_: Permission level, verification status

**Review Queue**:
The holding list of user- or **Agent**-submitted **Advisories** in `pending_review` state awaiting Analyst or Admin approval before publication and alerting.
_Avoid_: Draft inbox, moderation queue, staging list

## Teams, Assets & Alerting

**Team**:
An organizational unit within a single self-hosted SECRA organization that owns its own **Assets**, **Alert Rules**, and **Notification Channels** while sharing the organization-wide intelligence corpus.
_Avoid_: Tenant, workspace, group, department

**Asset**:
A software, firmware, hardware, or library entry registered in a **Team**'s inventory—optionally carrying a version, CPE, or PURL—used to evaluate **Exposure**.
_Avoid_: Subscription target, dependency, component

**Exposure**:
A matched link between a **Team**'s **Asset** and a **Vulnerability** or **Advisory**, tagged with a **Match Confidence** indicating whether the version range is confirmed affected or potentially affected.
_Avoid_: Hit, vulnerability match, finding

**Match Confidence**:
The certainty level of an **Exposure** (`confirmed_affected` when version ranges decisively overlap; `potential` when either the **Asset** or **Advisory** lacks version range data).
_Avoid_: Accuracy, certainty score

**Triage Status**:
A **Team**'s lightweight handling state for a **Vulnerability** or **Exposure** (`new`, `investigating`, `mitigated`, `ignored`), accompanied by optional **Triage Notes**.
_Avoid_: Ticket status, workflow state, remediation state

**Triage Note**:
A human- or **Agent**-authored assessment comment recorded against a **Vulnerability** or **Exposure**.
_Avoid_: Comment, annotation, log

**Alert Rule**:
A **Team**-owned policy defining which **Exposures**, **Vulnerabilities**, or **Advisories** trigger proactive delivery to one or more **Notification Channels**, either immediately or as a scheduled digest.
_Avoid_: Subscription, filter, trigger

**Notification Channel**:
A configured outbound destination (Email, Slack, Microsoft Teams, Discord, or Webhook) that receives alerts produced by **Alert Rules**.
_Avoid_: Target, integration, webhook

## Agent Access

**Agent**:
An external LLM-driven client or automation connecting to SECRA via MCP, gRPC, or REST using a **Scoped API Token** to query intelligence, submit **Advisories**, or record **Triage Notes**.
_Avoid_: Bot, AI assistant, client

**Scoped API Token**:
An expirable credential bound to explicit read, ingestion, or administrative permissions that authenticates an **Agent** or external system with full audit attribution.
_Avoid_: API key, secret, service account
