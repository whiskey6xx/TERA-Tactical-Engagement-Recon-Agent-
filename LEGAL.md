# Legal, authorization and safe use

TERA-NOVA is a penetration-testing and network-operations tool. It is
**strictly for lawful, authorized testing**. Using it against a system you do
not own, or do not have explicit written permission to test, may be a crime in
your jurisdiction and is contrary to this project.

## Before you run it

You must have:

1. **Ownership or written authorization** for every address, host and service
   in scope.
2. A declared **scope** (`/scope`) and the explicit **authorization switch**
   (`/authorize on`) for intrusive actions.
3. Agreement on **rules of engagement**: testing window, allowed techniques,
   excluded hosts, data handling, emergency contact and stop conditions.
4. A plan for **data** you may see. Stop and report; do not exfiltrate, retain
   or publish personal or customer data.
5. Awareness of **availability risk**. Credential attempts can lock out an
   administrator. Scans can reboot or crash fragile appliances. Some of the
   techniques in the knowledge base can disrupt production.

## What the project will not do

TERA-NOVA does not implement, and contributions will be rejected for:

- internet-wide scanning or mass exploitation;
- persistence, backdoors, rootkits, anti-forensics or evasion;
- destructive actions (wiping, formatting, factory resets, power control);
- DNS/BGP hijacking or traffic disruption;
- credential spraying without an explicit per-host budget and authorization;
- exfiltration of data beyond the minimum needed to prove a finding;
- anything designed to target people rather than systems.

The code enforces a scope guard, a command policy, per-host credential budgets,
approval gates and an evidence requirement. These are safety rails, not a
substitute for your own authorization.

## Jurisdiction

Laws differ. In the United States, the Computer Fraud and Abuse Act and state
laws apply. In the EU/UK, the Computer Misuse Act and GDPR apply. Many
jurisdictions criminalize unauthorized access even when no damage occurs.
Some countries restrict encryption, exploit tooling or security research.
You are responsible for knowing and following the law where you operate.

## Responsible disclosure

If you find a vulnerability in a third-party product while using TERA-NOVA,
follow the vendor's disclosure policy and the law. Do not publish exploit
details before a fix and coordinated disclosure.

## No warranty

The software is provided under the MIT License, **without warranty of any
kind**. The authors are not liable for damage, data loss, legal consequences or
service disruption caused by use or misuse.

## Export and sanctions

You are responsible for complying with export-control and sanctions laws in
your jurisdiction. Do not use the project in violation of those laws.

## Reporting a safety issue

Open a private security advisory or contact the maintainer through the
repository. Do not include live credentials, customer data or target addresses
in a public issue.
