# Security Audit & Password Policy Analyzer

The Security Audit reviews **password rules**, not passwords. A password policy is a few numbers and Yes/No answers (minimum
length, how many failed sign-ins lock an account, ...). CyberGuard never asks for, reads, shows, logs or stores a password:
the page has no text box at all, only number boxes and Yes/No choices, and a test fails if one is ever added.

It has two sources:

1. **The password policy of this computer.** Read with one fixed, read-only Windows command, `net accounts`, which only
   *displays* the policy. It works from a normal (non-administrator) account. CyberGuard changes nothing.
2. **A policy you describe.** You type numbers and choose Yes / No / Not known for a policy you are reviewing (your own, or an
   organization's). Nothing is read from Windows for this. It also covers rules Windows does not keep in the local policy:
   multi-factor authentication, breached-password screening and the longest password allowed.

Below the results, the page shows what your **latest Security Configuration check** found (read from the database, not
checked again), so a review can see both in one place.

## How the Windows policy is read

`net accounts` prints nine labelled lines in a fixed order. Windows translates the labels, so CyberGuard goes by the **position**
of each line and reads only the number after the last colon. A word instead of a number ("Never", "Unlimited", "None", or its
translation) means *no limit / not set* in that position. If the output has fewer than eight lines, a value is not a number
where one is required, or a number is outside a sane range, the policy is shown as **Unavailable** and nothing is guessed.
Windows displays the policy of this computer; a policy set by an organization or a domain can differ.

**Password complexity is not shown** by `net accounts`. It is listed as Unavailable for this computer, with the place to look
(Local Security Policy, `secpol.msc` > Account Policies > Password Policy). CyberGuard does not export or read security
policy files to get it.

## The baseline (CyberGuard's own, informed by NIST SP 800-63B-4)

The rules are fixed in `cyberguard/analyzers/password_policy.py`. They follow the direction of NIST SP 800-63B-4 (2025):
**length matters more than composition**, passwords need not be changed on a schedule, long passwords and passphrases must be
accepted, and common or breached passwords should be blocked. The baseline is a guide for a review. **It is not a compliance
test**, and an organization's own rules or regulations may ask for something different.

| Check | Result | Severity |
|---|---|---|
| Minimum password length | < 8: Fail. 8 to 14: Warning (Pass if you say multi-factor authentication is used). 15 or more: Pass | High / Medium |
| Password complexity rule | Shown for information, never scored (NIST advises against composition rules). Unavailable for this computer | Info |
| Maximum password age | Never expires: Pass (with a note). Under 30 days: Warning (frequent forced changes lead to predictable passwords). Otherwise Pass | Low |
| Password history | Fewer than 5 remembered while passwords expire on a schedule: Warning. Not applicable if passwords never expire | Low |
| Minimum password age | 0 together with a history and scheduled changes: Warning (history can be cycled). Otherwise Pass / Not applicable | Low |
| Account lockout threshold | Never lock, or more than 100: Fail. 1 to 2 or 11 to 100: Warning. 3 to 10: Pass | Medium / Low |
| Account lockout duration | Under 15 minutes: Warning. 0 (until an administrator unlocks) and 15 or more: Pass. Not applicable when accounts never lock | Low |
| Longest password allowed (entered policy) | Under 64 characters: Warning (blocks passphrases). 0 (no limit) or 64 or more: Pass | Low |
| Multi-factor authentication (entered policy) | No: Warning. Yes: Pass | Medium |
| Common and breached password screening (entered policy) | No: Warning. Yes: Pass | Medium |

Only Fail and Warning results of Low severity or higher become **findings**. Each finding carries a severity, evidence,
a recommendation, a **confidence** and the **limitations** of the check, like every other module.

## Honest statuses

* A value that is not known (not entered, or not reported by Windows) is **Unavailable**. It is never counted as good or bad.
* If Windows refuses to show the policy, the result is **Permission required**; if it cannot be read in time or the answer is
  not understood, **Unavailable**. Either way the run is stored as **Partial** with that status and no findings.
* "Not applicable" means the setting has no effect in this policy (for example, a lockout duration when accounts never lock).

## What is stored

Each audit is one assessment (`assessment_type = "Security Audit"`, target "This computer" or "Entered policy") with its
checks in `audit_results` and its findings in `findings`. Only the check results (policy numbers and wording from the rules)
are stored. There is no schema change. **Clear assessment history** removes audits; the activity log keeps the
`audit_started` / `audit_completed` / `audit_cancelled` / `audit_failed` entries.

## Limits

* The Windows policy is read once per run (about a second). **Cancel** is available but the read is usually finished first.
* A value you enter is checked against sane ranges (for example, minimum length 0 to 128) and refused otherwise.
* CyberGuard cannot verify what you say about multi-factor authentication or breached-password screening, and it cannot test a real
  sign-in form. It does not test password strength of any real password, and has no such feature.
