"""
Safe Domain Lists for B6 / B7
================================

ARCHITECTURE NOTE — why this file exists alongside brand_database.py and
email_service_database.py:

    brand_database.py         — WHO brands are (identity, impersonation detection)
    email_service_database.py — HOW email is sent (ESPs, CDNs, tracking, disposables)
    safe_domains.py (this)    — WHAT else is safe for B6/B7 context checks

The domains here are neither brands nor email infrastructure. They are legitimate
platforms (open-source hosting, universities, publishers, SaaS tools) whose
subdomains occasionally trigger false positives in:
    B6 — suspicious auth: CTA domain mismatch check
    B7 — link text obfuscation: safe-domain skip

WHAT DOES NOT BELONG HERE:
  - ESP/CDN domains: already in email_service_database.INFRASTRUCTURE_SERVICES
    (sendgrid.net, mailgun.org, cloudflare.net, etc. are NOT listed here)
  - Brand legitimate domains: already in brand_database.legitimate_domains
    (apple.com, microsoft.com, paypal.com etc. are NOT listed here)
  - B10 suppression: B10 v2.4 uses exact-name matching with a base-domain gate
    derived from brand_database directly — no suppression list needed

INCLUSION RULE — add only when ALL are true:
  1. A specific false positive was observed in testing
  2. The operator controls ALL subdomains (not user-generated like dyndns.org)
  3. Domain is not already in brand_database.py or email_service_database.py

Format: bare registrable domain, no protocol, no trailing dot.
"""

from __future__ import annotations


_PLATFORM_SAFE_DOMAINS: frozenset[str] = frozenset([

    # ---- Developer / Open Source hosting ----
    "sourceforge.net",   # xbox-linux.sourceforge.net → matched "microsoft"
    "sf.net",            # sourceforge shortlink
    "mozdev.org",        # enigmail.mozdev.org → matched "google"
    "python.org",        # mail.python.org → matched "google"
    "github.com",
    "gitlab.com",
    "bitbucket.org",

    # ---- Education / Academic ----
    "umich.edu",         # www.citi.umich.edu → matched "citibank"
    "mit.edu",
    "stanford.edu",
    "harvard.edu",
    "upenn.edu",
    "wharton.upenn.edu",
    "coursera.org",      # link.coursera.org → matched "linkedin"
    "edx.org",

    # ---- Content / Publishing ----
    "wordpress.com",
    "blogspot.com",
    "medium.com",
    "substack.com",
    "lockergnome.com",   # windowsdaily.lockergnome.com → matched "microsoft"

    # ---- Legitimate SaaS ----
    "4team.biz",         # outlook.4team.biz → Outlook add-in vendor
    "tesla.com",         # link.tesla.com → Tesla marketing email
    "typeform.com",      # email.typeform.com → survey notifications
    "jobstreet.com",     # SEEK Group job platform
    "singaporeair.com",  # airline notifications
    "spamcon.org",       # anti-spam organisation

    # ---- ESP tracking not yet in email_service_database ----
    # sendgrid.net, mailgun.org, constantcontact.com already there — not repeated
    "klaviyo.com",
    "hubspotemail.net",
    "exacttarget.com",   # Salesforce Marketing Cloud legacy
    "salesforceiq.com",
    "mailchimpsites.com",

    # ---- Video conferencing ----
    # NUS cloud-share emails have suspicious DKIM/SPF (re-signing gateway)
    # but CTA links go to legitimate Zoom/Google Meet — must not count as mismatch
    "zoom.us",
    "zoom.com",
    "zoomgov.com",

    # ---- Job portals ----
    # jobsdb.com encodes tracking in link text with zero-width chars → B7 FP
    "jobsdb.com",
    "jobsdb.com.hk",

    # ---- Academic email domains ----
    # nus.edu.sg uses zero-width char tracking in unsubscribe links → B7 FP
    "nus.edu.sg",
    "ntu.edu.sg",
])


def get_b6_b7_safe_domains() -> frozenset[str]:
    """
    Complete safe-domain set for B6 and B7, merging three sources:
      1. _PLATFORM_SAFE_DOMAINS (this file)
      2. Brand legitimate_domains from brand_database.py
      3. ESP/CDN infrastructure from email_service_database.py

    Single source of truth for "is this CTA domain safe enough to not
    count as a suspicious mismatch signal in B6/B7?"
    """
    result: set[str] = set(_PLATFORM_SAFE_DOMAINS)

    # Brand legitimate domains
    try:
        from brand_database import BrandDatabase
        for brand_data in BrandDatabase.BRANDS.values():
            if brand_data.get("is_major_brand"):
                for domain in brand_data.get("legitimate_domains", []):
                    parts = domain.lower().strip().split(".")
                    if len(parts) >= 2:
                        result.add(".".join(parts[-2:]))
    except ImportError:
        pass

    # Email service infrastructure (CDN + transactional ESPs)
    try:
        from email_service_database import EmailServiceDatabase
        for svc in EmailServiceDatabase.INFRASTRUCTURE_SERVICES.values():
            for domain in svc.get("infrastructure", []):
                parts = domain.lower().strip().split(".")
                if len(parts) >= 2:
                    result.add(".".join(parts[-2:]))
        for svc_data in EmailServiceDatabase.TRANSACTIONAL_ESP.values():
            for domain in svc_data.get("infrastructure", []):
                parts = domain.lower().strip().split(".")
                if len(parts) >= 2:
                    result.add(".".join(parts[-2:]))
    except ImportError:
        pass

    return frozenset(result)


# Backward compatibility — B10 v2.4 no longer calls this
def get_b10_safe_domains() -> frozenset[str]:
    return get_b6_b7_safe_domains()
