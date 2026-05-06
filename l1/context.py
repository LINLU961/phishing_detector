"""
Email Context
=============

Parse the raw .eml file ONCE and store all extracted state in this
dataclass. Every rule module receives an EmailContext — no module
opens the file independently.

This eliminates the redundant re-parsing that existed in the original
scripts (email_feature_extractor, email_header_extractor_unified, and
email_domain_extractor each opened the same file separately).
"""


from __future__ import annotations
import _paths  # noqa: F401 — sets up sys.path for shared data/ imports

import email
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy
from email.header import decode_header
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime
from pathlib import Path
from typing import Dict, List, Optional
from urllib.parse import urlparse

from bs4 import BeautifulSoup


# ---------------------------------------------------------------------------
# Sub-structures
# ---------------------------------------------------------------------------

@dataclass
class AuthStatus:
    spf: str    = "none"   # pass | fail | softfail | neutral | none
    dkim: str   = "none"   # pass | fail | permerror | temperror | none
    dmarc: str  = "none"   # pass | fail | none
    dkim_domain: Optional[str] = None


@dataclass
class CTALink:
    url: str
    domain: str
    link_text: str
    is_visible: bool
    visibility_type: str        # text | image-link | image-map | etc.
    is_ip_based: bool = False
    is_shortened: bool = False
    link_text_obfuscated: bool = False


@dataclass
class EmailContext:
    """
    Single parsed representation of one email, shared by all rule modules.
    Build with EmailContext.from_path(path) or EmailContext.from_bytes(raw).
    """

    # ---- Raw bytes (kept for header-wire extractor if needed) ----
    raw_bytes: bytes = field(repr=False)

    # ---- From header ----
    from_raw: str = ""              # Full raw From header value
    display_name: str = ""          # Decoded display name
    from_email: str = ""            # local@domain
    from_domain: str = ""           # domain only (lowercase)

    # ---- Subject ----
    subject_raw: str = ""           # Raw (possibly encoded) Subject header
    subject_decoded: str = ""       # Decoded subject

    # ---- Authentication ----
    auth: AuthStatus = field(default_factory=AuthStatus)

    # ---- Received path ----
    received_headers: List[str] = field(default_factory=list)
    received_domains: List[str] = field(default_factory=list)

    # ---- Envelope headers ----
    return_path: str = ""
    message_id: str = ""
    date_header: str = ""
    date_parsed: Optional[datetime] = None

    # ---- Body ----
    body_text: str = ""         # Visible plain text (HTML cleaned)
    body_html: str = ""         # Raw HTML
    body_html_cleaned: str = "" # HTML with hidden elements removed

    # ---- MIME ----
    mime_part_count: int = 0
    html_part_count: int = 0
    text_part_count: int = 0
    has_multipart_related: bool = False
    has_cid_references: bool = False

    # ---- CTA links (visible clickable URLs) ----
    cta_links: List[CTALink] = field(default_factory=list)

    # ---- Images ----
    inline_image_count: int = 0
    images_on_free_host: int = 0

    # ---- Flags set during parsing ----
    is_pre_modern_auth: bool = False   # Date < PRE_MODERN_AUTH_YEAR or missing
    has_public_ip_cta: bool = False     # Any email with a public (non-private) IP CTA → engine decides handling


    # ---- Parsing errors (non-fatal) ----
    parse_warnings: List[str] = field(default_factory=list)

    # ------------------------------------------------------------------
    # Factory methods
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Lazy brand scan cache — computed on first access, not during parsing.
    # Avoids running find_brand_in_text() for every email unconditionally.
    # ------------------------------------------------------------------

    @property
    def brands_in_display_name(self) -> List[str]:
        """Brand names found in display name (lazy, cached after first call)."""
        if not hasattr(self, '_brands_dn_cache'):
            try:
                from utils.domain_utils import find_brand_in_text
                object.__setattr__(self, '_brands_dn_cache',
                                   find_brand_in_text(self.display_name))
            except Exception:
                object.__setattr__(self, '_brands_dn_cache', [])
        return self._brands_dn_cache

    @property
    def brands_in_subject(self) -> List[str]:
        """Brand names found in subject (lazy, cached after first call)."""
        if not hasattr(self, '_brands_subj_cache'):
            try:
                from utils.domain_utils import find_brand_in_text
                object.__setattr__(self, '_brands_subj_cache',
                                   find_brand_in_text(self.subject_decoded))
            except Exception:
                object.__setattr__(self, '_brands_subj_cache', [])
        return self._brands_subj_cache

    @property
    def brands_in_body_prefix(self) -> List[str]:
        """Brand names in first 500 chars of body (lazy, cached after first call)."""
        if not hasattr(self, '_brands_body_cache'):
            try:
                from utils.domain_utils import find_brand_in_text
                object.__setattr__(self, '_brands_body_cache',
                                   find_brand_in_text(self.body_text[:500]))
            except Exception:
                object.__setattr__(self, '_brands_body_cache', [])
        return self._brands_body_cache

    @classmethod
    def from_path(cls, eml_path: str | Path) -> "EmailContext":
        path = Path(eml_path)
        raw = path.read_bytes()
        return cls.from_bytes(raw)

    @classmethod
    def from_bytes(cls, raw: bytes) -> "EmailContext":
        ctx = cls(raw_bytes=raw)
        try:
            msg = BytesParser(policy=policy.default).parsebytes(raw)
            ctx._parse_message(msg)
        except Exception as e:
            ctx.parse_warnings.append(f"Top-level parse error: {e}")
        return ctx

    # ------------------------------------------------------------------
    # Internal parsing — called once from factory methods
    # ------------------------------------------------------------------

    def _parse_message(self, msg: email.message.Message) -> None:
        self._parse_from(msg)
        self._parse_subject(msg)
        self._parse_auth(msg)
        self._parse_received(msg)
        self._parse_envelope(msg)
        self._parse_date(msg)
        self._parse_body(msg)
        # _parse_cta_links is skipped for HTML emails — _parse_body calls
        # _parse_cta_links_with_soup() directly using the already-parsed soup.
        # Only called here for plain-text emails where _parse_body set no soup.
        if not self.body_html:
            self._parse_cta_links()

    # ---- From header ----

    def _parse_from(self, msg: email.message.Message) -> None:
        from_raw = msg.get("From", "")
        self.from_raw = from_raw
        display_name, addr = parseaddr(from_raw)

        # Fallback: standard parseaddr fails on malformed From headers like
        # 'Microsoft account team ,_<fpbgi@pgn3e4ic7q.com>'
        # (comma/special chars before angle bracket confuse the parser).
        # Use regex to extract the bracketed email address directly.
        if not addr and "<" in from_raw and ">" in from_raw:
            m = re.search(r"<([^>]+@[^>]+)>", from_raw)
            if m:
                addr = m.group(1).strip()
                # Everything before the < is the display name
                dn_raw = re.sub(r'[,_\s"\']+$', "", from_raw[:from_raw.rfind("<")].strip()).lstrip('"\'')  # strip leading/trailing quotes
                display_name = dn_raw

        self.from_email = addr.lower().strip()
        if "@" in self.from_email:
            self.from_domain = self.from_email.split("@", 1)[1].strip()
        self.display_name = self._decode_header_value(display_name or "")

    # ---- Subject ----

    def _parse_subject(self, msg: email.message.Message) -> None:
        raw = msg.get("Subject", "")
        self.subject_raw = raw
        self.subject_decoded = self._decode_header_value(raw)

    # ---- Authentication ----

    def _parse_auth(self, msg: email.message.Message) -> None:
        auth_header = msg.get("Authentication-Results", "").lower()
        if not auth_header:
            return
        self.auth.spf = self._extract_auth_result(auth_header, "spf")
        self.auth.dkim = self._extract_auth_result(auth_header, "dkim")
        self.auth.dmarc = self._extract_auth_result(auth_header, "dmarc")
        # Extract DKIM signing domain (header.d=)
        m = re.search(r"header\.d=([^\s;]+)", auth_header)
        if m:
            self.auth.dkim_domain = m.group(1).strip()

        # Microsoft compauth=fail overrides individual pass results.
        # compauth aggregates SPF+DKIM+DMARC alignment. If it fails,
        # the email failed Microsoft's composite authentication check
        # regardless of individual SPF/DKIM results.
        if "compauth=fail" in auth_header:
            # Treat as explicit auth failure — strongest signal
            self.auth.spf = "fail"
            self.auth.dkim = "fail"
            self.auth.dmarc = "fail"

        # 'bestguesspass' is Microsoft's non-standard DMARC fallback —
        # not a real DMARC pass. Treat as 'none' to avoid false confidence.
        if self.auth.dmarc == "bestguesspass":
            self.auth.dmarc = "none"

    @staticmethod
    def _extract_auth_result(auth_header: str, protocol: str) -> str:
        m = re.search(rf"{protocol}=(\w+)", auth_header)
        return m.group(1).lower() if m else "none"

    # ---- Received path ----

    def _parse_received(self, msg: email.message.Message) -> None:
        headers = msg.get_all("Received") or []
        self.received_headers = headers
        domains: List[str] = []
        for h in headers:
            m = re.search(r"from\s+([a-zA-Z0-9.\-]+)", h, re.IGNORECASE)
            if m:
                d = m.group(1).lower()
                if "." in d and not d.startswith("["):
                    domains.append(d)
        self.received_domains = domains

    # ---- Envelope ----

    def _parse_envelope(self, msg: email.message.Message) -> None:
        self.return_path = msg.get("Return-Path", "")
        self.message_id = msg.get("Message-ID", "")

    # ---- Date ----

    def _parse_date(self, msg: email.message.Message) -> None:
        from config import PRE_MODERN_AUTH_YEAR, TREAT_MISSING_DATE_AS_PRE_MODERN
        date_str = msg.get("Date", "")
        self.date_header = date_str
        if not date_str:
            self.is_pre_modern_auth = TREAT_MISSING_DATE_AS_PRE_MODERN
            if TREAT_MISSING_DATE_AS_PRE_MODERN:
                self.parse_warnings.append("Date header absent — treating as pre-modern")
            return
        try:
            dt = parsedate_to_datetime(date_str)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            self.date_parsed = dt
            self.is_pre_modern_auth = dt.year < PRE_MODERN_AUTH_YEAR
        except Exception:
            self.parse_warnings.append(f"Could not parse Date header: {date_str!r}")
            self.is_pre_modern_auth = TREAT_MISSING_DATE_AS_PRE_MODERN

    # ---- Body ----

    def _parse_body(self, msg: email.message.Message) -> None:
        html_parts: List[str] = []
        text_parts: List[str] = []
        part_count = 0

        for part in msg.walk():
            part_count += 1
            ct = part.get_content_type().lower()
            disposition = str(part.get("Content-Disposition", "")).lower()

            if "attachment" in disposition:
                continue

            if ct == "text/html":
                self.html_part_count += 1
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    html_parts.append(payload.decode(charset, errors="ignore"))

            elif ct == "text/plain":
                self.text_part_count += 1
                payload = part.get_payload(decode=True)
                if payload:
                    charset = part.get_content_charset() or "utf-8"
                    text_parts.append(payload.decode(charset, errors="ignore"))

            elif ct == "multipart/related":
                self.has_multipart_related = True

        self.mime_part_count = part_count
        self.body_html = "\n".join(html_parts)

        # Parse HTML ONCE and reuse the soup object across all sub-methods.
        # Profiling showed BeautifulSoup was being instantiated 4× per email
        # (_clean_html, _html_to_text, _parse_images, _parse_cta_links),
        # each taking ~4ms. Parsing once and sharing the object restores speed.
        if self.body_html:
            try:
                # Cap HTML at 20KB for BS4 parsing — phishing signals are always
                # in the first portion of the email. Full HTML can be 500KB+
                # which takes 500ms+ to parse; 20KB takes ~4ms.
                _HTML_CAP = 20_480  # 20KB
                _html_to_parse = (self.body_html[:_HTML_CAP]
                                  if len(self.body_html) > _HTML_CAP
                                  else self.body_html)

                # ONE soup parse for the entire pipeline.
                # All downstream methods receive the soup object — no str(soup)
                # conversions that would force a re-parse.
                _soup = BeautifulSoup(_html_to_parse, "html.parser")

                # Remove hidden elements in-place on the soup object
                self._remove_hidden_elements(_soup)

                # Extract text and store cleaned HTML (string only needed for storage)
                self.body_text = _soup.get_text(separator=" ", strip=True)
                self.body_text = re.sub(r"\s+", " ", self.body_text)

                # body_html_cleaned stored as string for downstream consumers
                # but _parse_cta_links will use the soup object directly
                self.body_html_cleaned = str(_soup)

                self.has_cid_references = "cid:" in self.body_html.lower()
                self._parse_images_with_soup(_soup)

                # Pass soup directly to CTA parser — avoids a 4th BS4 instantiation
                self._parse_cta_links_with_soup(_soup)

                # Full HTML scan should collect hrefs even beyond 20KB, while the expensive text/image parsing can stay capped
                if len(self.body_html) > _HTML_CAP:
                    self._extract_cta_links_full_html()

                return  # skip the normal _parse_cta_links call below
            except Exception as e:
                self.parse_warnings.append(f"HTML parse error: {e}")
                self.body_text = ""
        elif text_parts:
            self.body_text = "\n".join(text_parts)

    def _remove_hidden_elements(self, soup) -> None:
        """Remove hidden elements from soup IN-PLACE. No string conversion."""
        try:
            hidden_patterns = [
                r"\bdisplay\s*:\s*none\b",
                r"\bvisibility\s*:\s*hidden\b",
                r"\bopacity\s*:\s*0+(?:\.0+)?\b",
                r"(?<!-)height\s*:\s*0+(?:px)?\b",
                r"(?<!-)width\s*:\s*0+(?:px)?\b",
                r"font-size\s*:\s*0+(?:\.\d+)?\s*(?:px|pt|em|vw)?",
            ]
            for el in soup.find_all(True):
                style = el.get("style", "").lower()
                if any(re.search(p, style) for p in hidden_patterns):
                    el.decompose()
        except Exception as e:
            self.parse_warnings.append(f"HTML clean error: {e}")

    def _clean_html_with_soup(self, soup) -> str:
        """Backward-compatible wrapper — modifies soup in-place and returns string."""
        self._remove_hidden_elements(soup)
        return str(soup)

    @staticmethod
    def _html_to_text_from_soup(soup) -> str:
        try:
            if soup is None: return ""
            for tag in soup(["script", "style", "head"]):
                tag.decompose()
            return re.sub(r"\s+", " ", soup.get_text(separator=" ", strip=True))
        except Exception:
            return ""

    def _parse_images_with_soup(self, soup) -> None:
        """Count inline images and images on free hosting platforms."""
        try:
            if soup is None: return
            from brand_database import BrandDatabase
            count = 0
            free_count = 0
            for img in soup.find_all("img"):
                w = str(img.get("width", ""))
                h = str(img.get("height", ""))
                if w in ("0", "1") and h in ("0", "1"):
                    continue  # tracking pixel
                count += 1
                src = img.get("src", "")
                if src and not src.startswith("data:") and not src.startswith("cid:"):
                    domain = self._extract_domain(src)
                    if domain:
                        result = BrandDatabase.is_free_hosting(domain)
                        if result.get("is_free_hosting"):
                            free_count += 1
            self.inline_image_count = count
            self.images_on_free_host = free_count
        except Exception as e:
            self.parse_warnings.append(f"Image parse error: {e}")

    # ---- CTA links ----


    def _clean_html(self, html: str) -> str:
        """Backward-compatible wrapper."""
        try:
            soup = BeautifulSoup(html, "html.parser")
            return self._clean_html_with_soup(soup)
        except Exception:
            return html

    @staticmethod
    def _html_to_text(html: str) -> str:
        """Backward-compatible wrapper."""
        try:
            from bs4 import BeautifulSoup as _BS
            soup = _BS(html, "html.parser")
            return EmailContext._html_to_text_from_soup(soup)
        except Exception:
            return ""

    def _parse_images(self) -> None:
        """Backward-compatible wrapper."""
        try:
            soup = BeautifulSoup(self.body_html, "html.parser")
            self._parse_images_with_soup(soup)
        except Exception:
            pass

    def _parse_cta_links_with_soup(self, soup) -> None:
        """Extract CTA links using an already-parsed soup object (no re-parse)."""
        try:
            self._extract_cta_from_soup(soup)
        except Exception as e:
            self.parse_warnings.append(f"CTA link parse error (soup): {e}")

    def _parse_cta_links(self) -> None:
        """Extract all visible clickable URLs from the email body."""
        if not self.body_html:
            # Plain text email — extract raw URLs
            self._extract_plain_text_links()
            return

        try:
            soup = BeautifulSoup(self.body_html_cleaned or self.body_html, "html.parser")
            self._extract_cta_from_soup(soup)
        except Exception as e:
            self.parse_warnings.append(f"CTA link parse error: {e}")

    def _extract_cta_from_soup(self, soup) -> None:
        """Shared CTA extraction logic — called by both soup and string paths."""
        try:
            seen: set[str] = set()

            for a in soup.find_all("a", href=True):
                href = "".join(a.get("href", "").split())
                if not href or href.startswith("mailto:") or href in seen:
                    continue
                if not href.startswith(("http://", "https://")):
                    continue
                seen.add(href)

                domain = self._extract_domain(href)
                if not domain:
                    continue

                # Determine link text (text > alt > title)
                link_text = a.get_text(strip=True)
                img = a.find("img")
                if not link_text and img:
                    link_text = img.get("alt", "") or img.get("title", "")

                # Determine visibility
                is_visible, vis_type = self._is_link_visible(a)

                # Detect link text obfuscation (soft hyphens / zero-width)
                raw_text = a.get_text()
                has_obf = any(
                    c in raw_text
                    for c in ["\u200b", "\u200c", "\u200d", "\u00ad", "\ufeff"]
                )

                self.cta_links.append(CTALink(
                    url=href,
                    domain=domain,
                    link_text=link_text.strip(),
                    is_visible=is_visible,
                    visibility_type=vis_type,
                    is_ip_based=self._is_ip_url(href),
                    link_text_obfuscated=has_obf,
                ))
        except Exception as e:
            self.parse_warnings.append(f"CTA link parse error: {e}")

        # Flag emails with public IP CTAs (checked for all emails, age-independent)
        self._check_public_ip_cta()


    def _check_public_ip_cta(self) -> None:
        """Set has_public_ip_cta if any visible CTA uses a public IP address."""
        import ipaddress
        _PRIVATE = [
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("172.16.0.0/12"),
            ipaddress.ip_network("192.168.0.0/16"),
            ipaddress.ip_network("24.0.0.0/8"),   # Comcast residential
            ipaddress.ip_network("68.0.0.0/8"),   # AT&T residential
            ipaddress.ip_network("71.0.0.0/8"),   # AT&T residential
        ]
        for link in self.cta_links:
            if not link.is_visible or not link.is_ip_based:
                continue
            try:
                from urllib.parse import urlparse
                host = urlparse(link.url).hostname or ""
                host = host.strip("[]")
                addr = ipaddress.ip_address(host)
                if not any(addr in net for net in _PRIVATE):
                    self.has_public_ip_cta = True
                    return
            except Exception:
                pass

    def _extract_cta_links_full_html(self) -> None:
        """Cheap full-HTML href extraction for links beyond the BeautifulSoup cap."""
        from html.parser import HTMLParser

        class HrefParser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.hrefs = []

            def handle_starttag(self, tag, attrs):
                if tag.lower() != "a":
                    return
                attr_map = dict(attrs)
                href = attr_map.get("href", "")
                if href:
                    self.hrefs.append(href)

        try:
            parser = HrefParser()
            parser.feed(self.body_html)

            seen = {link.url for link in self.cta_links}

            for href in parser.hrefs:
                href = "".join(href.split())
                if not href or href in seen:
                    continue
                if href.startswith("mailto:"):
                    continue
                if not href.startswith(("http://", "https://")):
                    continue

                domain = self._extract_domain(href)
                if not domain:
                    continue

                seen.add(href)
                self.cta_links.append(CTALink(
                    url=href,
                    domain=domain,
                    link_text="",
                    is_visible=True,
                    visibility_type="full-html-href",
                    is_ip_based=self._is_ip_url(href),
                    link_text_obfuscated=False,
                ))

            self._check_public_ip_cta()

        except Exception as e:
            self.parse_warnings.append(f"Full HTML CTA parse error: {e}")


    def _extract_plain_text_links(self) -> None:
        url_pattern = re.compile(r"https?://[^\s<>\"{}|\\^`\[\]]+", re.IGNORECASE)
        seen: set[str] = set()
        for url in url_pattern.findall(self.body_text):
            url = url.rstrip(".,;:!?)")
            if url in seen:
                continue
            seen.add(url)
            domain = self._extract_domain(url)
            if domain:
                self.cta_links.append(CTALink(
                    url=url,
                    domain=domain,
                    link_text="",
                    is_visible=True,
                    visibility_type="plain-text-url",
                    is_ip_based=self._is_ip_url(url),
                ))

    @staticmethod
    def _is_link_visible(a_tag) -> tuple[bool, str]:
        text = a_tag.get_text(strip=True)
        if text:
            return True, "text"
        img = a_tag.find("img")
        if img:
            w = str(img.get("width", ""))
            h = str(img.get("height", ""))
            if not (w in ("0", "1") and h in ("0", "1")):
                return True, "image-link"
        return False, "invisible"

    @staticmethod
    def _extract_domain(url: str) -> str:
        try:
            parsed = urlparse(url if "://" in url else "https://" + url)
            return parsed.netloc.lower().split(":")[0]
        except Exception:
            return ""

    @staticmethod
    def _is_ip_url(url: str) -> bool:
        try:
            import ipaddress
            parsed = urlparse(url)
            host = parsed.netloc.split(":")[0].strip("[]")
            ipaddress.ip_address(host)
            return True
        except (ValueError, AttributeError):
            return False

    # ---- Header decoding utility ----

    @staticmethod
    def _decode_header_value(value: str) -> str:
        """Decode RFC 2047 encoded header value to Unicode string."""
        if not value:
            return ""
        try:
            parts = decode_header(value)
            decoded = []
            for part_bytes, charset in parts:
                if isinstance(part_bytes, bytes):
                    decoded.append(
                        part_bytes.decode(charset or "utf-8", errors="replace")
                    )
                else:
                    decoded.append(str(part_bytes))
            return "".join(decoded)
        except Exception:
            return value
