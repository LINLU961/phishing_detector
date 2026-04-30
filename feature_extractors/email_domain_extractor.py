"""
Email Domain Extractor Module
================================

A comprehensive module for extracting and analyzing domains from email files.

Comprehensive Link Text Extraction Solution
Handles ALL Scenarios: Text Links, Image Links, Mixed, and Edge Cases
Author: Email Security Analysis System
Version: 1.2.0 
Date: 2025-01-15
"""

# =============================================================================
# STANDARD LIBRARY IMPORTS
# =============================================================================

import base64
import email
import ipaddress
import quopri
import re
import urllib.parse
from collections import defaultdict
from email import policy
from email.parser import BytesParser
from io import BytesIO
from typing import Dict, List, Optional, Set, Tuple

# =============================================================================
# THIRD-PARTY IMPORTS
# =============================================================================

from bs4 import BeautifulSoup

# =============================================================================
# LOCAL APPLICATION IMPORTS
# =============================================================================

from brand_database import BrandDatabase

# =============================================================================
# OPTIONAL DEPENDENCIES
# =============================================================================

# HTML cleaning support
try:
    from email_content_features import EmailContentFeatureExtractor
    HTML_CLEANER_AVAILABLE = True
except ImportError:
    HTML_CLEANER_AVAILABLE = False
    print("Warning: email_content_features not found. Hidden text in links will not be removed.")

# QR code extraction support
try:
    import cv2
    import numpy as np
    from PIL import Image
    from pyzbar import pyzbar
    QR_CODE_SUPPORT = True
except ImportError:
    QR_CODE_SUPPORT = False

# Domain extraction (base domain matching)
try:
    import tldextract
    TLDEXTRACT_AVAILABLE = True
except ImportError:
    TLDEXTRACT_AVAILABLE = False
    print("Warning: tldextract not installed. Base domain matching will be limited.")
    print("Install with: pip install tldextract --break-system-packages")

# PDF extraction support
try:
    import pdfplumber
    PDF_SUPPORT = True
    PDF_LIBRARY = 'pdfplumber'
except ImportError:
    try:
        import PyPDF2
        PDF_SUPPORT = True
        PDF_LIBRARY = 'PyPDF2'
    except ImportError:
        PDF_SUPPORT = False
        PDF_LIBRARY = None

# DOCX extraction support
try:
    import docx
    DOCX_SUPPORT = True
except ImportError:
    DOCX_SUPPORT = False


def _normalize_text_for_analysis(text: str) -> tuple:
    """
    Normalize text by removing obfuscation characters used by attackers.
    
    Common obfuscation techniques:
    - Soft hyphens (&shy; = \\xad): "R&shy;E&shy;V&shy;I&shy;E&shy;W" breaks keyword matching
    - Zero-width spaces: Invisible characters inserted between letters
    - Word joiners: Non-breaking invisible characters
    - Unicode diacritics: "Ṿ" (V with dot below) instead of "V"
    
    This function removes these while preserving actual content.
    
    Args:
        text: Raw text from HTML extraction
        
    Returns:
        Tuple of (cleaned_text, has_obfuscation)
        - cleaned_text: Text with obfuscation removed
        - has_obfuscation: True if obfuscation was detected and removed
    """
    if not text:
        return text, False
    
    # Import here to avoid top-level dependency
    import unicodedata
    
    # Track if we found obfuscation
    has_obfuscation = False
    
    # Step 1: Remove zero-width and soft hyphen characters
    obfuscation_chars = ['\xad', '\u200b', '\u200c', '\u200d', '\ufeff', '\u2060']
    for char in obfuscation_chars:
        if char in text:
            has_obfuscation = True
            text = text.replace(char, '')
    
    # Step 2: Unicode NFKD normalization - decomposes characters with diacritics
    text_normalized = unicodedata.normalize('NFKD', text)
    
    # Step 3: Remove combining characters (accents, dots, etc.)
    text_final = ''.join(char for char in text_normalized if not unicodedata.combining(char))
    
    # Check if normalization removed anything (indicates Unicode obfuscation)
    # Compare length: if NFKD + combining removal changed the length, obfuscation was present
    if len(text_final) != len(text_normalized):
        has_obfuscation = True
    
    return text_final, has_obfuscation

class EmailDomainExtractor:
    """
    A module to extract and categorize domains from email files (.eml format).
    Handles encoded links, QR codes, attachments, and various domain patterns.
    """
    
    def __init__(self):
        # Common URL shortener domains
        self.url_shorteners = {
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd',
            'buff.ly', 'adf.ly', 'bl.ink', 'lnkd.in', 'shorte.st',
            'mcaf.ee', 'q.gs', 'po.st', 'bc.vc', 'u.to', 'cutt.ly',
            'shorturl.at', 'rb.gy', 's.id', 'clck.ru', 'short.io'
        }
        
        # Unsubscribe pattern keywords
        self.unsubscribe_keywords = [
            'unsubscribe', 'opt-out', 'opt out', 'remove', 'manage preferences',
            'email preferences', 'notification settings', 'stop receiving'
        ]
        
        # FIX 4: Social Media Whitelist
        self.social_media_domains = {
            'facebook.com', 'fb.com', 'fb.me', 'messenger.com',
            'twitter.com', 'x.com', 't.co',
            'linkedin.com', 'lnkd.in', 'licdn.com',
            'instagram.com', 'instagr.am',
            'youtube.com', 'youtu.be', 'ytimg.com',
            'tiktok.com', 'tiktokcdn.com',
            'pinterest.com', 'pinimg.com', 'pin.it',
            'reddit.com', 'redd.it', 'redditmedia.com',
            'snapchat.com', 'snap.com',
            'whatsapp.com', 'wa.me',
            'telegram.org', 't.me',
            'wechat.com', 'weixin.qq.com',
            'discord.com', 'discord.gg',
            'twitch.tv', 'twitch.com',
            'vimeo.com', 'vimeocdn.com',
            'medium.com',
            'github.com', 'githubusercontent.com',
            'stackoverflow.com', 'stackexchange.com',
            'vk.com', 'vkontakte.ru',
        }

        
        # High-value domains requiring strict link validation
        # These domains should NEVER use URL shorteners or external links for critical actions
        # Load high-value domains from centralized brand database
        '''
        - Creates temporary brand database instance
        - Loads high-value domains from centralized source
        - Deletes temporary instance
        - Result: `self.HIGH_VALUE_DOMAINS` is now a set loaded from the brand database
        '''
        
        _brand_db = BrandDatabase()
        self.HIGH_VALUE_DOMAINS = _brand_db.get_all_high_value_domains()
        del _brand_db
        
        # Regex patterns
        self.url_pattern = re.compile(
            r'https?://[^\s<>"{}|\\^`\[\]]+|'
            r'www\.[^\s<>"{}|\\^`\[\]]+',
            re.IGNORECASE
        )
        
        self.domain_pattern = re.compile(
            r'^(?:https?://)?(?:www\.)?([^/:\s]+)',
            re.IGNORECASE
        )
        
        self.ip_pattern = re.compile(
            r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        )
        
        # Feature availability flags
        self.qr_code_support = QR_CODE_SUPPORT
        self.pdf_support = PDF_SUPPORT
        self.docx_support = DOCX_SUPPORT
        
        # Initialize HTML cleaner for removing hidden text
        if HTML_CLEANER_AVAILABLE:
            self.html_cleaner = EmailContentFeatureExtractor(clean_html=True)
        else:
            self.html_cleaner = None

    def get_feature_status(self) -> Dict[str, bool]:
        """Return the status of optional features."""
        return {
            'qr_code_extraction': self.qr_code_support,
            'pdf_extraction': self.pdf_support,
            'docx_extraction': self.docx_support
        }
    
    def _extract_url_info(self, url: str, html_content: str = '') -> Dict:
        """Extract comprehensive information from a URL."""
        try:
            # Parse URL
            parsed = urllib.parse.urlparse(url)
            domain = parsed.netloc.lower()
            
            # Extract base domain and TLD using tldextract
            if TLDEXTRACT_AVAILABLE:
                extracted = tldextract.extract(url)
                base_domain = f"{extracted.domain}.{extracted.suffix}" if extracted.domain else domain
                tld = extracted.suffix
                subdomain = extracted.subdomain
            else:
                base_domain = domain
                tld = domain.split('.')[-1] if '.' in domain else ''
                subdomain = ''
            
            # Try to extract link text
            link_text = self._get_link_text(url, html_content)
            
            return {
                'url': url,
                'domain': domain,
                'base_domain': base_domain,
                'tld': tld,
                'subdomain': subdomain,
                'path': parsed.path,
                'scheme': parsed.scheme,
                'text': link_text,
            }
        except Exception as e:
            return {
                'url': url,
                'domain': '',
                'base_domain': '',
                'tld': '',
                'subdomain': '',
                'path': '',
                'scheme': '',
                'text': '',
                'error': str(e)
            }

    def _get_link_text(self, url: str, html_content: str) -> str:
        """
        Extract link text with comprehensive fallback strategy.
        
        Handles all scenarios:
        1. Regular text links: <a href="...">Click here</a>
        2. Image-only links: <a href="..."><img alt="Verify Now"></a>
        3. Mixed content: <a href="...">Click <img alt="here"> now</a>
        4. Multiple images: <a href="..."><img alt="Sign"><img alt="In"></a>
        5. Nested elements: <a href="..."><span><b>Update</b></span></a>
        6. Title attributes: <a href="..." title="Click to verify">...</a>
        
        Priority order:
        1. Direct text content (what user sees as text)
        2. Image alt attributes (what user sees in image)
        3. Link title attribute (tooltip text)
        4. Image title attribute (image tooltip)
        
        Args:
            url: The URL to find
            html_content: Raw HTML content
            
        Returns:
            Combined link text, or empty string if not found
        """
        if not html_content:
            return ''
        
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(html_content, 'html.parser')
            
            # Normalize the target URL for comparison
            normalized_url = ''.join(url.split())
            
            # Find all links
            for link in soup.find_all('a', href=True):
                # Normalize link href for comparison
                normalized_href = ''.join(link['href'].split())
                
                # ================================================================
                # STEP 1: Match URL with fuzzy logic for long URLs
                # ================================================================
                found_match = False
                
                if len(normalized_url) > 50:
                    # Fuzzy match for long URLs (handles truncation)
                    if normalized_url[:50] in normalized_href:
                        found_match = True
                    elif normalized_href in normalized_url:
                        found_match = True
                else:
                    # Exact match for short URLs
                    if normalized_url == normalized_href:
                        found_match = True
                
                if not found_match:
                    continue
                
                # ================================================================
                # STEP 2: Extract ALL text from link (comprehensive strategy)
                # ================================================================
                text_parts = []
                
                # ----------------------------------------------------------------
                # Priority 1: Direct text content
                # ----------------------------------------------------------------
                # This gets all visible text, including nested elements
                direct_text = link.get_text(strip=True)
                if direct_text:
                    text_parts.append(direct_text)
                
                # ----------------------------------------------------------------
                # Priority 2: Image alt attributes
                # ----------------------------------------------------------------
                # CRITICAL: Even if we have text, also check for image alt
                # Some links have both: "Click <img alt='here'> to verify"
                for img in link.find_all('img'):
                    alt_text = img.get('alt', '').strip()
                    if alt_text:
                        # Only add if not already captured in direct text
                        if alt_text not in direct_text:
                            text_parts.append(alt_text)
                
                # ----------------------------------------------------------------
                # Priority 3: Link title attribute (tooltip)
                # ----------------------------------------------------------------
                # Example: <a href="..." title="Click to verify account">
                title_attr = link.get('title', '').strip()
                if title_attr:
                    # Only add if not already captured
                    if title_attr not in ' '.join(text_parts):
                        text_parts.append(title_attr)
                
                # ----------------------------------------------------------------
                # Priority 4: Image title attribute (image tooltip)
                # ----------------------------------------------------------------
                # Example: <img src="..." title="Verify button">
                for img in link.find_all('img'):
                    img_title = img.get('title', '').strip()
                    if img_title:
                        if img_title not in ' '.join(text_parts):
                            text_parts.append(img_title)
                
                # ================================================================
                # STEP 3: Combine and return
                # ================================================================
                if text_parts:
                    # Join all parts with space
                    combined_text = ' '.join(text_parts)
                    
                    # Clean up multiple spaces
                    combined_text = ' '.join(combined_text.split())
                    
                    return combined_text
            
            # URL not found in any link
            return ''
            
        except Exception as e:
            # If parsing fails, return empty (don't crash)
            return ''
            
    def print_feature_status(self):
        """Print which features are available."""
        status = self.get_feature_status()
        print("\n📋 Feature Availability:")
        print(f"  QR Code Extraction: {'✅ Available' if status['qr_code_extraction'] else '❌ Not Available (install: pip install opencv-python pyzbar pillow)'}")
        print(f"  PDF Extraction: {'✅ Available' if status['pdf_extraction'] else '❌ Not Available (install: pip install PyPDF2)'}")
        print(f"  DOCX Extraction: {'✅ Available' if status['docx_extraction'] else '❌ Not Available (install: pip install python-docx)'}")
        
        if not all(status.values()):
            print("\n💡 Note: Core features (HTML/text URL extraction) are always available.")
            print("   Optional features enhance detection but aren't required.\n")
    
    # ============================================================================
    # PATCH 4: Update extract_domains_from_eml method signature and logic
    # ============================================================================

    def extract_domains_from_eml(self, eml_path: str,
                                 from_domain: Optional[str] = None,
                                 replyto_domain: Optional[str] = None,
                                 returnpath_domain: Optional[str] = None) -> Dict:
        """
        Main function to extract all domains from an .eml file - REFACTORED
    
        Extracts ALL URLs with properties. No keyword-based categorization.
        """
        with open(eml_path, 'rb') as f:
            msg = BytesParser(policy=policy.default).parse(f)
        
        results = {
            # Main output - ALL URLs with properties
            'all_urls': [],
            
            # Other extraction features
            'attachment_domains': [],
            'qr_code_domains': [],
            
            # URL deception detection (NEW)
            'url_deception': [],          # URL spoofing cases
            'url_deception_count': 0,     # Count of deception cases
            
            # Statistics
            'statistics': {}
        }
        
        # ... (keep existing extraction logic for body_text, body_html, urls)
        
        # Extract from email body
        body_text, body_html = self._extract_body(msg)
        
        # Extract URLs from text and HTML body
        urls = set()
        if body_text:
            urls.update(self._extract_urls_from_text(body_text))
        if body_html:
            urls.update(self._extract_urls_from_html(body_html))
        
        # Decode all URLs
        decoded_urls = set()
        for url in urls:
            decoded_urls.update(self._decode_url_completely(url))

        # ============================================================
        # FIX 2: Remove URLs that are substrings of other URLs
        # This prevents path components like "www.paypal.com/path" from
        # being extracted as separate URLs when they're part of a larger URL
        # ============================================================
        def is_substring_of_another(url, all_urls):
            """
            Check if this URL is a substring of another longer URL.
            Removes shorter URLs that are prefixes of longer ones.
            """
            for other_url in all_urls:
                if url != other_url and url in other_url:
                    # Safety: only process actual URLs
                    if url.startswith(('www.', 'http://', 'https://')):
                        # Remove if this URL is a prefix of another URL
                        # OR if it's a www. URL found in a full http:// URL
                        if other_url.startswith(url):
                            # This is a base URL that's a prefix of a longer URL
                            return True
                        elif url.startswith('www.') and other_url.startswith(('http://', 'https://')):
                            # This is a www. URL that's part of a full http:// URL
                            return True
            return False

        # TEMPORARILY DISABLE deduplication to debug
        deduplicated_urls = decoded_urls
        
        # Original (disabled):
        # deduplicated_urls = {
        #     url for url in decoded_urls 
        #     if not is_substring_of_another(url, decoded_urls)
        # }
        # ============================================================

        # Extract all URLs with properties (single source of truth)
        self._extract_all_urls_with_properties(deduplicated_urls, body_text or '', body_html or '', results)
        
        # Check for QR codes in email
        qr_domains = self._extract_qr_codes_from_email(msg)
        results['qr_code_domains'] = qr_domains
        
        # Extract from attachments
        attachment_results = self._extract_from_attachments(msg)
        results['attachment_domains'] = attachment_results
        
        
        # Generate statistics
        results['statistics'] = self._generate_statistics(results)
        
        
        # Create filtered views of all_urls for convenience
        all_urls = results.get('all_urls', [])

        results['shortened_urls'] = [u for u in all_urls if u.get('is_shortened', False)]
        results['http_urls'] = [u for u in all_urls if u.get('is_http', False)]
        results['https_urls'] = [u for u in all_urls if u.get('is_https', False)]
        results['ip_based_urls'] = [u for u in all_urls if u.get('is_ip_based', False)]
        results['high_value_domains'] = [u for u in all_urls if u.get('is_high_value_domain', False)]

        # ==============================================================
        # IMPROVEMENT 2: Detect URL deception
        # ==============================================================
        # Check if any visible links display a different URL in their
        # text than their actual href destination. This is a common
        # phishing technique.
        # ==============================================================
        url_deception = self.detect_url_deception(results['all_urls'])
        
        if url_deception:
            results['url_deception'] = url_deception
            results['url_deception_count'] = len(url_deception)
        else:
            results['url_deception'] = []
            results['url_deception_count'] = 0
            
        return results
    
    def _extract_body(self, msg) -> Tuple[Optional[str], Optional[str]]:
        """Extract text and HTML body from email message."""
        body_text = None
        body_html = None
        
        if msg.is_multipart():
            # Extract both HTML and plain-text parts
            plain_text_urls = set()  # Track URLs found in plain text part
            
            for part in msg.walk():
                content_type = part.get_content_type()
                if content_type == 'text/plain':
                    try:
                        body_text = part.get_payload(decode=True).decode('utf-8', errors='ignore')
                        # CTA-8: Extract URLs from plain-text part separately
                        if body_text:
                            plain_text_urls = self._extract_urls_from_text(body_text)
                    except:
                        pass
                elif content_type == 'text/html':
                    try:
                        body_html = part.get_payload(decode=True).decode('utf-8', errors='ignore')
                    except:
                        pass
        else:
            # NON-MULTIPART: Check content type to assign correctly
            content_type = msg.get_content_type()
            try:
                content = msg.get_payload(decode=True)
                if isinstance(content, bytes):
                    decoded_content = content.decode('utf-8', errors='ignore')
                else:
                    decoded_content = str(content)
                
                # FIXED: Assign to correct variable based on content type
                if content_type == 'text/html':
                    body_html = decoded_content
                else:
                    body_text = decoded_content
            except:
                pass
        
        return body_text, body_html

    def _clean_html_for_visible_content(self, html: str) -> str:
        """
        Clean HTML to remove hidden elements before URL extraction.
        
        This ensures link text reflects what users actually see,
        not obfuscated text hidden with CSS.
        
        Args:
            html: Raw HTML string
            
        Returns:
            Cleaned HTML with hidden elements removed
        """
        if self.html_cleaner:
            try:
                return self.html_cleaner.clean_html_for_visible_content(html)
            except Exception as e:
                print(f"Warning: HTML cleaning failed: {e}")
                return html
        else:
            # No cleaner available, return as-is
            return html
    
    def _extract_urls_from_text(self, text: str) -> Set[str]:
        """
        Extract URLs from plain text.
        
        Normalization rules:
        - www.example.com → https://www.example.com (modern browser default)
        - http://example.com → http://example.com (preserve explicit protocol)
        - https://example.com → https://example.com (preserve explicit protocol)
        """
        urls = set()
        matches = self.url_pattern.findall(text)
        
        for match in matches:
            # Clean up the URL
            url = match.rstrip('.,;:!?)')
            
            if not url.startswith('http'):
                # No explicit protocol → default to HTTPS (modern browser behavior)
                url = 'https://' + url
            # else: preserve the explicit http:// or https:// that was in the email
            
            urls.add(url)
        
        return urls
    
    def _extract_urls_from_html(self, html: str) -> Set[str]:
        """Extract URLs from HTML content."""
        urls = set()
        
        try:
            # CRITICAL: Clean HTML to remove hidden elements BEFORE parsing
            cleaned_html = self._clean_html_for_visible_content(html)
            
            soup = BeautifulSoup(cleaned_html, 'html.parser')
            
            # Extract from href attributes
            for link in soup.find_all('a', href=True):
                # Normalize href by removing all whitespace (newlines, spaces, tabs)
                # This fixes malformed hrefs like "http://domain.com/\n  /path"
                normalized_href = ''.join(link['href'].split())
                urls.add(normalized_href)
            
            # ====================================================================
            # NEW: Extract from <area> tags (image maps)
            # ====================================================================
            for area in soup.find_all('area', href=True):
                urls.add(area['href'])
            # ====================================================================
             
            # Extract from src attributes (images, iframes, etc.)
            for tag in soup.find_all(['img', 'iframe', 'script'], src=True):
                urls.add(tag['src'])
            
            # Extract from action attributes (forms)
            for form in soup.find_all('form', action=True):
                urls.add(form['action'])
            
            # Also search for URLs in text content
            text = soup.get_text()
            urls.update(self._extract_urls_from_text(text))
            
        except Exception as e:
            print(f"Error parsing HTML: {e}")
        
        return urls
    
    def _decode_url_completely(self, url: str) -> Set[str]:
        """
        Decode URL completely, handling multiple layers of encoding.
        Supports URL encoding (percent-encoding) and base64 encoding.
        """
        decoded_urls = {url}
        current_url = url
        max_iterations = 5  # Prevent infinite loops
        
        for _ in range(max_iterations):
            changed = False
            
            # Try URL decoding
            try:
                url_decoded = urllib.parse.unquote(current_url)
                if url_decoded != current_url:
                    decoded_urls.add(url_decoded)
                    current_url = url_decoded
                    changed = True
            except:
                pass
            
            # Try base64 decoding
            try:
                # Look for base64 patterns in the URL
                base64_pattern = re.findall(r'[A-Za-z0-9+/=]{20,}', current_url)
                for b64_str in base64_pattern:
                    try:
                        decoded = base64.b64decode(b64_str).decode('utf-8', errors='ignore')
                        if 'http' in decoded or '://' in decoded:
                            decoded_urls.add(decoded)
                            current_url = decoded
                            changed = True
                    except:
                        pass
            except:
                pass
            
            if not changed:
                break
        
        # Extract URLs from the final decoded strings
        final_urls = set()
        for decoded in decoded_urls:
            final_urls.add(decoded)
            # Check if decoded content contains more URLs
            matches = self.url_pattern.findall(decoded)
            for match in matches:
                final_urls.add(match)
        
        return final_urls
    
    def _is_shortened_url(self, domain: str) -> bool:
        """Check if domain is a URL shortener."""
        return domain in self.url_shorteners

    def _is_ip_based(self, url: str) -> bool:
        """
        Check if URL uses an IP address instead of a domain name.
        Handles both IPv4 and IPv6 addresses.
        """
        try:
            netloc = urllib.parse.urlparse(url).netloc
            
            # Remove credentials if present
            if '@' in netloc:
                netloc = netloc.split('@')[1]
            
            # Handle IPv6 addresses (enclosed in brackets)
            if netloc.startswith('['):
                # IPv6: Extract everything between brackets
                # e.g., "[2001:db8::1]:8080" -> "2001:db8::1"
                host = netloc.split(']')[0].strip('[')
            else:
                # IPv4 or domain: Remove port if present
                # e.g., "192.168.1.1:8080" -> "192.168.1.1"
                host = netloc.split(':')[0]
            
            # Try to parse as IP address
            ipaddress.ip_address(host)
            return True
            
        except (ValueError, AttributeError):
            return False

    def _analyze_url_properties(self, url: str, domain: str, 
                               link_text: str = '', context: str = '') -> Dict:
        """
        Analyze all properties of a URL in one centralized place.
        
        Args:
            url: Full URL
            domain: Extracted domain name
            link_text: Visible text of the link
            context: Surrounding text context
            
        Returns:
            Dictionary with complete URL information and properties
        """
        return {
            # Basic information
            'url': url,
            'domain': domain,
            'text': link_text,
            'context': context[:1000] if context else '',
            
            # URL properties (facts, no categorization)
            'is_shortened': self._is_shortened_url(domain),
            'is_http': url.lower().startswith('http://'),
            'is_https': url.lower().startswith('https://'),
            'is_ip_based': self._is_ip_based(url),
            'is_social_media': domain in self.social_media_domains,
            'is_high_value_domain': domain in self.HIGH_VALUE_DOMAINS,
        }

    def _extract_domain(self, url: str) -> Optional[str]:
        """Extract domain from URL."""
        try:
            match = self.domain_pattern.match(url)
            if match:
                return match.group(1).lower()
        except:
            pass
        return None
    
    def _extract_all_urls_with_properties(self, urls: Set[str], body_text: Optional[str],
                                           body_html: Optional[str], results: Dict):
        """Extract all URLs with their properties."""
        full_text = (body_text or '') + ' ' + (body_html or '')
        
        # Parse HTML
        soup = None
        if body_html:
            try:
                # CRITICAL: Clean HTML before parsing for context
                cleaned_html = self._clean_html_for_visible_content(body_html)
                soup = BeautifulSoup(cleaned_html, 'html.parser')
            except:
                pass
        
        # CTA-8: Track URLs found in plain-text part (for multipart emails)
        # In multipart emails (HTML + text/plain), plain-text URLs are visible
        # even if they don't appear in the HTML rendering
        plain_text_urls = set()
        if body_text and body_html:  # Only relevant for multipart (both exist)
            plain_text_urls = self._extract_urls_from_text(body_text)

        # ========================================================================
        # Extract form buttons first (all types: image, submit, button)
        # ========================================================================
        if soup:
            form_urls = self._extract_form_buttons(soup)
            for form_url_info in form_urls:
                form_url = form_url_info['url']
                
                # Check if this URL is in our URL set
                if form_url in urls:
                    # Extract domain
                    domain = self._extract_domain(form_url)
                    if not domain:
                        continue
                    
                    # Get basic properties using centralized analyzer
                    url_info = self._analyze_url_properties(
                        form_url, 
                        domain, 
                        link_text=form_url_info.get('button_text', ''),  # ← Changed from image_alt
                        context=f"Form {form_url_info.get('method', 'GET')} submission"
                    )
                    
                    # Override visibility properties for form button
                    url_info['visible'] = True
                    url_info['visibility_type'] = form_url_info.get('visibility_type', 'form-button')  # ← Use dynamic type
                    url_info['form_method'] = form_url_info.get('method', 'GET')
                    
                    # Add image source if present
                    if form_url_info.get('button_src'):
                        url_info['image_src'] = form_url_info['button_src']
                    
                    # Add to results
                    results['all_urls'].append(url_info)
                    
                    # Remove from URL set so we don't process it again
                    urls.discard(form_url)
        # ========================================================================
        
        for url in urls:
            domain = self._extract_domain(url)
            if not domain:
                continue
            
            # Find context and link text
            context, link_text, has_link_obfuscation = self._find_url_context(url, full_text, soup)
            
            # Use the centralized property analyzer
            url_info = self._analyze_url_properties(url, domain, link_text, context)
            
            # Add obfuscation flag
            url_info['link_text_obfuscated'] = has_link_obfuscation
            
            # ====================================================================
            # NEW: Enhanced visibility detection (Techniques 1-3)
            # ====================================================================
            if soup:
                is_visible = False
                visibility_type = "invisible"
                
                # Check <a> tags (Technique 1: simple image links, Technique 3: CSS background)
                # Normalize hrefs for comparison (same as in _find_url_context)
                # Normalize hrefs for comparison (with FUZZY matching)
                link_elem = None
                normalized_url = ''.join(url.split())

                for link in soup.find_all('a', href=True):
                    normalized_href = ''.join(link['href'].split())
                    
                    # Try exact match first
                    if normalized_url == normalized_href:
                        link_elem = link
                        break
                    
                    # NEW: Smart URL matching (handles query params, fragments)
                    if self._urls_match(url, link['href']):
                        link_elem = link
                        break
                    
                    # FUZZY MATCH for long URLs (fallback)
                    if len(normalized_url) > 50 or len(normalized_href) > 50:
                        if normalized_url[:100] in normalized_href or normalized_href[:100] in normalized_url:
                            link_elem = link
                            break
                        
                        # Also try matching WITHOUT query parameters
                        # Sometimes ? gets URL-encoded as %3F
                        url_base = normalized_url.split('?')[0]
                        href_base = normalized_href.split('?')[0]
                        if url_base == href_base and len(url_base) > 20:
                            link_elem = link
                            break

                if link_elem:
                    is_visible, visibility_type = self._is_url_visible(link_elem, soup)
                else:
                    # Couldn't find element - but don't assume invisible!
                    # Check if it's an image resource
                    if url.lower().endswith(('.gif', '.jpg', '.jpeg', '.png', '.svg', '.webp')):
                        is_visible = False
                        visibility_type = "image-resource"
                    else:
                        # Unknown - mark as invisible but log for debugging
                        is_visible = False
                        visibility_type = "invisible"
                
                # Check <area> tags (Technique 2: image maps)
                if not is_visible:
                    area_elem = soup.find('area', href=lambda x: x and url in x)
                    if area_elem:
                        is_visible, visibility_type = self._is_url_visible(area_elem, soup)
                
                # CTA-8: Check if this URL came from plain-text part (multipart emails)
                # Even if not visible in HTML, plain-text URLs are visible to users
                if not is_visible and url in plain_text_urls:
                    is_visible = True
                    visibility_type = 'plain-text-url'
                    
                # Add visibility information to url_info
                url_info['visible'] = is_visible
                url_info['visibility_type'] = visibility_type
            else:
                # No HTML - this is a plain text email
                # If we extracted context, the URL is visible (users can see it)
                if context and len(context.strip()) > 0:
                    url_info['visible'] = True
                    url_info['visibility_type'] = 'plain-text-url'
                else:
                    url_info['visible'] = False
                    url_info['visibility_type'] = 'unknown'
            # ====================================================================
            
            # Add to results
            results['all_urls'].append(url_info)
    
    def _find_url_context(self, url: str, text: str, soup: Optional[BeautifulSoup]) -> Tuple[str, str, bool]:
        """
        Find text context around a URL and extract the link text.
        
        STRATEGY:
        - link_text: Best representative text from matching links
        - context: Combined text from ALL matching links for keyword detection
        
         Returns:
            Tuple of (context, link_text, has_obfuscation)
            - context: Text context around the URL
            - link_text: Display text of the link
            - has_obfuscation: True if link text contained obfuscation characters
        """
        context = ''
        link_texts = []
        all_link_texts = []  # Store ALL instances
        link_has_obfuscation = False  # NEW: Track if any link text had obfuscation
        # ========================================================================
        # PART 1: Extract link_text from HTML <a> tags
        # ========================================================================
        if soup:
            # Normalize URL once
            normalized_url = ''.join(url.split())
            
            for link in soup.find_all('a', href=True):
                # Normalize href for comparison
                normalized_href = ''.join(link['href'].split())
                
                # ============================================================
                # URL Matching: Exact + Fuzzy
                # ============================================================
                found_match = False
                
                # Try exact match first
                if normalized_url == normalized_href:
                    found_match = True
                
                # FUZZY MATCH for long URLs
                elif len(normalized_url) > 50 or len(normalized_href) > 50:
                    if normalized_url[:100] in normalized_href or normalized_href[:100] in normalized_url:
                        found_match = True
                
                if found_match:
                    # ========================================================
                    # Extract text from THIS link instance
                    # ========================================================
                    
                    # Direct text
                    direct_text, has_obfuscation_1 = _normalize_text_for_analysis(link.get_text(strip=True))
                    
                    # Image alt
                    img = link.find('img')
                    if img:
                        alt_text, has_obfuscation_2 = _normalize_text_for_analysis(img.get('alt', '').strip())
                    else:
                        alt_text, has_obfuscation_2 = '', False
                    
                    # Title attribute
                    title_text, has_obfuscation_3 = _normalize_text_for_analysis(link.get('title', '').strip())
                    
                    # Aria-label
                    aria_text, has_obfuscation_4 = _normalize_text_for_analysis(link.get('aria-label', '').strip())
                    
                    # Image title (fallback)
                    if img and not alt_text:
                        img_title, has_obfuscation_5 = _normalize_text_for_analysis(img.get('title', '').strip())
                    else:
                        img_title, has_obfuscation_5 = '', False
                    
                    # Combine obfuscation flags
                    has_link_obfuscation = any([has_obfuscation_1, has_obfuscation_2, 
                                                has_obfuscation_3, has_obfuscation_4, 
                                                has_obfuscation_5])
                    
                    # NEW: If this link instance has obfuscation, set the flag
                    if has_link_obfuscation:
                        link_has_obfuscation = True
                    # ========================================================
                    # Smart combination for THIS instance
                    # ========================================================
                    
                    text_parts = []
                    
                    # RULE 1: Image link
                    if img and alt_text:
                        text_parts.append(alt_text)
                        # Also add direct text if it's different and not messy
                        if direct_text and direct_text != alt_text and len(direct_text) < 50:
                            text_parts.append(direct_text)
                    
                    # RULE 2: Text link
                    elif direct_text:
                        text_parts.append(direct_text)
                    
                    # RULE 3: Attribute fallback
                    elif title_text:
                        text_parts.append(title_text)
                    elif aria_text:
                        text_parts.append(aria_text)
                    elif img_title:
                        text_parts.append(img_title)
                    
                    # Join parts for this instance
                    instance_text = ' '.join(text_parts)
                    
                    if instance_text:
                        # Add to ALL instances
                        all_link_texts.append(instance_text)
                        
                        # Also add to link_texts for primary selection
                        link_texts.append(instance_text)
                        
                        # NEW: Track obfuscation for this link instance
                        if has_link_obfuscation:
                            link_has_obfuscation = True  # Set flag for this URL
        
        # ========================================================================
        # PART 2: Select BEST text for 'link_text' field
        # ========================================================================
        
        if link_texts:
            # Prioritize: Image alt > Short text > Any text
            image_texts = [t for t in link_texts if len(t.split()) >= 2 and len(t) < 50]
            
            if image_texts:
                # Use first complete phrase (likely image alt or CTA)
                link_text = image_texts[0]
            else:
                # Use first available text
                link_text = link_texts[0]
        else:
            link_text = ''
        
        # ========================================================================
        # PART 2.5: Collect parent/grandparent context for keyword detection
        # ========================================================================
        # If we found link instances, search parent and grandparent elements
        # for additional context that may contain CTA keywords.
        # 
        # This handles cases where CTA text is in a surrounding <div> or <p>
        # rather than in the link itself.
        # 
        # Example:
        #   <div>Dear Customer, click here to update your account...
        #     <p><a href="...">https://legitimate-site.com</a></p>
        #   </div>
        # ========================================================================
        
        parent_contexts = []
        
        if soup and all_link_texts:
            # We found the link, now search for surrounding context
            normalized_url = ''.join(url.split())
            
            for link in soup.find_all('a', href=True):
                normalized_href = ''.join(link['href'].split())
                
                # Match the link with improved matching
                found_match = False
                
                # Exact match
                if normalized_url == normalized_href:
                    found_match = True
                # Smart URL matching
                elif self._urls_match(url, link['href']):
                    found_match = True
                # Fuzzy match (fallback)
                elif len(normalized_url) > 50 or len(normalized_href) > 50:
                    if normalized_url[:100] in normalized_href or normalized_href[:100] in normalized_url:
                        found_match = True
                
                if found_match:
                    # ====================================================
                    # Extract context from parent hierarchy
                    # ====================================================
                    
                    link_text_clean = link.get_text(strip=True)
                    
                    # Parent element
                    parent = link.parent
                    if parent:
                        parent_text = parent.get_text(strip=True)
                        
                        # Only use parent text if:
                        # 1. It's DIFFERENT from link text (avoid duplication)
                        # 2. It contains CTA keywords (avoid noise)
                        if parent_text and parent_text != link_text_clean:
                            if self._has_cta_keywords(parent_text):
                                parent_contexts.append(parent_text)
                    
                    # Grandparent element
                    if parent and parent.parent:
                        grandparent = parent.parent
                        gp_text = grandparent.get_text(strip=True)
                        
                        # Only use if:
                        # 1. Different from parent text
                        # 2. Has CTA keywords
                        # 3. Not too long (optional: avoid entire <body>)
                        if gp_text and gp_text != parent_text and len(gp_text) < 2000:
                            if self._has_cta_keywords(gp_text):
                                parent_contexts.append(gp_text)
                    
                    # ================================================================
                    # Check previous siblings more thoroughly
                    # ================================================================
                    # Many emails have CTA text in separate <p> or <div> tags
                    # Email 077: CTA is 2 siblings back (with empty div between)
                    # Email 041: CTA is in grandparent's previous sibling
                    # We need to check multiple levels and skip empty siblings
                    # ================================================================
                    
                    # Check parent's previous siblings (up to 3 element siblings)
                    if parent:
                        sibling = parent.previous_sibling
                        element_count = 0  # Count only element siblings
                        attempts = 0       # Safety limit
                        
                        while sibling and attempts < 10:  # Safety: max 10 total siblings
                            attempts += 1
                            
                            if hasattr(sibling, 'name') and sibling.name:
                                # This is an element (not NavigableString)
                                element_count += 1
                                sibling_text = sibling.get_text(strip=True)
                                
                                # Skip very short text (empty, &nbsp;, whitespace only)
                                if len(sibling_text) > 10 and len(sibling_text) < 500:
                                    if self._has_cta_keywords(sibling_text):
                                        parent_contexts.append(sibling_text)
                                        break  # Found CTA text, stop looking
                                
                                # Stop after checking 3 element siblings
                                if element_count >= 3:
                                    break
                            
                            sibling = sibling.previous_sibling
                    
                    # Also check grandparent's previous siblings
                    # (Catches email 077 pattern where CTA is in previous <div>)
                    if parent and parent.parent:
                        grandparent = parent.parent
                        gp_sibling = grandparent.previous_sibling
                        gp_element_count = 0  # Count only element siblings
                        gp_attempts = 0       # Safety limit
                        
                        while gp_sibling and gp_attempts < 10:  # Safety: max 10 total
                            gp_attempts += 1
                            
                            if hasattr(gp_sibling, 'name') and gp_sibling.name:
                                # This is an element (not NavigableString)
                                gp_element_count += 1
                                gp_sibling_text = gp_sibling.get_text(strip=True)
                                
                                # Skip very short text (empty, &nbsp;, whitespace only)
                                if len(gp_sibling_text) > 10 and len(gp_sibling_text) < 500:
                                    if self._has_cta_keywords(gp_sibling_text):
                                        parent_contexts.append(gp_sibling_text)
                                        break  # Found CTA text, stop looking
                                
                                # Stop after checking 3 element siblings
                                if gp_element_count >= 3:
                                    break
                            
                            gp_sibling = gp_sibling.previous_sibling
                            
        # ========================================================================
        
        # PART 3: Build context from ALL instances + parent contexts
        # ========================================================================
        
        if all_link_texts:
            # Combine link texts + parent contexts
            all_contexts = all_link_texts + parent_contexts
            context = ' '.join(all_contexts)
        else:
            # Fallback: Try to find URL in plain text
            # Handle both normalized (https://www.example.com) and original (www.example.com) forms
            try:
                # Create URL variants to search for
                url_variants = [url]
                
                # If URL has a protocol, also try without it
                # This handles cases where body has "www.example.com" but we normalized to "https://www.example.com"
                if url.startswith('http://'):
                    url_variants.append(url[7:])   # Remove 'http://'
                elif url.startswith('https://'):
                    url_variants.append(url[8:])   # Remove 'https://'
                
                # Also try with HTML entity encoding
                url_variants.append(url.replace('&', '&amp;'))
                
                # Try to find any variant in the text
                found_pos = -1
                found_url = url
                
                for url_variant in url_variants:
                    pos = text.find(url_variant)
                    if pos != -1:
                        found_pos = pos
                        found_url = url_variant
                        break
                
                if found_pos != -1:
                    # Extract ±100 characters around URL
                    window_size = 100
                    start = max(0, found_pos - window_size)
                    end = min(len(text), found_pos + len(found_url) + window_size)
                    context = text[start:end]
                    
                    # Clean up whitespace
                    context = ' '.join(context.split())
            except:
                context = ''
        
        return context, link_text, link_has_obfuscation
    
    def _has_cta_keywords(self, text: str) -> bool:
        """
        Quick check if text contains CTA keywords from taxonomy.
        
        This is a lightweight filter to determine if parent/grandparent
        context is worth including. Full keyword matching happens in the
        CTA classifier.
        
        Keywords are loaded from:
        1. keyword_taxonomy.csv
        2. structured_keywords_data.py
        3. Fallback list if files not found
        
        Results are cached for performance.
        
        Args:
            text: Text to check for CTA keywords
            
        Returns:
            True if text contains any CTA keyword
        """
        if not text or len(text) < 5:
            return False
        
        # Load keywords once and cache
        if not hasattr(self, '_quick_cta_keywords'):
            self._quick_cta_keywords = self._load_cta_keywords_for_filtering()
        
        text_lower = text.lower()
        return any(kw in text_lower for kw in self._quick_cta_keywords)
    
    def _load_cta_keywords_for_filtering(self) -> list:
        """
        Load CTA keywords from taxonomy and structured data for filtering.
        
        Extracts just the keyword strings (not full patterns/metadata)
        for fast substring matching. Results are cached.
        
        Loading priority:
        1. keyword_taxonomy.csv - all keywords from CSV
        2. structured_keywords_data.py - verbs and nouns
        3. Fallback - minimal essential keywords if files missing
        
        Returns:
            List of lowercase CTA keyword strings
        """
        keywords = set()
        
        # ====================================================================
        # Method 1: Load from keyword_taxonomy.csv
        # ====================================================================
        try:
            import csv
            import os
            
            # Look in common locations
            possible_paths = [
                'keyword_taxonomy.csv',
                './keyword_taxonomy.csv',
                '../keyword_taxonomy.csv',
                'config/keyword_taxonomy.csv',
                '/config/keyword_taxonomy.csv'
            ]
            
            for path in possible_paths:
                if os.path.exists(path):
                    with open(path, 'r', encoding='utf-8') as f:
                        reader = csv.DictReader(f)
                        for row in reader:
                            keyword = row.get('Keyword', '').strip().lower()
                            if keyword:
                                keywords.add(keyword)
                                # Also add individual words for multi-word keywords
                                # e.g., "click here" → add "click" and "here"
                                for word in keyword.split():
                                    if len(word) > 3:  # Skip short words (the, and, etc.)
                                        keywords.add(word)
                    break
        except Exception as e:
            # Silent fail, try next method
            pass
        
        # ====================================================================
        # Method 2: Load from structured_keywords_data.py
        # ====================================================================
        try:
            import structured_keywords_data as skd
            
            # Add all verb base forms and variants
            for verb_key, verb_data in skd.CTA_VERBS.items():
                keywords.add(verb_key.lower())  # Base verb (e.g., 'click')
                # Also add first few variants for better matching
                for variant in verb_data.get('variants', [])[:3]:
                    keywords.add(variant.lower())
            
            # Add all noun base forms
            for noun_key, noun_data in skd.CTA_NOUNS.items():
                keywords.add(noun_key.lower())  # Base noun (e.g., 'account')
        except Exception as e:
            # Silent fail, use fallback
            pass
        
        # ====================================================================
        # Method 3: Fallback - minimal essential keywords
        # ====================================================================
        if not keywords:
            # If both loading methods failed, use minimal set
            keywords = {
                'click', 'verify', 'confirm', 'update', 'login', 'signin',
                'access', 'activate', 'review', 'respond', 'view', 'cancel',
                'download', 'read', 'open', 'check', 'take', 'action',
                'here', 'now', 'today', 'immediate', 'urgent', 'required'
            }
        
        return list(keywords)
        
    def _urls_match(self, url1: str, url2: str) -> bool:
        """
        Check if two URLs match, handling common variations.
        
        Handles:
        - Query parameters: url?param=value
        - Fragments: url#section
        - Trailing slashes: url/ vs url
        - URL encoding differences
        
        Args:
            url1: First URL
            url2: Second URL
            
        Returns:
            True if URLs match (ignoring query params/fragments)
        """
        # NO IMPORT STATEMENT HERE - use existing import at top of file
        
        try:
            # Parse both URLs
            parsed1 = urllib.parse.urlparse(urllib.parse.unquote(url1))
            parsed2 = urllib.parse.urlparse(urllib.parse.unquote(url2))
            
            # Normalize components
            scheme1 = parsed1.scheme.lower()
            scheme2 = parsed2.scheme.lower()
            
            netloc1 = parsed1.netloc.lower()
            netloc2 = parsed2.netloc.lower()
            
            path1 = parsed1.path.rstrip('/')
            path2 = parsed2.path.rstrip('/')
            
            # Compare base URL (scheme + netloc + path, ignore query/fragment)
            base1 = f"{scheme1}://{netloc1}{path1}"
            base2 = f"{scheme2}://{netloc2}{path2}"
            
            return base1 == base2
            
        except Exception as e:
            # Fallback to simple comparison
            return url1.rstrip('/') == url2.rstrip('/')

    def detect_url_deception(self, all_urls: List[Dict]) -> List[Dict]:
        """
        Detect URL deception/spoofing where link text shows a different domain
        than the actual href attribute.
        
        This is a sophisticated phishing technique where attackers make links
        appear to go to legitimate sites while actually redirecting to malicious ones.
        
        Example:
            <a href="http://evil.com">https://www.paypal.com</a>
            
            Users see: paypal.com (legitimate)
            Actually goes to: evil.com (malicious)
        
        Args:
            all_urls: List of URL info dictionaries from extraction
        
        Returns:
            List of deception cases, each containing:
            - link_url: The actual href destination
            - link_domain: Domain of the actual destination
            - displayed_url: URL shown in link text
            - displayed_domain: Domain shown in link text
            - deception_type: Type of deception
            - risk_level: Risk assessment
        """
        
        deception_cases = []
        
        # URL regex pattern (matches http/https URLs)
        url_pattern = re.compile(
            r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        )
        
        # Process only visible URLs (invisible URLs can't deceive users)
        visible_urls = [u for u in all_urls if u.get('visible', False)]
        
        for url_info in visible_urls:
            link_url = url_info.get('url', '')
            link_text = url_info.get('link_text', '')
            
            if not link_url or not link_text:
                continue
            
            # Extract all URLs from link text
            text_urls = url_pattern.findall(link_text)
            
            if not text_urls:
                continue  # No URLs in link text
            
            # Get domains
            link_domain = self._extract_domain(link_url)
            
            for text_url in text_urls:
                text_domain = self._extract_domain(text_url)
                
                if not link_domain or not text_domain:
                    continue
                
                # Normalize domains for comparison (remove www.)
                norm_link = link_domain.lower().replace('www.', '')
                norm_text = text_domain.lower().replace('www.', '')
                
                # Check if domains are different
                if norm_link != norm_text:
                    # URL DECEPTION DETECTED!
                    deception_case = {
                        'link_url': link_url,
                        'link_domain': link_domain,
                        'displayed_url': text_url,
                        'displayed_domain': text_domain,
                        'deception_type': 'LINK_TEXT_SPOOFING',
                        'risk_level': 'CRITICAL',
                        'visibility_type': url_info.get('visibility_type', 'unknown'),
                        'context': url_info.get('context', '')[:200]  # First 200 chars
                    }
                    
                    deception_cases.append(deception_case)
        
        return deception_cases

    def _is_url_visible(self, element, soup=None):
        """
        Determine if a URL element is visible/clickable to the user.
        
        Handles 4 types of image-based links + special rules:
        1. Simple <a><img> links (85% of phishing emails)
        2. Image map <area> tags (8% of phishing emails)
        3. CSS background images (~2% of phishing emails)
        4. Form image buttons (~2% of phishing emails)
        
        Special rules:
        - mailto: links are filtered out (not CTAs)
        - Resource files are marked invisible
        - Smart query parameter detection for important pages
        
        Args:
            element: BeautifulSoup element (can be <a>, <area>, <form>, or <input>)
            soup: Full HTML soup (optional, for image map validation)
        
        Returns:
            tuple: (is_visible: bool, visibility_type: str)
            
        Examples of visibility_type:
            - "text": Link has visible text
            - "image-link": <a> tag containing <img>
            - "image-map": <area> tag in image map
            - "css-background": Link with CSS background image
            - "form-image-button": Form with image submit button
            - "mailto-link": mailto: link (filtered out)
            - "invisible": No visible content (tracking/resource)
        """
        # ==========================================================================
        # Get URL for special filtering
        # ==========================================================================
        url = ''
        if element.name == 'a':
            url = element.get('href', '')
        elif element.name == 'area':
            url = element.get('href', '')
        elif element.name == 'input' and element.get('type') == 'image':
            # Form image button - get form action
            form = element.find_parent('form')
            if form:
                url = form.get('action', '')
        
        url_lower = url.lower()
        
        # ==========================================================================
        # SPECIAL RULE 1: mailto: links are NOT clickable CTAs
        # ==========================================================================
        if url_lower.startswith('mailto:'):
            return False, "mailto-link"
        
        # ==========================================================================
        # SPECIAL RULE 2: Resource files should be invisible
        # ==========================================================================
        resource_extensions = (
            '.gif', '.jpg', '.jpeg', '.png', '.svg', '.webp', '.ico', '.bmp', '.tiff', '.tif',
            '.css', '.js', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.xml', '.json'
        )
        if url_lower.endswith(resource_extensions):
            # Classify the resource type
            if url_lower.endswith(('.gif', '.jpg', '.jpeg', '.png', '.svg', '.webp', '.ico', '.bmp', '.tiff', '.tif')):
                return False, "image-resource"
            elif url_lower.endswith(('.css', '.js', '.woff', '.woff2', '.ttf', '.otf', '.eot')):
                return False, "other-resource"
            else:
                return False, "invisible"
        
        # ==========================================================================
        # TECHNIQUE 1: Check for TEXT content (baseline)
        # ==========================================================================
        text = element.get_text(strip=True)
        if len(text) > 0:
            return True, "text"
        
        # ==========================================================================
        # TECHNIQUE 2: Simple <a><img> detection (85% of cases)
        # ==========================================================================
        if element.name == 'a':
            images = element.find_all('img')
            
            for img in images:
                # Get image dimensions
                width = img.get('width', '')
                height = img.get('height', '')
                src = img.get('src', '')
                
                # Skip tracking pixels (1x1 or 0x0 images)
                if (width in ['0', '1'] and height in ['0', '1']):
                    continue
                
                # Skip data URI spacers
                if src.startswith('data:image'):
                    # Check if it's a spacer/blank
                    if 'spacer' in src.lower() or 'blank' in src.lower():
                        continue
                    # Very small data URIs are usually spacers
                    if len(src) < 100:
                        continue
                
                # This is a real, visible image
                return True, "image-link"
        
        # ==========================================================================
        # TECHNIQUE 3: Image map <area> detection (8% of cases)
        # ==========================================================================
        if element.name == 'area':
            # <area> tags are always part of an image map
            # They define clickable regions on an image
            
            # Validate that this area is actually connected to a visible image
            map_elem = element.parent
            if map_elem and map_elem.name == 'map':
                map_name = map_elem.get('name', '')
                
                if soup and map_name:
                    # Find the <img> that uses this map
                    img_with_map = soup.find('img', usemap=f'#{map_name}')
                    if img_with_map:
                        # Verify the image is not a tracking pixel
                        width = img_with_map.get('width', '')
                        height = img_with_map.get('height', '')
                        if not (width in ['0', '1'] and height in ['0', '1']):
                            return True, "image-map"
                else:
                    # Can't verify the image, but <area> tags are usually visible
                    return True, "image-map"
        
        # ==========================================================================
        # TECHNIQUE 4: CSS background image detection (~2% of cases)
        # ==========================================================================
        if element.name == 'a':
            style = element.get('style', '').lower()
            
            # Check for various CSS background image syntaxes
            if any(pattern in style for pattern in [
                'background-image:url',
                'background-image: url',
                'background:url',
                'background: url'
            ]):
                # Extract the URL from the CSS
                #import re
                url_match = re.search(r'url\([\'"]?([^\'"]+)[\'"]?\)', style)
                if url_match:
                    bg_url = url_match.group(1)
                    
                    # Skip data URIs for spacers
                    if bg_url.startswith('data:'):
                        if 'spacer' in bg_url.lower() or len(bg_url) < 100:
                            return False, "invisible"
                    
                    # This is a real background image
                    return True, "css-background"
        
        # ==========================================================================
        # SPECIAL RULE 3: Smart query parameter detection
        # ==========================================================================
        # If URL has query parameters but no text, check if it's an important page
        if '?' in url and len(text) == 0:
            # Check for page indicators that suggest this is a clickable page
            page_indicators = [
                '/login', '/signin', '/register', '/signup',
                '/account', '/checkout', '/verify', '/confirm',
                '/reset', '/password', '/activate'
            ]
            
            if any(indicator in url_lower for indicator in page_indicators):
                return True, "query-param-page"
        
        # No visible content found
        return False, "invisible"

    
    def _classify_invisible_url(self, url):
        """
        Classify invisible URLs into categories.
        
        Returns:
            str: Classification type (image-resource, css-resource, etc.)
        """
        url_lower = url.lower()
        
        # Image resources
        if any(ext in url_lower for ext in ['.jpg', '.jpeg', '.png', '.gif', '.svg', '.webp', '.ico']):
            return "image-resource"
        
        # CSS resources
        if '.css' in url_lower or 'stylesheet' in url_lower:
            return "css-resource"
        
        # JavaScript resources
        if '.js' in url_lower or 'script' in url_lower:
            return "js-resource"
        
        # Font resources
        if any(ext in url_lower for ext in ['.woff', '.woff2', '.ttf', '.eot', '.otf']):
            return "font-resource"
        
        # Embedded/inline resources
        if url.startswith('cid:') or url.startswith('data:'):
            return "embedded-resource"
        
        # Generic invisible
        return "invisible-other"

    def _extract_form_buttons(self, soup):
        """
        Extract forms with submit buttons (image, text, or button tags).
        
        Detects multiple types of form buttons:
        1. <input type="image"> - Image submit button
        2. <input type="submit"> - Text submit button
        3. <button type="submit"> - Button tag
        4. <button> - Button tag (defaults to submit)
        
        Returns:
            List of form URL info dictionaries with button information
        """
        form_urls = []
        
        for form in soup.find_all('form', action=True):
            action = form.get('action', '')
            if not action:
                continue
            
            # ================================================================
            # ENHANCEMENT: Check for multiple button types
            # ================================================================
            
            # Type 1: Image button (<input type="image">)
            image_button = form.find('input', {'type': 'image'})
            
            # Type 2: Submit button (<input type="submit">)
            submit_input = form.find('input', {'type': 'submit'})
            
            # Type 3: Button tag with type="submit"
            submit_button = form.find('button', {'type': 'submit'})
            
            # Type 4: Button tag without type (defaults to submit in forms)
            button_default = None
            if not submit_button:
                # Only check for default button if no explicit submit button
                button_default = form.find('button')
            
            # ================================================================
            # Determine which button was found and extract info
            # ================================================================
            
            button_found = image_button or submit_input or submit_button or button_default
            
            if button_found:
                button_text = ''
                button_src = ''
                visibility_type = 'form-button'
                
                # Extract button-specific information
                if image_button:
                    # Image button
                    button_src = image_button.get('src', '')
                    button_text = image_button.get('alt', '')
                    visibility_type = 'form-image-button'
                    
                elif submit_input:
                    # Submit input button
                    button_text = submit_input.get('value', '')
                    visibility_type = 'form-submit-button'
                    
                elif submit_button:
                    # Button tag with explicit type="submit"
                    button_text = submit_button.get_text(strip=True)
                    visibility_type = 'form-button'
                    
                    # Check if button contains an image
                    button_img = submit_button.find('img')
                    if button_img:
                        button_src = button_img.get('src', '')
                        img_alt = button_img.get('alt', '')
                        if img_alt:
                            button_text = f"{img_alt} {button_text}".strip()
                        
                elif button_default:
                    # Button tag without explicit type (defaults to submit)
                    button_text = button_default.get_text(strip=True)
                    visibility_type = 'form-button'
                    
                    # Check if button contains an image
                    button_img = button_default.find('img')
                    if button_img:
                        button_src = button_img.get('src', '')
                        img_alt = button_img.get('alt', '')
                        if img_alt:
                            button_text = f"{img_alt} {button_text}".strip()
                
                # Add form info to results
                form_urls.append({
                    'url': action,
                    'button_text': button_text,
                    'button_src': button_src,
                    'method': form.get('method', 'GET').upper(),
                    'visibility_type': visibility_type
                })
        
        return form_urls
    
    def _extract_qr_codes_from_email(self, msg) -> List[Dict]:
        """Extract and decode QR codes from email images."""
        qr_domains = []
        
        if not QR_CODE_SUPPORT:
            # QR code support not available, return empty list
            return qr_domains
        
        for part in msg.walk():
            content_type = part.get_content_type()
            
            if content_type.startswith('image/'):
                try:
                    image_data = part.get_payload(decode=True)
                    image = Image.open(BytesIO(image_data))
                    
                    # Convert to numpy array for OpenCV
                    img_array = np.array(image)
                    
                    # Decode QR codes
                    decoded_objects = pyzbar.decode(img_array)
                    
                    for obj in decoded_objects:
                        qr_data = obj.data.decode('utf-8')
                        
                        # Check if it's a URL
                        if 'http' in qr_data or '://' in qr_data:
                            domain = self._extract_domain(qr_data)
                            qr_domains.append({
                                'url': qr_data,
                                'domain': domain,
                                'qr_type': obj.type
                            })
                
                except Exception as e:
                    # Silently skip images that can't be processed
                    pass
        
        return qr_domains
    
    def _extract_from_attachments(self, msg) -> List[Dict]:
        """Extract URLs and domains from attachments."""
        attachment_results = []
        
        for part in msg.walk():
            if part.get_content_disposition() == 'attachment':
                filename = part.get_filename()
                if not filename:
                    continue
                
                try:
                    content = part.get_payload(decode=True)
                    urls = set()
                    
                    # Handle different file types
                    if filename.lower().endswith('.pdf'):
                        if PDF_SUPPORT:
                            urls = self._extract_urls_from_pdf(content)
                    elif filename.lower().endswith(('.doc', '.docx')):
                        if DOCX_SUPPORT:
                            urls = self._extract_urls_from_docx(content)
                    elif filename.lower().endswith(('.txt', '.html', '.htm')):
                        text = content.decode('utf-8', errors='ignore')
                        urls = self._extract_urls_from_text(text)
                        if filename.lower().endswith(('.html', '.htm')):
                            urls.update(self._extract_urls_from_html(text))
                    
                    # Decode URLs
                    decoded_urls = set()
                    for url in urls:
                        decoded_urls.update(self._decode_url_completely(url))
                    
                    for url in decoded_urls:
                        domain = self._extract_domain(url)
                        attachment_results.append({
                            'url': url,
                            'domain': domain,
                            'filename': filename,
                            'source': 'attachment'
                        })
                
                except Exception as e:
                    # Silently skip attachments that can't be processed
                    pass
        
        return attachment_results
    
    def _extract_urls_from_pdf(self, pdf_content: bytes) -> Set[str]:
        """Extract URLs from PDF content using available library."""
        urls = set()
        
        if not PDF_SUPPORT:
            return urls
        
        try:
            if PDF_LIBRARY == 'pdfplumber':
                # Use pdfplumber (preferred - more robust)
                import pdfplumber
                import io
                
                pdf_file = io.BytesIO(pdf_content)
                
                with pdfplumber.open(pdf_file) as pdf:
                    for page in pdf.pages:
                        # Extract text and find URLs
                        text = page.extract_text()
                        if text:
                            urls.update(self._extract_urls_from_text(text))
                        
                        # Extract from annotations (clickable links)
                        if hasattr(page, 'annots') and page.annots:
                            for annot in page.annots:
                                if 'uri' in annot and annot['uri']:
                                    urls.add(annot['uri'])
            
            elif PDF_LIBRARY == 'PyPDF2':
                # Fallback to PyPDF2
                import PyPDF2
                from io import BytesIO
                
                pdf_file = BytesIO(pdf_content)
                pdf_reader = PyPDF2.PdfReader(pdf_file)
                
                for page in pdf_reader.pages:
                    # Extract text
                    text = page.extract_text()
                    if text:
                        urls.update(self._extract_urls_from_text(text))
                    
                    # Extract from annotations/links
                    if '/Annots' in page:
                        for annot in page['/Annots']:
                            obj = annot.get_object()
                            if '/A' in obj and '/URI' in obj['/A']:
                                uri = obj['/A']['/URI']
                                # Handle bytes
                                if isinstance(uri, bytes):
                                    uri = uri.decode('utf-8', errors='ignore')
                                urls.add(uri)
        
        except Exception as e:
            # Silently skip PDFs that can't be processed
            # print(f"DEBUG: PDF extraction error: {e}")
            pass
        
        return urls
    
    def _extract_urls_from_docx(self, docx_content: bytes) -> Set[str]:
        """Extract URLs from DOCX content."""
        urls = set()
        
        if not DOCX_SUPPORT:
            return urls
        
        try:
            doc = docx.Document(BytesIO(docx_content))
            
            # Extract from paragraphs
            for para in doc.paragraphs:
                urls.update(self._extract_urls_from_text(para.text))
            
            # Extract from hyperlinks
            for rel in doc.part.rels.values():
                if "hyperlink" in rel.reltype:
                    urls.add(rel.target_ref)
        
        except Exception as e:
            # Silently skip DOCX files that can't be processed
            pass
        
        return urls
    
    def _analyze_url_patterns(self, urls: Set[str], results: Dict):
        """Analyze URLs for shortened links, HTTP usage, and IP addresses."""
        
        for url in urls:
            domain = self._extract_domain(url)
            
            # Check for shortened URLs
            if domain and domain in self.url_shorteners:
                results['shortened_urls'].append({
                    'url': url,
                    'domain': domain,
                    'shortener': domain
                })
            
            # Check for HTTP (non-secure)
            if url.lower().startswith('http://'):
                results['http_urls'].append({
                    'url': url,
                    'domain': domain
                })
            
            # Check for IP-based URLs
            if domain and self.ip_pattern.match(domain):
                results['ip_based_urls'].append({
                    'url': url,
                    'ip': domain
                })
    
    # ============================================================================
    # PATCH 5: Update _generate_statistics to include new metrics
    # ============================================================================

    def _generate_statistics(self, results: Dict) -> Dict:
        """Generate statistics about extracted domains - REFACTORED"""
        all_urls = results.get('all_urls', [])
        
        # Extract unique domains
        unique_domains = set(u.get('domain') for u in all_urls if u.get('domain'))
        
        stats = {
            # Basic counts
            'total_urls': len(all_urls),
            'unique_domains': len(unique_domains),
            
            # Other extraction features
            'attachment_links': len(results.get('attachment_domains', [])),
            'qr_code_links': len(results.get('qr_code_domains', [])),
            
            # URL property counts (from all_urls)
            'shortened_count': sum(1 for u in all_urls if u.get('is_shortened', False)),
            'http_count': sum(1 for u in all_urls if u.get('is_http', False)),
            'https_count': sum(1 for u in all_urls if u.get('is_https', False)),
            'ip_based_count': sum(1 for u in all_urls if u.get('is_ip_based', False)),
            'high_value_count': sum(1 for u in all_urls if u.get('is_high_value_domain', False)),
            'social_media_count': sum(1 for u in all_urls if u.get('is_social_media', False)),
        }
        
        return stats
    
    def _calculate_capped_score(self, count: int, per_link_penalty: int, cap: int) -> int:
        """
        Calculate capped penalty score (FIX 3).
        
        Args:
            count: Number of mismatches
            per_link_penalty: Penalty per link
            cap: Maximum total penalty
            
        Returns:
            Capped score
        """
        raw_score = count * per_link_penalty
        return min(raw_score, cap)
        
    # ============================================================================
    # PATCH 1: Add redirect detection method
    # ============================================================================

    def detect_redirect_url(self, url: str) -> bool:
        """
        Detect if URL is a redirect link (Point 9.2)
        
        Redirect patterns commonly used in phishing:
        - Query parameters: ?redirect=, ?url=, ?goto=, ?link=
        - Path components: /redirect/, /goto/, /redir/
        
        Args:
            url: URL to check
            
        Returns:
            True if URL appears to be a redirect, False otherwise
            
        Examples:
            >>> detect_redirect_url("http://site.com?redirect=http://evil.com")
            True
            >>> detect_redirect_url("http://site.com/redirect/target")
            True
            >>> detect_redirect_url("http://site.com/page")
            False
        """
        if not url:
            return False
        
        # Redirect patterns to check
        redirect_patterns = [
            # Query parameter redirects
            r'[?&](redirect|url|goto|link|target|destination|redir|forward|next|continue|return)=',
            # Path-based redirects
            r'/redirect/',
            r'/goto/',
            r'/redir/',
            r'/forward/',
            r'/link/',
            r'/out/',
            r'/away/',
            r'/external/',
        ]
        
        url_lower = url.lower()
        for pattern in redirect_patterns:
            if re.search(pattern, url_lower):
                return True
        
        return False

    def _extract_base_domain_safe(self, domain: str) -> str:
        """
        Extract base domain with fallback support.
        
        Uses global tldextract if available, otherwise returns lowercase domain.
        This is a centralized method to ensure consistent base domain extraction.
        
        Args:
            domain: Domain to extract base from (e.g., 'url.jobstreet.com')
            
        Returns:
            Base domain (e.g., 'jobstreet.com') or lowercase domain as fallback
            
        Examples:
            >>> _extract_base_domain_safe('url.jobstreet.com')
            'jobstreet.com'
            >>> _extract_base_domain_safe('mail.google.com')
            'google.com'
        """
        if not domain:
            return ''
        
        if TLDEXTRACT_AVAILABLE:
            try:
                extracted = tldextract.extract(domain)
                return f"{extracted.domain}.{extracted.suffix}".lower()
            except Exception:
                # If extraction fails for any reason, fallback to lowercase
                return domain.lower()
        else:
            # Fallback when tldextract not available
            return domain.lower()

    def is_social_media_domain(self, domain: str) -> bool:
        """
        Check if domain is a social media platform (FIX 4).
        
        Args:
            domain: Domain to check
            
        Returns:
            True if social media domain, False otherwise
        """
        if not domain:
            return False
        
        # Extract base domain
        if TLDEXTRACT_AVAILABLE:
            try:
                extracted = tldextract.extract(domain)
                base_domain = f"{extracted.domain}.{extracted.suffix}".lower()
            except Exception:
                # Fallback: just lowercase
                base_domain = domain.lower()
        else:
            # Fallback: just lowercase
            base_domain = domain.lower()
        
        return base_domain in self.social_media_domains

    def analyze_high_value_domain_links(self, from_domain: str, 
                                        click_links: List[Dict],
                                        unsubscribe_links: List[Dict]) -> Dict:
        """
        Special analysis for high-value domains (banks, PayPal, financial institutions).
        
        For these domains, any critical action link (login, verify, payment) not going 
        to the same domain or using URL shorteners is a CRITICAL red flag.
        
        Legitimate banks and PayPal NEVER:
        - Use URL shorteners (bit.ly, shortn.me, etc.) for login/account links
        - Link to external domains for critical account actions
        - Ask you to verify/login via shortened links
        
        Args:
            from_domain: The From header domain
            click_links: List of click-request link dictionaries
            unsubscribe_links: List of unsubscribe link dictionaries
            
        Returns:
            Dictionary containing:
            {
                'is_high_value_domain': bool,
                'critical_action_link_mismatch': bool,
                'action_link_uses_shortener': bool,
                'action_link_count': int,
                'suspicious_action_links': List[Dict],
                'risk_score': int
            }
        """
        # Extract base domain of sender
        from_base = self._extract_base_domain_safe(from_domain)
        
        # Check if this is a high-value domain
        is_high_value = from_base in self.HIGH_VALUE_DOMAINS
        
        if not is_high_value:
            # Not a high-value domain, return neutral result
            return {
                'is_high_value_domain': False,
                'critical_action_link_mismatch': False,
                'action_link_uses_shortener': False,
                'action_link_count': 0,
                'suspicious_action_links': [],
                'risk_score': 0
            }
        
        # This IS a high-value domain - analyze all links carefully
        suspicious_links = []
        has_shortener = False
        has_mismatch = False
        action_link_count = 0
        
        # Analyze click-request links
        for link in click_links:
            link_domain = link.get('domain', '')
            link_url = link.get('url', '')
            link_text = link.get('text', '')
            
            if not link_domain or not link_text:
                continue
            
            # Check if this is a critical action link
            is_critical_action = any(
                keyword in link_text.lower() 
                for keyword in self.critical_action_keywords
            )
            
            if not is_critical_action:
                continue  # Skip non-critical links
            
            action_link_count += 1
            
            # Extract base domain of link
            link_base = self._extract_base_domain_safe(link_domain)
            
            # Check 1: Is it a URL shortener?
            if link_base in self.url_shorteners:
                has_shortener = True
                suspicious_links.append({
                    'url': link_url[:100],  # Truncate for safety
                    'text': link_text[:50],
                    'domain': link_domain,
                    'reason': f'URL shortener ({link_base}) used for critical action',
                    'severity': 'CRITICAL'
                })
            
            # Check 2: Does link domain match From domain?
            elif link_base != from_base:
                has_mismatch = True
                suspicious_links.append({
                    'url': link_url[:100],
                    'text': link_text[:50],
                    'domain': link_domain,
                    'reason': f'Critical action links to {link_base}, not {from_base}',
                    'severity': 'CRITICAL'
                })
        
        # Calculate risk score
        risk_score = 0
        if has_shortener:
            risk_score += 30  # CRITICAL - shortener for critical action
        if has_mismatch:
            risk_score += 25  # CRITICAL - action link to different domain
        
        return {
            'is_high_value_domain': True,
            'critical_action_link_mismatch': has_mismatch,
            'action_link_uses_shortener': has_shortener,
            'action_link_count': action_link_count,
            'suspicious_action_links': suspicious_links,
            'risk_score': risk_score,
            'from_domain': from_base
        }

    # ============================================================================
    # PATCH 2: Add domain matching method
    # ============================================================================

    def check_link_domain_matches_sender(self, link_domain: str, from_domain: str,
                                         replyto_domain: Optional[str] = None,
                                         returnpath_domain: Optional[str] = None) -> Dict[str, bool]:
        """
        Check if link domain matches sender domains (Point 9.1)
        
        Validates that critical links (unsubscribe, click-request) come from
        the same domain as the sender, which is expected in legitimate emails.
        
        Args:
            link_domain: Domain extracted from the link
            from_domain: From header domain
            replyto_domain: Reply-To header domain (if exists)
            returnpath_domain: Return-Path header domain (if exists)
            
        Returns:
            Dictionary with matching flags:
                - matches_from: Link domain matches From domain
                - matches_replyto: Link domain matches Reply-To domain
                - matches_returnpath: Link domain matches Return-Path domain
                - matches_any_sender: Link matches at least one sender domain
                
        Example:
            >>> check_link_domain_matches_sender(
            ...     'company.com', 'company.com', 'replies.company.com', 'bounce.company.com'
            ... )
            {'matches_from': True, 'matches_replyto': True, 'matches_returnpath': True, 'matches_any_sender': True}
        """
        def extract_base(domain):
            """Helper to extract base domain"""
            if not domain:
                return None
            
            if TLDEXTRACT_AVAILABLE:
                try:
                    extracted = tldextract.extract(domain)
                    return f"{extracted.domain}.{extracted.suffix}"
                except Exception as e:
                    # If extraction fails, fall back to lowercase
                    return domain.lower()
            else:
                # Fallback when tldextract not available
                return domain.lower()
        
        # Extract base domains for comparison
        link_base = extract_base(link_domain)
        from_base = extract_base(from_domain)
        replyto_base = extract_base(replyto_domain) if replyto_domain else None
        returnpath_base = extract_base(returnpath_domain) if returnpath_domain else None
        
        # FIX 4: Check if it's social media (always considered legitimate)
        is_social_media = self.is_social_media_domain(link_domain)
        
        # Check matches
        matches_from = (link_base == from_base) if link_base and from_base else False
        matches_replyto = (link_base == replyto_base) if link_base and replyto_base else False
        matches_returnpath = (link_base == returnpath_base) if link_base and returnpath_base else False
        
        # Match any sender domain OR social media (social media always matches)
        matches_any = matches_from or matches_replyto or matches_returnpath or is_social_media
        
        return {
            'matches_from': matches_from,
            'matches_replyto': matches_replyto,
            'matches_returnpath': matches_returnpath,
            'matches_any_sender': matches_any,
            'is_social_media': is_social_media  # NEW field
        }

    # ============================================================================
    # PATCH 3: Add link analysis method
    # ============================================================================

    def analyze_link_characteristics(self, url: str, domain: str, 
                                     from_domain: Optional[str] = None,
                                     replyto_domain: Optional[str] = None,
                                     returnpath_domain: Optional[str] = None) -> Dict:
        """
        Comprehensive analysis of link characteristics (Points 9.1 & 9.2)
        
        Analyzes a single link for:
        - Domain matching with sender
        - Shortened URL
        - HTTP (non-secure)
        - IP-based URL
        - Redirect URL
        
        Args:
            url: The URL to analyze
            domain: Domain extracted from the URL
            from_domain: From header domain (for matching)
            replyto_domain: Reply-To domain (for matching)
            returnpath_domain: Return-Path domain (for matching)
            
        Returns:
            Dictionary with complete link analysis
        """
        analysis = {
            'url': url,
            'domain': domain,
            # Suspicious types (Point 9.2)
            'is_shortened': domain in self.url_shorteners if domain else False,
            'is_http': url.lower().startswith('http://'),
            'is_ip_based': bool(self.ip_pattern.match(domain)) if domain else False,
            'is_redirect': self.detect_redirect_url(url),
        }
        
        # Domain matching (Point 9.1)
        if from_domain:
            match_analysis = self.check_link_domain_matches_sender(
                domain, from_domain, replyto_domain, returnpath_domain
            )
            analysis.update(match_analysis)
        else:
            analysis.update({
                'matches_from': None,
                'matches_replyto': None,
                'matches_returnpath': None,
                'matches_any_sender': None
            })
        
        return analysis

    def print_results(self, results: Dict):
        """Pretty print the extraction results."""
        print("\n" + "="*80)
        print("EMAIL DOMAIN EXTRACTION RESULTS")
        print("="*80)
        
        print(f"\n📊 STATISTICS:")
        for key, value in results['statistics'].items():
            print(f"  {key.replace('_', ' ').title()}: {value}")
        
        print(f"\n🔗 UNSUBSCRIBE DOMAINS ({len(results['unsubscribe_domains'])}):")
        for item in results['unsubscribe_domains'][:5]:  # Show first 5
            print(f"  - {item['domain']}: {item['url']}")
        
        print(f"\n👆 CLICK REQUEST DOMAINS ({len(results['click_request_domains'])}):")
        for item in results['click_request_domains'][:5]:
            print(f"  - {item['domain']}: {item['url']}")
        
        print(f"\n🌐 OTHER DOMAINS ({len(results['other_domains'])}):")
        for item in results['other_domains'][:5]:
            print(f"  - {item['domain']}: {item['url']}")
        
        if results['shortened_urls']:
            print(f"\n🔗 SHORTENED URLs ({len(results['shortened_urls'])}):")
            for item in results['shortened_urls']:
                print(f"  - {item['shortener']}: {item['url']}")
        
        if results['http_urls']:
            print(f"\n⚠️  HTTP (Non-Secure) URLs ({len(results['http_urls'])}):")
            for item in results['http_urls'][:5]:
                print(f"  - {item['url']}")
        
        if results['ip_based_urls']:
            print(f"\n🔢 IP-BASED URLs ({len(results['ip_based_urls'])}):")
            for item in results['ip_based_urls']:
                print(f"  - {item['ip']}: {item['url']}")
        
        if results['qr_code_domains']:
            print(f"\n📱 QR CODE DOMAINS ({len(results['qr_code_domains'])}):")
            for item in results['qr_code_domains']:
                print(f"  - {item['domain']}: {item['url']}")
        
        if results['attachment_domains']:
            print(f"\n📎 ATTACHMENT DOMAINS ({len(results['attachment_domains'])}):")
            for item in results['attachment_domains'][:5]:
                print(f"  - {item['domain']} (from {item['filename']}): {item['url']}")
        
        print("\n" + "="*80)


# Example usage
if __name__ == "__main__":
    extractor = EmailDomainExtractor()
    
    print("=" * 80)
    print("IMPROVED Email Domain Extractor - Points 9.1 & 9.2")
    print("=" * 80)
    print("\nNEW FEATURES:")
    print("  ✓ Redirect URL detection")
    print("  ✓ Link domain matching with sender")
    print("  ✓ Comprehensive link analysis (unsubscribe + click-request)")
    print("\nIMPROVEMENTS:")
    print("  ✓ Point 9.1: Check if links match From/Reply-To/Return-Path")
    print("  ✓ Point 9.2: Detect shortened/HTTP/IP/redirect in critical links")
    print("=" * 80)
    
    # Example usage with sender domains
    eml_file = "example_email.eml"
    
    try:
        # Extract with sender domain validation
        results = extractor.extract_domains_from_eml(
            eml_file,
            from_domain='company.com',
            replyto_domain='replies.company.com',
            returnpath_domain='bounce.company.com'
        )
        
        # Check unsubscribe link analysis
        print(f"\n📊 Unsubscribe Links Analyzed: {len(results['unsubscribe_domain_analysis'])}")
        for analysis in results['unsubscribe_domain_analysis']:
            print(f"\n  URL: {analysis['url'][:60]}...")
            print(f"  Domain: {analysis['domain']}")
            print(f"  Matches sender: {analysis.get('matches_any_sender')}")
            print(f"  Is shortened: {analysis.get('is_shortened')}")
            print(f"  Is HTTP: {analysis.get('is_http')}")
            print(f"  Is redirect: {analysis.get('is_redirect')}")
            
            # Risk assessment
            risk_score = 0
            if not analysis.get('matches_any_sender'):
                risk_score += 5
            if analysis.get('is_shortened'):
                risk_score += 6
            if analysis.get('is_http'):
                risk_score += 3
            if analysis.get('is_redirect'):
                risk_score += 5
            
            print(f"  Risk Score: {risk_score} {'⚠️ SUSPICIOUS' if risk_score > 5 else '✓ OK'}")
        
        # Statistics
        stats = results['statistics']
        print(f"\n📈 STATISTICS:")
        print(f"  Suspicious unsubscribe links:")
        print(f"    - Shortened: {stats.get('unsubscribe_shortened', 0)}")
        print(f"    - HTTP: {stats.get('unsubscribe_http', 0)}")
        print(f"    - Redirect: {stats.get('unsubscribe_redirect', 0)}")
        print(f"    - Domain mismatch: {stats.get('unsubscribe_domain_mismatch', 0)}")
        
    except FileNotFoundError:
        print(f"\n❌ Email file '{eml_file}' not found.")
        print("\nTo use:")
        print("  results = extractor.extract_domains_from_eml('email.eml',")
        print("                                               from_domain='sender.com')")
