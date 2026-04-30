"""
HTML Analysis Feature Extractor
=================================

Extracts HTML structural and image-related features that capture two
distinct phishing patterns:

1. PROTOCOL EFFORT ASYMMETRY — disproportionate structural complexity
   relative to visible content (lots of HTML machinery hiding very
   little legitimate-looking text).

2. IMAGE-BASED CONTENT DELIVERY — the email's information is carried
   primarily in images rather than text, which bypasses text-based
   content analysis (screenshot phishing, image-dominant layout).

Features extracted (all Category 1 — era-stable):
  --- Structural effort ---
  html_to_visible_text_ratio      raw HTML bytes / visible text chars
  max_dom_depth                   maximum nesting depth of any HTML element
  css_class_entropy               Shannon entropy of CSS class name set
  empty_container_ratio           empty divs/tds / total containers
  br_run_max                      longest run of consecutive <br> tags
  html_comment_count              number of <!-- --> comment blocks

  --- Image signals ---
  inline_image_count              visible inline images (excl. tracking pixels)
  estimated_image_area            sum of width*height across visible images
  image_to_text_ratio             estimated_image_area / (visible_chars * 100)
  single_large_image_with_minimal_text  bool: 1 large image + <200 visible chars
  image_filename_entropy          avg Shannon entropy of img filenames
  image_filename_max_length       longest img filename (excl. extension)
  image_filename_has_digit_run    any filename has 6+ consecutive digits
  image_extension_mismatch        bool: file extension ≠ content-type in src
  image_src_is_data_uri           any img uses data: URI (unusual in marketing)
  image_hosted_on_free_platform   count of imgs hosted on free/generic platforms
  image_alt_matches_cta_bool      any img alt text matches a CTA keyword
  image_alt_text_entropy          avg Shannon entropy of non-empty alt texts
  image_alt_empty_ratio           fraction of visible images with empty alt
  image_src_domain_matches_from_ratio  fraction of img domains matching sender

Author: Email Security Analysis System
"""

import math
import re
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse

try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False


# ---------------------------------------------------------------------------
# Free / generic image hosting platforms
# Not in existing databases — maintained here.
# ---------------------------------------------------------------------------
_FREE_IMAGE_HOSTS: Set[str] = {
    # Dedicated image hosting
    'imgur.com', 'i.imgur.com',
    'postimages.org', 'postimg.cc', 'i.postimg.cc',
    'imgbb.com', 'ibb.co', 'i.ibb.co',
    'tinypic.com',
    'imageshack.com', 'imageshack.us',
    'photobucket.com',
    'flickr.com', 'staticflickr.com',
    'prnt.sc', 'prntscr.com',        # Lightshot (screenshot service)
    'gyazo.com', 'i.gyazo.com',
    'snipboard.io',
    'screenshotmachine.com',
    # Generic cloud storage used as image host
    'i.redd.it',
    'pbs.twimg.com',                  # Twitter CDN (not brand-owned email img)
    'media.giphy.com', 'giphy.com',
}

# CTA keywords for alt-text matching (subset of taxonomy)
_CTA_ALT_KEYWORDS = frozenset([
    'click', 'verify', 'confirm', 'update', 'login', 'sign in', 'signin',
    'access', 'activate', 'review', 'check', 'view', 'open', 'download',
    'reset', 'restore', 'secure', 'validate', 'authenticate',
])

# Filename patterns that suggest screenshots or auto-generated random names
_SCREENSHOT_PATTERNS = re.compile(
    r'screenshot|screen.?shot|capture|snap\d|screen\d',
    re.IGNORECASE
)
_LONG_HEX_PATTERN = re.compile(r'[0-9a-f]{12,}', re.IGNORECASE)
_DIGIT_RUN_PATTERN = re.compile(r'\d{6,}')


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    prob = {c: s.count(c) / len(s) for c in set(s)}
    return -sum(p * math.log2(p) for p in prob.values())


def _extract_filename(src: str) -> str:
    """Extract filename (without extension) from a URL or data URI src."""
    if src.startswith('data:'):
        return ''
    try:
        path = urlparse(src).path
        filename = path.rstrip('/').split('/')[-1]
        # Remove extension
        if '.' in filename:
            filename = filename.rsplit('.', 1)[0]
        return filename
    except Exception:
        return ''


def _extract_extension(src: str) -> str:
    """Extract file extension from src URL."""
    if src.startswith('data:'):
        return ''
    try:
        path = urlparse(src).path
        if '.' in path:
            return path.rsplit('.', 1)[-1].lower().split('?')[0]
        return ''
    except Exception:
        return ''


def _extract_img_domain(src: str) -> str:
    """Extract base domain (no subdomain) from image src URL."""
    if src.startswith('data:') or src.startswith('cid:'):
        return ''
    try:
        parsed = urlparse(src if '://' in src else 'https://' + src)
        parts = parsed.netloc.split('.')
        if len(parts) >= 2:
            return '.'.join(parts[-2:]).lower()
        return parsed.netloc.lower()
    except Exception:
        return ''


def _is_tracking_pixel(tag) -> bool:
    """Return True if an <img> tag looks like a tracking pixel (1x1 or 0x0)."""
    w = str(tag.get('width', ''))
    h = str(tag.get('height', ''))
    if w in ('0', '1') and h in ('0', '1'):
        return True
    src = tag.get('src', '')
    if src.startswith('data:image') and len(src) < 200:
        return True
    return False


def _dom_depth(soup) -> int:
    """Compute maximum DOM nesting depth."""
    def _depth(tag, d):
        if not hasattr(tag, 'children'):
            return d
        max_child = d
        for child in tag.children:
            if hasattr(child, 'children'):
                max_child = max(max_child, _depth(child, d + 1))
        return max_child
    return _depth(soup, 0)


# ---------------------------------------------------------------------------
# Main extractor
# ---------------------------------------------------------------------------

class HtmlAnalysisExtractor:
    """
    Extracts HTML structural and image features from email HTML content.

    Usage:
        extractor = HtmlAnalysisExtractor(from_base_domain='paypal.com')
        features = extractor.extract(html_body='<html>...')
        # or
        features = extractor.extract(
            html_body='...',
            visible_text='...',    # pre-computed by EmailContentFeatureExtractor
        )
    """

    def __init__(self, from_base_domain: str = '',
                 free_hosting_checker=None):
        """
        Args:
            from_base_domain:     Base domain of the sender (e.g. 'paypal.com')
                                  Used for image_src_domain_matches_from_ratio.
            free_hosting_checker: Optional callable(domain) -> bool.
                                  If provided, used instead of built-in list.
                                  Typically BrandDatabase.is_free_hosting(domain).
        """
        self.from_base_domain = from_base_domain.lower()
        self._free_hosting_checker = free_hosting_checker

    def extract(self,
                html_body: str,
                visible_text: str = '',
                raw_html_bytes: Optional[bytes] = None) -> Dict:
        """
        Extract HTML structural and image features.

        Args:
            html_body:       Raw HTML content of the email body
            visible_text:    Pre-computed visible text (from
                             EmailContentFeatureExtractor). If empty,
                             estimated from HTML.
            raw_html_bytes:  Optional — used only for byte-level ratio.
        """
        if not BS4_AVAILABLE:
            return self._empty_features(
                error='beautifulsoup4 not installed'
            )
        if not html_body:
            return self._empty_features()

        try:
            soup = BeautifulSoup(html_body, 'html.parser')
            return self._compute_features(
                soup, html_body, visible_text, raw_html_bytes
            )
        except Exception as e:
            return self._empty_features(error=str(e))

    # ------------------------------------------------------------------
    # Internal implementation
    # ------------------------------------------------------------------

    def _compute_features(self, soup, html_body: str,
                           visible_text: str,
                           raw_bytes: Optional[bytes]) -> Dict:
        features: Dict = {}

        # ----------------------------------------------------------------
        # 1. Structural effort
        # ----------------------------------------------------------------
        html_byte_len = len(raw_bytes) if raw_bytes else len(html_body.encode('utf-8'))
        visible_chars = len(visible_text) if visible_text else len(
            soup.get_text(strip=True)
        )
        features['html_to_visible_text_ratio'] = (
            html_byte_len / max(visible_chars, 1)
        )
        features['max_dom_depth'] = _dom_depth(soup)

        # CSS class entropy
        all_classes: List[str] = []
        for tag in soup.find_all(True):
            cls = tag.get('class', [])
            if isinstance(cls, list):
                all_classes.extend(cls)
        if all_classes:
            features['css_class_entropy'] = _shannon_entropy(
                ' '.join(all_classes)
            )
        else:
            features['css_class_entropy'] = 0.0

        # Empty container ratio
        container_tags = soup.find_all(['div', 'td', 'th', 'span', 'p'])
        empty_count = sum(
            1 for t in container_tags
            if not t.get_text(strip=True) and not t.find('img')
        )
        features['empty_container_ratio'] = (
            empty_count / max(len(container_tags), 1)
        )

        # Max consecutive <br> run
        features['br_run_max'] = self._max_br_run(soup)

        # HTML comment count
        import bs4
        features['html_comment_count'] = len(
            soup.find_all(string=lambda t: isinstance(t, bs4.Comment))
        )

        # ----------------------------------------------------------------
        # 2. Image signals
        # ----------------------------------------------------------------
        visible_imgs = [
            img for img in soup.find_all('img')
            if not _is_tracking_pixel(img)
        ]
        features['inline_image_count'] = len(visible_imgs)

        # Estimated image area
        total_area = 0
        for img in visible_imgs:
            try:
                w = int(img.get('width', 300))
                h = int(img.get('height', 200))
                total_area += w * h
            except (ValueError, TypeError):
                total_area += 300 * 200  # default estimate

        features['estimated_image_area'] = total_area
        features['image_to_text_ratio'] = total_area / max(visible_chars * 100, 1)
        features['single_large_image_with_minimal_text'] = (
            len(visible_imgs) == 1
            and total_area > 100_000
            and visible_chars < 200
        )

        # Filename features
        filenames = [
            _extract_filename(img.get('src', ''))
            for img in visible_imgs
            if img.get('src', '') and not img['src'].startswith('data:')
        ]
        filenames = [f for f in filenames if f]

        if filenames:
            entropies = [_shannon_entropy(f) for f in filenames]
            features['image_filename_entropy'] = (
                sum(entropies) / len(entropies)
            )
            features['image_filename_max_length'] = max(len(f) for f in filenames)
            features['image_filename_has_digit_run'] = any(
                _DIGIT_RUN_PATTERN.search(f) for f in filenames
            )
        else:
            features['image_filename_entropy'] = 0.0
            features['image_filename_max_length'] = 0
            features['image_filename_has_digit_run'] = False

        # Extension / content-type mismatch (best-effort from src attribute)
        features['image_extension_mismatch'] = self._check_extension_mismatch(
            visible_imgs
        )

        # data: URI images
        features['image_src_is_data_uri'] = any(
            img.get('src', '').startswith('data:') for img in visible_imgs
        )

        # Free platform hosting
        features['image_hosted_on_free_platform'] = (
            self._count_free_platform_images(visible_imgs)
        )

        # Alt text CTA matching
        alt_texts = [
            img.get('alt', '').strip() for img in visible_imgs
        ]
        non_empty_alts = [a for a in alt_texts if a]
        features['image_alt_matches_cta_bool'] = any(
            any(kw in alt.lower() for kw in _CTA_ALT_KEYWORDS)
            for alt in non_empty_alts
        )
        if non_empty_alts:
            features['image_alt_text_entropy'] = sum(
                _shannon_entropy(a) for a in non_empty_alts
            ) / len(non_empty_alts)
        else:
            features['image_alt_text_entropy'] = 0.0

        features['image_alt_empty_ratio'] = (
            (len(visible_imgs) - len(non_empty_alts)) / max(len(visible_imgs), 1)
        )

        # Image src domain vs sender domain
        features['image_src_domain_matches_from_ratio'] = (
            self._src_domain_match_ratio(visible_imgs)
        )

        features['extraction_error'] = None
        return features

    def _max_br_run(self, soup) -> int:
        """Find the maximum run of consecutive <br> tags."""
        max_run = 0
        current_run = 0
        for element in soup.recursiveChildGenerator():
            if hasattr(element, 'name') and element.name == 'br':
                current_run += 1
                max_run = max(max_run, current_run)
            elif hasattr(element, 'name') and element.name is not None:
                current_run = 0
        return max_run

    def _check_extension_mismatch(self, imgs) -> bool:
        """
        Check if any image src has an extension that mismatches the URL's
        apparent content type. Best-effort: compares extension to common
        known mappings.
        """
        ext_types = {
            'jpg': 'jpeg', 'jpeg': 'jpeg', 'png': 'png',
            'gif': 'gif', 'webp': 'webp', 'svg': 'svg',
        }
        for img in imgs:
            src = img.get('src', '')
            if not src or src.startswith('data:'):
                continue
            ext = _extract_extension(src)
            if not ext:
                continue
            # If extension is a known image type but URL contains
            # a conflicting type indicator, flag it
            if ext in ext_types:
                other_types = [v for k, v in ext_types.items() if k != ext]
                src_lower = src.lower()
                if any(f'.{t}?' in src_lower or f'.{t}/' in src_lower
                       for t in other_types):
                    return True
        return False

    def _count_free_platform_images(self, imgs) -> int:
        """Count images hosted on free/generic platforms."""
        count = 0
        for img in imgs:
            src = img.get('src', '')
            if not src or src.startswith('data:') or src.startswith('cid:'):
                continue
            domain = _extract_img_domain(src)
            if not domain:
                continue
            if self._free_hosting_checker:
                try:
                    result = self._free_hosting_checker(domain)
                    if isinstance(result, dict):
                        if result.get('is_free_hosting'):
                            count += 1
                    elif result:
                        count += 1
                except Exception:
                    pass
            else:
                if domain in _FREE_IMAGE_HOSTS:
                    count += 1
        return count

    def _src_domain_match_ratio(self, imgs) -> float:
        """Fraction of image src domains matching the sender's base domain."""
        if not self.from_base_domain or not imgs:
            return 0.0
        domains = [_extract_img_domain(img.get('src', '')) for img in imgs]
        domains = [d for d in domains if d]
        if not domains:
            return 0.0
        matches = sum(1 for d in domains if d == self.from_base_domain)
        return matches / len(domains)

    @staticmethod
    def _empty_features(error: str = '') -> Dict:
        return {
            'html_to_visible_text_ratio': 0.0,
            'max_dom_depth': 0,
            'css_class_entropy': 0.0,
            'empty_container_ratio': 0.0,
            'br_run_max': 0,
            'html_comment_count': 0,
            'inline_image_count': 0,
            'estimated_image_area': 0,
            'image_to_text_ratio': 0.0,
            'single_large_image_with_minimal_text': False,
            'image_filename_entropy': 0.0,
            'image_filename_max_length': 0,
            'image_filename_has_digit_run': False,
            'image_extension_mismatch': False,
            'image_src_is_data_uri': False,
            'image_hosted_on_free_platform': 0,
            'image_alt_matches_cta_bool': False,
            'image_alt_text_entropy': 0.0,
            'image_alt_empty_ratio': 0.0,
            'image_src_domain_matches_from_ratio': 0.0,
            'extraction_error': error,
        }
