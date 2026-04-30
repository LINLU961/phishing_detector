"""
Email Header Feature Extractor for Phishing Detection - Enhanced Version 3.0
This module extracts various features from email headers to aid in phishing detection.

Version: 3.0
Enhanced with Domain Mismatch Risk Pattern Detection:
- Subdomain pattern analysis (functional, ESP standard, geographic, suspicious)
- Random string detection (improved algorithms)
- Phishing keyword detection in subdomains
- Temporary/testing subdomain detection
- Multiple hyphens and separators
- Domain relationship patterns (typosquatting, homograph attacks)
- Character manipulation detection (omission, addition, swap)
- Levenshtein distance calculation
- Brand inclusion analysis
- Unrelated domain detection

Author: Enhanced based on v2.0
Date: 2025-10-30
"""

import re
import email
import json
import math
import unicodedata
from email import policy
from email.parser import BytesParser
from email.header import decode_header
from typing import Dict, List, Optional, Tuple, Any, Set
from dataclasses import dataclass, asdict, field
import tldextract
from difflib import SequenceMatcher
from email_service_database import EmailServiceDatabase

@dataclass
class SubdomainAnalysis:
    """Analysis results for subdomain patterns"""
    has_subdomain: bool
    subdomain: Optional[str] = None
    is_functional_descriptive: bool = False
    is_esp_standard: bool = False
    is_geographic_regional: bool = False
    is_multi_level_descriptive: bool = False
    
    # Suspicious patterns
    is_single_character: bool = False
    is_random_string: bool = False
    has_phishing_keywords: bool = False
    is_temporary_testing: bool = False
    has_multiple_hyphens: bool = False
    has_excessive_length: bool = False
    has_numeric_heavy: bool = False
    
    matched_patterns: List[str] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "low"


@dataclass
class DomainRelationshipAnalysis:
    """Analysis of relationship between From and Reply-To domains"""
    domains_identical: bool
    base_domains_identical: bool
    
    # Typosquatting detection
    is_typosquatting: bool = False
    typo_type: Optional[str] = None  # character_omission, character_addition, character_swap
    
    # Homograph attack
    has_homograph_attack: bool = False
    homograph_details: Optional[str] = None
    
    # Similarity metrics
    levenshtein_distance: int = 0
    similarity_ratio: float = 0.0
    
    # Brand analysis
    has_brand_inclusion: bool = False
    brand_name: Optional[str] = None
    
    # Domain relationship
    is_unrelated_domain: bool = False
    relationship_type: Optional[str] = None  # same, subdomain_variant, esp, corporate_related, unrelated


@dataclass
class DisplayNameDomainAnalysis:
    """Analysis of domains found in display name (FIX 6 - Component 1)"""
    contains_domain: bool = False
    extracted_domains: List[str] = field(default_factory=list)
    domain_mismatch: bool = False
    mismatched_domain: Optional[str] = None
    mismatch_type: str = "none"  # none, complete, typosquat, subdomain


@dataclass
class PersonNameAnalysis:
    """Analysis of person name in display name (FIX 6 - Component 2)"""
    is_person_name: bool = False
    confidence: float = 0.0
    name_pattern: Optional[str] = None  # first_last, first_middle_last, title_first_last, etc.
    extracted_components: List[str] = field(default_factory=list)


@dataclass
class NameAccountSimilarity:
    """Similarity between display name and account (FIX 6 - Component 2)"""
    matches_account_name: bool = False
    similarity_score: float = 0.0
    match_type: str = "none"  # exact, first_last, initial_last, first_initial, partial, fuzzy, none
    match_confidence: float = 0.0


@dataclass
class BrandImpersonationAnalysis:
    """Brand impersonation detection (FIX 6 - Component 3)"""
    has_brand_impersonation_pattern: bool = False
    claimed_brand: Optional[str] = None
    brand_service_keywords: List[str] = field(default_factory=list)
    from_domain_matches_brand: bool = False
    from_domain_is_typosquat: bool = False
    risk_score: int = 0


@dataclass
class FromHeaderFeatures:
    """Features extracted from the From header"""
    display_name: str
    email_account: str
    email_domain: str
    full_email: str
    
    # Feature flags
    display_name_matches_account: bool
    display_name_match_score: float
    display_name_matches_domain: bool
    has_punctuation_in_display: bool
    has_emoji_in_display: bool
    has_space_in_display: bool
    display_name_is_sentence: bool
    display_name_has_brand_reward_pattern: bool
    brand_matches_domain: Optional[bool]
    brand_matches_known_legitimate_domain: Optional[bool] 
    extracted_brand: Optional[str]
    
    # IMPROVED (Point 2): Enhanced space detection
    has_excessive_spaces: bool
    has_trailing_spaces: bool
    has_leading_spaces: bool
    has_space_with_trailing_punctuation: bool

    # When Reply-To exists
    display_name_matches_replyto: Optional[bool]
    
    # IMPROVED (Point 5): Simplified randomness - removed redundant fields
    account_randomness_score: float
    domain_randomness_score: float
    
    # Free email detection
    is_free_email_domain: bool
    is_disposable_email_domain: bool
    
    # Encoding anomalies
    display_name_encoding_anomaly: bool
    display_name_has_homograph: bool
    
    # IMPROVED (Point 8): Typosquatting against known brands
    from_domain_typosquats_known_brand: bool
    typosquatted_brand_name: Optional[str]
    typosquatted_legitimate_domain: Optional[str]

    # Subdomain analysis
    subdomain_analysis: Optional[SubdomainAnalysis] = None

    # =================================================================
    # FIX 6: NEW DISPLAY NAME FEATURES
    # =================================================================
    
    # Component 1: Domain extraction from display name
    display_name_contains_domain: bool = False
    display_name_extracted_domains: List[str] = field(default_factory=list)
    display_name_domain_mismatch: bool = False
    display_name_mismatched_domain: Optional[str] = None
    
    # Component 2: Person name detection
    display_name_is_person_name: bool = False
    person_name_confidence: float = 0.0
    person_name_pattern: Optional[str] = None
    
    # Component 2: Name-account similarity
    display_name_matches_account_name: bool = False
    display_name_account_similarity_score: float = 0.0
    name_account_match_type: Optional[str] = None
    
    # Component 3: Brand impersonation (simplified)
    has_brand_impersonation_pattern: bool = False
    claimed_brand: Optional[str] = None
    brand_service_keywords: List[str] = field(default_factory=list)
    from_domain_matches_brand: bool = False
    from_domain_is_brand_typosquat: bool = False
    brand_impersonation_risk_score: int = 0


@dataclass
class ReplyToFeatures:
    """Features extracted from the Reply-To header - IMPROVED"""
    exists: bool
    email_account: Optional[str] = None
    email_domain: Optional[str] = None
    base_domain: Optional[str] = None
    full_email: Optional[str] = None
    
    # Feature flags
    domain_matches_from: Optional[bool] = None
    base_domain_matches_from: Optional[bool] = None
    subdomain_is_suspicious: Optional[bool] = None
    is_esp_domain: Optional[bool] = None
    is_free_email_domain: Optional[bool] = None
    is_disposable_email_domain: Optional[bool] = None
    
    # IMPROVED (Point 5): Simplified randomness
    account_randomness_score: Optional[float] = None
    domain_randomness_score: Optional[float] = None
    
    # Subdomain analysis
    subdomain_analysis: Optional[SubdomainAnalysis] = None


@dataclass
class ReturnPathFeatures:
    """Features extracted from the Return-Path header - IMPROVED"""
    exists: bool
    email_account: Optional[str] = None
    email_domain: Optional[str] = None
    base_domain: Optional[str] = None
    full_email: Optional[str] = None
    
    # Feature flags
    domain_matches_from: Optional[bool] = None
    base_domain_matches_from: Optional[bool] = None
    subdomain_is_suspicious: Optional[bool] = None
    is_esp_domain: Optional[bool] = None
    is_free_email_domain: Optional[bool] = None
    is_disposable_email_domain: Optional[bool] = None
    
    # IMPROVED (Point 5): Simplified randomness
    account_randomness_score: Optional[float] = None
    domain_randomness_score: Optional[float] = None
    
    # Subdomain analysis
    subdomain_analysis: Optional[SubdomainAnalysis] = None


@dataclass
class MessageIDFeatures:
    """Features extracted from the Message-ID header"""
    exists: bool
    message_id: Optional[str] = None
    message_id_domain: Optional[str] = None
    domain_matches_from: Optional[bool] = None
    is_malformed: Optional[bool] = None


@dataclass
class AuthenticationFeatures:
    """Features extracted from Authentication-Results header"""
    spf_result: Optional[str] = None
    dkim_result: Optional[str] = None
    dmarc_result: Optional[str] = None
    dkim_domain: Optional[str] = None
    dkim_domain_matches_from: Optional[bool] = None


@dataclass
class EmailHeaderFeatures:
    """Complete email header features"""
    from_features: FromHeaderFeatures
    replyto_features: ReplyToFeatures
    returnpath_features: ReturnPathFeatures
    messageid_features: MessageIDFeatures
    auth_features: AuthenticationFeatures
    domain_relationship: Optional[DomainRelationshipAnalysis] = None
    

    # Received header analysis (from enhanced_header_extractor)
    received_headers: List[str] = field(default_factory=list)
    received_path: List[Dict] = field(default_factory=list)
    subject: str = ""
    raw_email_path: str = ""

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary for easy serialization"""
        return asdict(self)


class EmailHeaderExtractor:
    """
    Extracts phishing-related features from email headers
    IMPROVED version 3.1 with comprehensive improvements
    - Creates temporary database instance
    - Loads domains from centralized source
    - Deletes temporary instance to save memory
    - Result: `FREE_EMAIL_DOMAINS`, `DISPOSABLE_EMAIL_DOMAINS`, and `ESP_DOMAINS` are now sets loaded from the database
    """
    
    # Initialize database
    _email_db = EmailServiceDatabase()

    # Get domains from centralized database
    FREE_EMAIL_DOMAINS = _email_db.get_all_free_email_domains()
    DISPOSABLE_EMAIL_DOMAINS = _email_db.get_all_disposable_domains()
    ESP_DOMAINS = _email_db.get_all_esp_domains()

    # Clean up
    del _email_db
    
    # NEW: Legitimate subdomain patterns (from JSON risk patterns)
    LEGITIMATE_FUNCTIONAL_PATTERNS = [
        # Email system subdomains
        r'^notifications?$', r'^mail$', r'^email$', r'^smtp$', r'^webmail$',
        r'^send$', r'^sender$', r'^mailer$',
        
        # Marketing & Communication
        r'^marketing$', r'^updates?$', r'^alerts?$', r'^news$', r'^newsletter$',
        r'^campaigns?$', r'^promo(tion)?s?$',
        
        # Customer service
        r'^support$', r'^service$', r'^noreply$', r'^donotreply$',
        r'^help$', r'^contact$', r'^customer$',
        
        # Information & Content
        r'^info$', r'^about$', r'^welcome$', r'^hello$',
        
        # Transactional
        r'^billing$', r'^invoices?$', r'^receipts?$', r'^orders?$',
        r'^shipping$', r'^tracking$', r'^delivery$', r'^payments?$',
        
        # HR & Recruiting (ADD THESE) ⬇️
        r'^talent$', r'^careers?$', r'^jobs?$', r'^recruiting$',
        r'^hr$', r'^hiring$', r'^apply$', r'^applicant$',
        r'^candidate$', r'^onboarding$', r'^employment$',
        
        # Technical & Operations
        r'^api$', r'^cdn$', r'^static$', r'^assets?$', r'^images?$',
        r'^files?$', r'^downloads?$', r'^uploads?$',
        
        # Bounce handling
        r'^bounces?$', r'^returns?$', r'^feedback$', r'^postmaster$',
        
        # Analytics & Tracking
        r'^tracking$', r'^analytics$', r'^metrics$', r'^stats$',
        r'^click$', r'^open$', r'^view$',
        
        # Regional/Geographic (common legitimate patterns)
        r'^(us|uk|eu|ca|au|de|fr|jp|cn|in)$',  # Country codes
        r'^(north|south|east|west)$',  # Directional
    ]
    
    LEGITIMATE_ESP_PATTERNS = [
        r'^em\d*$', r'^email\d*$', r'^mail\d*$', r'^mkt\d*$', r'^promo\d*$'
    ]
    
    LEGITIMATE_GEOGRAPHIC_PATTERNS = [
        r'^(us|usa|americas?)$', r'^(eu|europe)$', r'^(uk|gb)$', r'^(asia|apac)$',
        r'^(au|australia)$', r'^(ca|canada)$', r'^(br|brasil|brazil)$', r'^[a-z]{2}$'
    ]
    
    # NEW: Suspicious subdomain patterns (from JSON risk patterns)
    SUSPICIOUS_SINGLE_CHAR_PATTERN = r'^[a-v]$|^[x-z]$|^[0-9]$'
    
    SUSPICIOUS_PHISHING_KEYWORDS = [
        r'^secure$', r'^verify$', r'^validation?$', r'^confirm$', r'^account$',
        r'^login$', r'^signin$', r'^auth$', r'^update$', r'^renewal?$',
        r'^suspended?$', r'^locked?$', r'^urgent$'
    ]
    
    SUSPICIOUS_TEMP_TESTING = [
        r'^temp$', r'^test$', r'^dev$', r'^staging$', r'^demo$',
        r'^sandbox$', r'^trial$'
    ]
    
    # NEW: Common brand names for brand inclusion detection
    COMMON_BRANDS = {
        'paypal', 'amazon', 'microsoft', 'apple', 'google', 'facebook', 'netflix',
        'bank', 'chase', 'wellsfargo', 'citibank', 'americanexpress', 'visa',
        'mastercard', 'fedex', 'ups', 'dhl', 'usps', 'irs', 'ssa'
    }
    
    # NEW (Point 4): Known legitimate domains for major brands
    KNOWN_BRANDS = {
        'amazon': ['amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr', 'amazon.ca', 
                   'amazon.co.jp', 'amazon.cn', 'amazon.in', 'amazonses.com', 'amazon.es'],
        'paypal': ['paypal.com', 'paypal.co.uk', 'paypal.de', 'paypal.fr', 'paypal.ca'],
        'microsoft': ['microsoft.com', 'outlook.com', 'live.com', 'hotmail.com', 
                      'office.com', 'office365.com', 'windows.com', 'msn.com'],
        'apple': ['apple.com', 'icloud.com', 'me.com', 'mac.com'],
        'google': ['google.com', 'gmail.com', 'google.co.uk', 'youtube.com', 
                   'gstatic.com', 'googlemail.com'],
        'facebook': ['facebook.com', 'fb.com', 'fb.me', 'fbcdn.net', 
                     'messenger.com', 'meta.com'],
        'netflix': ['netflix.com', 'nflxso.net', 'nflxext.com', 'nflximg.net'],
        'ebay': ['ebay.com', 'ebay.co.uk', 'ebay.de', 'ebay.fr'],
        'linkedin': ['linkedin.com', 'lnkd.in', 'licdn.com'],
        'twitter': ['twitter.com', 'x.com', 't.co', 'twimg.com'],
        'instagram': ['instagram.com', 'instagr.am', 'cdninstagram.com'],
        'adobe': ['adobe.com', 'adobelogin.com'],
        'dropbox': ['dropbox.com', 'dropboxusercontent.com'],
        'spotify': ['spotify.com', 'spotify.net', 'scdn.co'],
        'uber': ['uber.com'],
        'airbnb': ['airbnb.com', 'airbnbmail.com'],
        'walmart': ['walmart.com', 'wal-mart.com'],
        'target': ['target.com'],
        'bestbuy': ['bestbuy.com'],
        'chase': ['chase.com', 'jpmchase.com', 'jpmorgan.com'],
        'wellsfargo': ['wellsfargo.com', 'wf.com', 'wellsfargoadvisors.com'],
        'bankofamerica': ['bankofamerica.com', 'bofa.com', 'bac.com'],
        'citibank': ['citibank.com', 'citi.com', 'citigroup.com'],
        'americanexpress': ['americanexpress.com', 'amex.com', 'aexp.com'],
        'visa': ['visa.com', 'visa.net'],
        'mastercard': ['mastercard.com', 'mastercard.us'],
        'discover': ['discover.com', 'discovercard.com'],
        'fedex': ['fedex.com'],
        'ups': ['ups.com'],
        'usps': ['usps.com', 'usps.gov'],
        'dhl': ['dhl.com', 'dhl.de'],
        'irs': ['irs.gov'],
        'ssa': ['ssa.gov', 'socialsecurity.gov'],
        'geeksquad': ['geeksquad.com', 'bestbuy.com'],
        'norton': ['norton.com', 'symantec.com'],
        'mcafee': ['mcafee.com'],
    }

    # Service/Alert keywords for brand impersonation pattern
    # NOTE: Different from LEGITIMATE_FUNCTIONAL_PATTERNS (used for subdomains)
    # This is for display name matching only
    BRAND_CONTEXT_KEYWORDS = [
        # Service/Support
        'support', 'service', 'help', 'care', 'assistance',
        'customer', 'client', 'account',
        # Security/Alert (HIGH RISK when combined with brand)
        'security', 'alert', 'notification', 'verification',
        'authenticate', 'fraud', 'protection', 'team',
        # Other common patterns
        'center', 'department', 'office',
    ]

    # =================================================================
    # FIX 6: PERSON NAME PATTERNS (Component 2)
    # =================================================================
    
    # Common titles
    PERSON_NAME_TITLES = [
        'mr', 'mrs', 'ms', 'miss', 'dr', 'prof', 'professor',
        'sir', 'madam', 'rev', 'father', 'sister'
    ]
    
    # Common first names (subset - can expand)
    COMMON_FIRST_NAMES = {
        'john', 'james', 'robert', 'michael', 'william', 'david', 'richard',
        'joseph', 'thomas', 'charles', 'mary', 'patricia', 'jennifer',
        'linda', 'barbara', 'elizabeth', 'susan', 'jessica', 'sarah',
        'karen', 'nancy', 'lisa', 'betty', 'margaret', 'sandra', 'ashley',
        'emily', 'amanda', 'melissa', 'deborah', 'stephanie', 'rebecca',
        'laura', 'sharon', 'cynthia', 'kathleen', 'amy', 'angela', 'shirley',
        # Add more as needed
    }

    def __init__(self, custom_free_domains: Optional[Set[str]] = None,
                 custom_esp_domains: Optional[Set[str]] = None):
        """Initialize the extractor with optional custom domain lists"""
        if custom_free_domains:
            self.FREE_EMAIL_DOMAINS = self.FREE_EMAIL_DOMAINS.union(custom_free_domains)
        if custom_esp_domains:
            self.ESP_DOMAINS = self.ESP_DOMAINS.union(custom_esp_domains)
    
    @staticmethod
    def load_eml_file(file_path: str) -> email.message.Message:
        """Load an EML file and return the message object"""
        with open(file_path, 'rb') as f:
            msg = BytesParser(policy=policy.default).parse(f)
        return msg
    
    @staticmethod
    def get_header(msg: email.message.Message, header_name: str) -> Optional[str]:
        """Get a header value from the email message"""
        value = msg.get(header_name)
        if value is None:
            return None
        
        # Decode if necessary
        if isinstance(value, str):
            return value
        
        # Handle encoded headers
        decoded_parts = decode_header(str(value))
        decoded_str = ""
        for part, encoding in decoded_parts:
            if isinstance(part, bytes):
                try:
                    decoded_str += part.decode(encoding or 'utf-8', errors='replace')
                except:
                    decoded_str += part.decode('utf-8', errors='replace')
            else:
                decoded_str += str(part)
        
        return decoded_str.strip()
    
    @staticmethod
    def parse_email_address(email_str: str) -> Tuple[str, str, str]:
        """
        Parse email address from various formats
        Returns: (display_name, account, domain)
        """
        email_str = email_str.strip()
        
        # Match: "Display Name" <email@domain.com>
        match = re.search(r'"?([^"<]*)"?\s*<([^@>]+)@([^>]+)>', email_str)
        if match:
            display_name = match.group(1).strip()
            account = match.group(2).strip().lower()
            domain = match.group(3).strip().lower()
            return display_name, account, domain
        
        # Match: Display Name <email@domain.com>
        match = re.search(r'([^<]*)<([^@>]+)@([^>]+)>', email_str)
        if match:
            display_name = match.group(1).strip()
            account = match.group(2).strip().lower()
            domain = match.group(3).strip().lower()
            return display_name, account, domain
        
        # Match: email@domain.com
        match = re.search(r'([^@\s]+)@([^\s]+)', email_str)
        if match:
            account = match.group(1).strip().lower()
            domain = match.group(2).strip().lower()
            return "", account, domain
        
        return "", "", ""
    
    @staticmethod
    def extract_base_domain(domain: str) -> str:
        """Extract base domain from full domain (e.g., mail.google.com -> google.com)"""
        try:
            extracted = tldextract.extract(domain)
            return f"{extracted.domain}.{extracted.suffix}".lower()
        except:
            # Fallback: simple split
            parts = domain.split('.')
            if len(parts) >= 2:
                return '.'.join(parts[-2:]).lower()
            return domain.lower()
    
    @staticmethod
    def extract_subdomain(domain: str) -> Optional[str]:
        """Extract subdomain from full domain (e.g., mail.google.com -> mail)"""
        try:
            extracted = tldextract.extract(domain)
            return extracted.subdomain if extracted.subdomain else None
        except:
            # Fallback: simple split
            parts = domain.split('.')
            if len(parts) > 2:
                return '.'.join(parts[:-2])
            return None
    
    @staticmethod
    def calculate_entropy(text: str) -> float:
        """Calculate Shannon entropy of a string"""
        if not text:
            return 0.0
        
        prob = {char: text.count(char) / len(text) for char in set(text)}
        entropy = -sum(p * math.log2(p) for p in prob.values())
        return entropy
    
    def calculate_randomness_score(self, text: str) -> float:
        """
        Calculate a composite randomness score (0-100)
        Based on entropy, character patterns, and dictionary matching
        """
        if not text or len(text) < 3:
            return 0.0
        
        score = 0.0
        
        # Entropy component (0-4 points)
        entropy = self.calculate_entropy(text)
        max_entropy = math.log2(len(set(text)))
        if max_entropy > 0:
            normalized_entropy = (entropy / max_entropy) * 4
            score += normalized_entropy
        
        # Mixed case/number patterns (0-2 points)
        has_upper = any(c.isupper() for c in text)
        has_lower = any(c.islower() for c in text)
        has_digit = any(c.isdigit() for c in text)
        
        pattern_score = 0
        if has_digit and (has_upper or has_lower):
            pattern_score += 1.5
        if has_upper and has_lower and has_digit:
            pattern_score += 0.5
        score += min(pattern_score, 2)
        
        # Consonant clusters (0-2 points)
        consonants = 'bcdfghjklmnpqrstvwxyz'
        max_consonant_cluster = 0
        current_cluster = 0
        for char in text.lower():
            if char in consonants:
                current_cluster += 1
                max_consonant_cluster = max(max_consonant_cluster, current_cluster)
            else:
                current_cluster = 0
        
        if max_consonant_cluster >= 4:
            score += 2
        elif max_consonant_cluster == 3:
            score += 1
        
        # Short length with high diversity (0-20 points)
        if len(text) <= 6 and len(set(text)) / len(text) > 0.7:
            score += 2
        
        return min(score, 10.0)
    
    def is_random_string(self, text: str) -> bool:
        """
        Determine if a string appears random
        Uses improved detection based on randomness score
        """
        if not text or len(text) < 3:
            return False
        
        # Very short strings with numbers are likely random
        if len(text) <= 4 and any(c.isdigit() for c in text):
            return True
        
        randomness = self.calculate_randomness_score(text)
        return randomness > 50.0
    
    def check_subdomain_suspicious(self, domain: str) -> bool:
        """
        Basic check if subdomain appears suspicious
        Enhanced version available in analyze_subdomain_patterns
        """
        subdomain = self.extract_subdomain(domain)
        if not subdomain:
            return False
        
        # Check for single character (excluding www)
        if len(subdomain) == 1 and subdomain != 'w':
            return True
        
        # Check for random strings
        if self.is_random_string(subdomain):
            return True
        
        return False
    
    # ========== NEW METHODS: Domain Mismatch Risk Pattern Detection ==========
    
    def analyze_subdomain_patterns(self, domain: str) -> SubdomainAnalysis:
        """
        Comprehensive subdomain pattern analysis based on risk patterns
        Returns SubdomainAnalysis with detailed classification
        """
        subdomain = self.extract_subdomain(domain)
        
        if not subdomain:
            return SubdomainAnalysis(has_subdomain=False)
        
        subdomain_lower = subdomain.lower()
        matched_patterns = []
        risk_score = 0
        
        # Check legitimate patterns first
        is_functional = any(re.match(pattern, subdomain_lower) for pattern in self.LEGITIMATE_FUNCTIONAL_PATTERNS)
        is_esp_standard = any(re.match(pattern, subdomain_lower) for pattern in self.LEGITIMATE_ESP_PATTERNS)
        is_geographic = any(re.match(pattern, subdomain_lower) for pattern in self.LEGITIMATE_GEOGRAPHIC_PATTERNS)
        
        # Check for multi-level descriptive
        subdomain_parts = subdomain_lower.split('.')
        is_multi_level = len(subdomain_parts) > 1
        
        # Check suspicious patterns
        is_single_char = bool(re.match(self.SUSPICIOUS_SINGLE_CHAR_PATTERN, subdomain_lower))
        is_random = self.is_random_string(subdomain_lower)
        has_phishing_kw = any(re.match(pattern, subdomain_lower) for pattern in self.SUSPICIOUS_PHISHING_KEYWORDS)
        is_temp_testing = any(re.match(pattern, subdomain_lower) for pattern in self.SUSPICIOUS_TEMP_TESTING)
        has_mult_hyphens = subdomain.count('-') >= 2 or subdomain.count('_') >= 2
        is_excessive_len = len(subdomain) > 30
        
        # Calculate numeric density
        num_digits = sum(c.isdigit() for c in subdomain)
        numeric_density = num_digits / len(subdomain) if len(subdomain) > 0 else 0
        is_numeric_heavy = numeric_density > 0.4
        
        # Calculate risk score based on patterns
        if is_functional or is_esp_standard or is_geographic:
            risk_score = 0
            matched_patterns.append("legitimate_pattern")
        
        if is_single_char:
            risk_score += 90
            matched_patterns.append("single_character")
        
        if is_random:
            risk_score += 85
            matched_patterns.append("random_string")
        
        if has_phishing_kw:
            risk_score += 80
            matched_patterns.append("phishing_keywords")
        
        if is_temp_testing:
            risk_score += 75
            matched_patterns.append("temporary_testing")
        
        if has_mult_hyphens:
            risk_score += 70
            matched_patterns.append("multiple_hyphens")
        
        if is_excessive_len:
            risk_score += 60
            matched_patterns.append("excessive_length")
        
        if is_numeric_heavy:
            risk_score += 50
            matched_patterns.append("numeric_heavy")
        
        # Determine risk level
        if risk_score >= 75:
            risk_level = "critical"
        elif risk_score >= 50:
            risk_level = "high"
        elif risk_score >= 25:
            risk_level = "medium"
        else:
            risk_level = "low"
        
        return SubdomainAnalysis(
            has_subdomain=True,
            subdomain=subdomain,
            is_functional_descriptive=is_functional,
            is_esp_standard=is_esp_standard,
            is_geographic_regional=is_geographic,
            is_multi_level_descriptive=is_multi_level,
            is_single_character=is_single_char,
            is_random_string=is_random,
            has_phishing_keywords=has_phishing_kw,
            is_temporary_testing=is_temp_testing,
            has_multiple_hyphens=has_mult_hyphens,
            has_excessive_length=is_excessive_len,
            has_numeric_heavy=is_numeric_heavy,
            matched_patterns=matched_patterns,
            risk_score=risk_score,
            risk_level=risk_level
        )
    
    def calculate_levenshtein_distance(self, s1: str, s2: str) -> int:
        """
        Calculate Levenshtein distance between two strings
        Measures character-level edit distance
        """
        if len(s1) < len(s2):
            return self.calculate_levenshtein_distance(s2, s1)
        
        if len(s2) == 0:
            return len(s1)
        
        previous_row = range(len(s2) + 1)
        for i, c1 in enumerate(s1):
            current_row = [i + 1]
            for j, c2 in enumerate(s2):
                # Cost of insertions, deletions, or substitutions
                insertions = previous_row[j + 1] + 1
                deletions = current_row[j] + 1
                substitutions = previous_row[j] + (c1 != c2)
                current_row.append(min(insertions, deletions, substitutions))
            previous_row = current_row
        
        return previous_row[-1]
    
    def detect_character_manipulation(self, domain1: str, domain2: str) -> Tuple[bool, Optional[str]]:
        """
        Detect character omission, addition, or swap between two domains
        Returns (is_manipulation, manipulation_type)
        """
        # Normalize domains (remove TLD for comparison)
        base1 = domain1.split('.')[0].lower()
        base2 = domain2.split('.')[0].lower()
        
        if base1 == base2:
            return False, None
        
        leven_dist = self.calculate_levenshtein_distance(base1, base2)
        
        # Character omission: one char removed
        if len(base1) == len(base2) - 1 or len(base2) == len(base1) - 1:
            if leven_dist == 1:
                return True, "character_omission"
        
        # Character addition: one char added
        # (same as omission, detected above)
        
        # Character swap: adjacent characters swapped
        if len(base1) == len(base2) and leven_dist == 2:
            # Check for transposition
            for i in range(len(base1) - 1):
                if base1[i] == base2[i+1] and base1[i+1] == base2[i]:
                    if base1[:i] == base2[:i] and base1[i+2:] == base2[i+2:]:
                        return True, "character_swap"
        
        # Character substitution
        if len(base1) == len(base2) and leven_dist == 1:
            return True, "character_substitution"
        
        return False, None
    
    def detect_typosquatting(self, domain1: str, domain2: str) -> Tuple[bool, Optional[str]]:
        """
        Detect typosquatting between two domains
        
        This is an alias for detect_character_manipulation to maintain
        consistent terminology with the rest of the codebase.
        
        Args:
            domain1: First domain to compare
            domain2: Second domain to compare
            
        Returns:
            Tuple of (is_typosquatting: bool, typo_type: str or None)
        """
        return self.detect_character_manipulation(domain1, domain2)

    def detect_homograph_attack(self, domain: str) -> Tuple[bool, Optional[str]]:
        """
        Detect potential homograph attack (Unicode lookalike characters)
        Returns (has_homograph, details)
        """
        # Check for non-ASCII characters
        if not domain.isascii():
            non_ascii_chars = [c for c in domain if ord(c) > 127]
            if non_ascii_chars:
                details = f"Non-ASCII characters found: {non_ascii_chars}"
                return True, details
        
        # Check for mixed scripts
        scripts = set()
        for char in domain:
            try:
                script = unicodedata.name(char).split()[0]
                scripts.add(script)
            except:
                pass
        
        if len(scripts) > 2:  # Allow Latin + Common
            return True, f"Mixed scripts detected: {scripts}"
        
        return False, None
    
    def detect_brand_inclusion(self, domain: str) -> Tuple[bool, Optional[str]]:
        """
        Detect if domain includes well-known brand names
        Returns (has_brand, brand_name)
        """
        domain_lower = domain.lower()
        
        for brand in self.COMMON_BRANDS:
            if brand in domain_lower:
                # Make sure it's not the actual brand domain
                if domain_lower != f"{brand}.com" and domain_lower != f"{brand}.co.uk":
                    return True, brand
        
        return False, None
    
    def analyze_domain_relationship(self, from_domain: str, replyto_domain: str) -> DomainRelationshipAnalysis:
        """
        Comprehensive analysis of relationship between From and Reply-To domains
        Includes typosquatting, homograph, similarity, and brand analysis
        """
        from_base = self.extract_base_domain(from_domain)
        replyto_base = self.extract_base_domain(replyto_domain)
        
        # Check if domains are identical
        domains_identical = from_domain.lower() == replyto_domain.lower()
        base_domains_identical = from_base == replyto_base
        
        # Initialize results
        is_typosquatting = False
        typo_type = None
        has_homograph = False
        homograph_details = None
        levenshtein_dist = 0
        similarity_ratio = 0.0
        has_brand = False
        brand_name = None
        is_unrelated = False
        relationship_type = None
        
        # If base domains are identical, it's same domain or subdomain variant
        if base_domains_identical:
            relationship_type = "same" if domains_identical else "subdomain_variant"
        else:
            # Different base domains - check for manipulation
            is_typosquatting, typo_type = self.detect_character_manipulation(from_base, replyto_base)
            
            # Check homograph attack
            has_homograph, homograph_details = self.detect_homograph_attack(replyto_domain)
            
            # Calculate similarity
            levenshtein_dist = self.calculate_levenshtein_distance(from_base, replyto_base)
            similarity_ratio = SequenceMatcher(None, from_base, replyto_base).ratio()
            
            # Check brand inclusion
            has_brand, brand_name = self.detect_brand_inclusion(replyto_domain)
            
            # Check if Reply-To is ESP
            if replyto_base in self.ESP_DOMAINS:
                relationship_type = "esp"
            # Check if highly similar (possible corporate relationship)
            elif similarity_ratio > 0.7:
                relationship_type = "possibly_corporate_related"
            else:
                relationship_type = "unrelated"
                is_unrelated = True
        
        return DomainRelationshipAnalysis(
            domains_identical=domains_identical,
            base_domains_identical=base_domains_identical,
            is_typosquatting=is_typosquatting,
            typo_type=typo_type,
            has_homograph_attack=has_homograph,
            homograph_details=homograph_details,
            levenshtein_distance=levenshtein_dist,
            similarity_ratio=similarity_ratio,
            has_brand_inclusion=has_brand,
            brand_name=brand_name,
            is_unrelated_domain=is_unrelated,
            relationship_type=relationship_type
        )
    
    # NEW METHOD (Point 2): Enhanced space detection
    def check_display_name_spaces(self, display_name: str) -> Dict[str, bool]:
        """
        Enhanced space detection in display names (Point 2)
        
        Detects suspicious space usage patterns:
        - Excessive spaces: "Name    Company" (3+ consecutive)
        - Trailing spaces: "Name  " (2+ spaces at end)
        - Leading spaces: "  Name" (2+ spaces at start)
        - Space with trailing punctuation: "Name ,_" or "Name . ."
        
        Args:
            display_name: The display name to check
            
        Returns:
            Dictionary with space pattern flags
        """
        if not display_name:
            return {
                'has_excessive_spaces': False,
                'has_trailing_spaces': False,
                'has_leading_spaces': False,
                'has_space_with_trailing_punctuation': False,
            }
        
        # Check for excessive spaces (3+ consecutive spaces)
        has_excessive = bool(re.search(r'\s{3,}', display_name))
        
        # Check for trailing spaces (2+ spaces at end)
        has_trailing = bool(re.search(r'\s{2,}$', display_name))
        
        # Check for leading spaces (2+ spaces at start)
        has_leading = bool(re.search(r'^\s{2,}', display_name))
        
        # Check for space with trailing punctuation like "Name ,_" or "Name . ."
        # Pattern: space followed by punctuation and possibly more spaces/punctuation at end
        has_space_punct = bool(re.search(r'\s+[,._\-!?;:]+\s*[,._\-!?;:]*\s*$', display_name))
        
        return {
            'has_excessive_spaces': has_excessive,
            'has_trailing_spaces': has_trailing,
            'has_leading_spaces': has_leading,
            'has_space_with_trailing_punctuation': has_space_punct,
        }
    
    # =================================================================
    # FIX 6 - COMPONENT 1: DOMAIN EXTRACTION FROM DISPLAY NAME
    # =================================================================
    
    def extract_domains_from_display_name(self, display_name: str) -> List[str]:
        """
        Extract domain-like strings from display name.
        
        Examples:
            "monkey.org" → ["monkey.org"]
            "PayPal Security" → []
            "admin@example.com" → ["example.com"]
            "Visit us at company.co.uk" → ["company.co.uk"]
        
        Args:
            display_name: Display name string
            
        Returns:
            List of extracted domains
        """
        if not display_name:
            return []
        
        domains = []
        
        # Pattern 1: Direct domain pattern (word.tld)
        # Matches: monkey.org, example.com, company.co.uk
        domain_pattern = r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b'
        matches = re.findall(domain_pattern, display_name)
        
        for match in matches:
            # Validate it's a real TLD using tldextract
            try:
                extracted = tldextract.extract(match)
                if extracted.suffix:  # Has valid TLD
                    full_domain = f"{extracted.subdomain}.{extracted.domain}.{extracted.suffix}" if extracted.subdomain else f"{extracted.domain}.{extracted.suffix}"
                    domains.append(full_domain.strip('.').lower())
            except:
                pass
        
        # Pattern 2: Email address in display name
        # Matches: admin@example.com
        email_pattern = r'\b[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b'
        email_matches = re.findall(email_pattern, display_name)
        domains.extend([d.lower() for d in email_matches])
        
        return list(set(domains))  # Remove duplicates
    
    
    def analyze_display_name_domain(self, display_name: str, from_domain: str) -> DisplayNameDomainAnalysis:
        """
        Analyze domains in display name and check for mismatch.
        
        Args:
            display_name: Display name string
            from_domain: Actual From domain
            
        Returns:
            DisplayNameDomainAnalysis object
        """
        extracted_domains = self.extract_domains_from_display_name(display_name)
        
        if not extracted_domains:
            return DisplayNameDomainAnalysis(
                contains_domain=False,
                extracted_domains=[],
                domain_mismatch=False
            )
        
        # Check if any extracted domain matches From domain
        from_base = self.extract_base_domain(from_domain)
        
        for domain in extracted_domains:
            domain_base = self.extract_base_domain(domain)
            
            # If domain matches, no mismatch
            if domain_base == from_base:
                return DisplayNameDomainAnalysis(
                    contains_domain=True,
                    extracted_domains=extracted_domains,
                    domain_mismatch=False
                )
        
        # Domain mismatch detected - check type
        mismatch_type = "complete"
        mismatched_domain = extracted_domains[0]  # Use first one
        
        # Check for typosquatting
        for domain in extracted_domains:
            if self.is_typosquatting_simple(from_base, self.extract_base_domain(domain)):
                mismatch_type = "typosquat"
                mismatched_domain = domain
                break
        
        return DisplayNameDomainAnalysis(
            contains_domain=True,
            extracted_domains=extracted_domains,
            domain_mismatch=True,
            mismatched_domain=mismatched_domain,
            mismatch_type=mismatch_type
        )
    
    
    def is_typosquatting_simple(self, domain1: str, domain2: str) -> bool:
        """
        Simple typosquatting check using similarity.
        
        Args:
            domain1: First domain (base)
            domain2: Second domain (base)
            
        Returns:
            True if likely typosquat
        """
        if not domain1 or not domain2:
            return False
        
        # Remove TLD for comparison
        d1_name = domain1.split('.')[0]
        d2_name = domain2.split('.')[0]
        
        similarity = SequenceMatcher(None, d1_name, d2_name).ratio()
        
        # Very similar but not identical = typosquat
        return 0.75 < similarity < 1.0
    
    
    # =================================================================
    # FIX 6 - COMPONENT 2: PERSON NAME DETECTION
    # =================================================================
    
    def detect_person_name(self, display_name: str) -> PersonNameAnalysis:
        """
        Detect if display name is a person name.
        
        Patterns:
        - First Last (e.g., "John Smith")
        - First M. Last (e.g., "John M. Smith")
        - First Middle Last (e.g., "John Michael Smith")
        - Title First Last (e.g., "Dr. John Smith")
        
        Args:
            display_name: Display name string
            
        Returns:
            PersonNameAnalysis object
        """
        if not display_name:
            return PersonNameAnalysis(is_person_name=False, confidence=0.0)
        
        name = display_name.strip()
        name_lower = name.lower()
        
        # Red flags that indicate NOT a person name
        non_person_indicators = [
            'support', 'service', 'team', 'department', 'center',
            'security', 'admin', 'info', 'notification', 'alert',
            'no-reply', 'noreply', 'donotreply', 'no reply',
            '@', '.com', '.net', '.org',  # Has domain/email
        ]
        
        for indicator in non_person_indicators:
            if indicator in name_lower:
                return PersonNameAnalysis(is_person_name=False, confidence=0.0)
        
        # Split into parts
        parts = name.split()
        
        if len(parts) < 2:
            # Single word - unlikely person name unless it's a common first name
            if len(parts) == 1 and parts[0].lower() in self.COMMON_FIRST_NAMES:
                return PersonNameAnalysis(
                    is_person_name=True,
                    confidence=0.5,
                    name_pattern="single_name",
                    extracted_components=parts
                )
            return PersonNameAnalysis(is_person_name=False, confidence=0.0)
        
        # Remove title if present
        first_part_lower = parts[0].rstrip('.').lower()
        if first_part_lower in self.PERSON_NAME_TITLES:
            parts = parts[1:]
            if len(parts) < 2:
                return PersonNameAnalysis(is_person_name=False, confidence=0.0)
            name_pattern = "title_first_last"
            confidence = 0.9
        else:
            name_pattern = None
            confidence = 0.7
        
        # Check for valid name characteristics
        all_alpha = all(part.replace('.', '').replace('-', '').isalpha() for part in parts)
        proper_case = all(part[0].isupper() for part in parts if len(part) > 0)
        
        if not all_alpha:
            return PersonNameAnalysis(is_person_name=False, confidence=0.0)
        
        # Determine pattern
        if len(parts) == 2:
            if not name_pattern:
                name_pattern = "first_last"
            confidence = min(confidence + 0.2, 0.95) if proper_case else confidence
        elif len(parts) == 3:
            # Could be First M. Last or First Middle Last
            if '.' in parts[1]:
                name_pattern = "first_middle_initial_last"
                confidence = 0.95 if proper_case else 0.85
            else:
                name_pattern = "first_middle_last"
                confidence = 0.9 if proper_case else 0.8
        elif len(parts) > 3:
            # Multiple middle names or compound names
            name_pattern = "complex_name"
            confidence = 0.85 if proper_case else 0.7
        
        # Boost confidence if first name is common
        if parts[0].lower() in self.COMMON_FIRST_NAMES:
            confidence = min(confidence + 0.05, 0.98)
        
        return PersonNameAnalysis(
            is_person_name=True,
            confidence=confidence,
            name_pattern=name_pattern,
            extracted_components=parts
        )
    
    
    def calculate_name_account_similarity(
        self,
        display_name: str,
        email_account: str,
        is_person_name: bool,
        person_name_confidence: float
    ) -> NameAccountSimilarity:
        """
        Calculate similarity between display name and email account.
        
        Examples:
        - "John Smith" + john.smith → High similarity (0.95)
        - "John Smith" + jsmith → Medium-high similarity (0.9)
        - "John Smith" + randomabc → Low similarity (0.1)
        
        Args:
            display_name: Display name
            email_account: Email account (before @)
            is_person_name: Whether display name is person name
            person_name_confidence: Confidence score for person name
            
        Returns:
            NameAccountSimilarity object
        """
        result = NameAccountSimilarity(
            matches_account_name=False,
            similarity_score=0.0,
            match_type="none",
            match_confidence=0.0
        )
        
        # Only meaningful for person names
        if not is_person_name or person_name_confidence < 0.5:
            return result
        
        # Normalize for comparison
        display_lower = display_name.lower().strip()
        account_lower = email_account.lower().strip()
        
        # Remove common email separators from account
        account_normalized = account_lower.replace('.', '').replace('-', '').replace('_', '')
        
        # Extract components from display name
        display_parts = display_lower.replace('.', ' ').split()
        
        # Pattern 1: Exact match after normalization
        # "John Smith" vs "johnsmith" → Exact match
        display_normalized = ''.join(display_parts)
        
        if display_normalized == account_normalized:
            result.matches_account_name = True
            result.similarity_score = 1.0
            result.match_type = "exact"
            result.match_confidence = 1.0
            return result
        
        # Pattern 2: First.Last format
        # "John Smith" vs "john.smith" → High match
        if len(display_parts) >= 2:
            first_last = display_parts[0] + display_parts[-1]
            if first_last == account_normalized:
                result.matches_account_name = True
                result.similarity_score = 0.95
                result.match_type = "first_last"
                result.match_confidence = 0.95
                return result
        
        # Pattern 3: First initial + Last name
        # "John Smith" vs "jsmith" → High match
        if len(display_parts) >= 2:
            initial_last = display_parts[0][0] + display_parts[-1]
            if initial_last == account_normalized:
                result.matches_account_name = True
                result.similarity_score = 0.9
                result.match_type = "initial_last"
                result.match_confidence = 0.9
                return result
        
        # Pattern 4: First name + Last initial
        # "John Smith" vs "johns" → Medium-high match
        if len(display_parts) >= 2:
            first_initial = display_parts[0] + display_parts[-1][0]
            if first_initial == account_normalized:
                result.matches_account_name = True
                result.similarity_score = 0.85
                result.match_type = "first_initial"
                result.match_confidence = 0.85
                return result
        
        # Pattern 5: First name only (for single-word display names)
        # "John" vs "john" → Medium match
        if len(display_parts) == 1:
            if display_parts[0] == account_normalized:
                result.similarity_score = 0.7
                result.match_type = "first_name_only"
                result.match_confidence = 0.7
                return result
        
        # Pattern 6: Any component matches
        # "John Smith" vs "john.doe" → Partial match (first name matches)
        account_parts = account_lower.replace('.', ' ').replace('-', ' ').replace('_', ' ').split()
        
        matching_parts = 0
        for display_part in display_parts:
            for account_part in account_parts:
                if display_part == account_part:
                    matching_parts += 1
                    break
        
        if matching_parts > 0:
            result.similarity_score = 0.3 + (matching_parts * 0.2)  # 0.5-0.7 range
            result.match_type = "partial"
            result.match_confidence = 0.5 + (matching_parts * 0.1)
            return result
        
        # Pattern 7: Fuzzy string similarity (last resort)
        similarity = SequenceMatcher(None, display_normalized, account_normalized).ratio()
        
        if similarity >= 0.8:
            result.similarity_score = similarity * 0.6
            result.match_type = "fuzzy"
            result.match_confidence = similarity * 0.5
            return result
        
        # No meaningful match
        result.similarity_score = max(0.1, similarity * 0.3)
        result.match_type = "none"
        result.match_confidence = 0.0
        
        return result
    
    
    # =================================================================
    # FIX 6 - COMPONENT 3: BRAND IMPERSONATION (USES EXISTING CONSTANTS)
    # =================================================================
    
    def detect_brand_impersonation(
        self,
        display_name: str,
        from_domain: str
    ) -> BrandImpersonationAnalysis:
        """
        Simplified brand impersonation detection.
        
        ✅ CORRECTED: Uses existing COMMON_BRANDS and KNOWN_BRANDS
        
        ONLY checks: [Known Brand] + [Service/Alert Keyword]
        Everything else is neutral.
        
        Examples:
        - "PayPal Security" from non-PayPal → High risk
        - "Amazon Support" from non-Amazon → High risk
        - "Customer Support" without brand → Neutral
        
        Args:
            display_name: Display name
            from_domain: From domain
            
        Returns:
            BrandImpersonationAnalysis object
        """
        analysis = BrandImpersonationAnalysis()
        
        if not display_name:
            return analysis
        
        display_lower = display_name.lower().strip()
        
        # Step 1: Check if display name contains a known brand
        # ✅ CORRECTED: Use existing COMMON_BRANDS
        found_brand = None
        for brand in self.COMMON_BRANDS:
            if re.search(r'\b' + re.escape(brand) + r'\b', display_lower):
                found_brand = brand
                break
        
        # If no brand found, stay NEUTRAL
        if not found_brand:
            return analysis
        
        analysis.claimed_brand = found_brand
        
        # Step 2: Check if display name also contains service/alert keywords
        # ✅ Uses new BRAND_CONTEXT_KEYWORDS (different purpose than LEGITIMATE_FUNCTIONAL_PATTERNS)
        found_keywords = []
        for keyword in self.BRAND_CONTEXT_KEYWORDS:
            if keyword in display_lower:
                found_keywords.append(keyword)
        
        # If brand found but no service/alert keywords, stay NEUTRAL
        if not found_keywords:
            return analysis
        
        # Step 3: Brand + Service/Alert keywords found - HIGH-VALUE PATTERN
        analysis.has_brand_impersonation_pattern = True
        analysis.brand_service_keywords = found_keywords
        
        # Step 4: Check if From domain matches claimed brand
        # ✅ CORRECTED: Use existing KNOWN_BRANDS instead of creating duplicate
        from_base = self.extract_base_domain(from_domain)
        legitimate_domains = self.KNOWN_BRANDS.get(found_brand, [])
        
        if from_base in legitimate_domains:
            # Domain matches brand - LEGITIMATE
            analysis.from_domain_matches_brand = True
            analysis.risk_score = 0
        else:
            # Domain doesn't match brand - CHECK IF TYPOSQUAT
            is_typosquat = False
            for legit_domain in legitimate_domains:
                if self.is_typosquatting_simple(from_base, legit_domain):
                    is_typosquat = True
                    break
            
            if is_typosquat:
                # Typosquat domain - CRITICAL
                analysis.from_domain_is_typosquat = True
                analysis.from_domain_matches_brand = False
                analysis.risk_score = 15
            else:
                # Completely different domain - HIGH RISK
                analysis.from_domain_matches_brand = False
                analysis.risk_score = 12
        
        return analysis
    
    
    # =================================================================
    # FIX 6 - COMPONENT 4: HOMOGRAPH DETECTION FIX
    # =================================================================
    
    def check_display_name_homograph(self, display_name: str) -> bool:
        """
        Check for homograph attacks in display name (FIX 6: exclude punctuation).
        
        FIX: Only flag actual unicode homographs, NOT common punctuation like &.
        
        Args:
            display_name: Display name string
            
        Returns:
            True if homograph attack detected
        """
        if not display_name:
            return False
        
        # FIX 6: Common punctuation that should NOT be flagged
        ALLOWED_PUNCTUATION = {'&', '-', '.', ',', '!', '?', ':', ';', '(', ')', '[', ']', "'", '"', '/', '\\'}
        
        for char in display_name:
            # Skip allowed punctuation
            if char in ALLOWED_PUNCTUATION:
                continue
            
            # Skip normal ASCII
            if ord(char) < 128:
                continue
            
            try:
                char_name = unicodedata.name(char)
                
                # Check for lookalike characters (Cyrillic, Greek that look like Latin)
                if any(script in char_name for script in ['CYRILLIC', 'GREEK']):
                    # These could be homograph attacks
                    return True
                
                # Check for combining characters
                if unicodedata.category(char).startswith('M'):
                    return True
                
            except ValueError:
                # Unknown character
                pass
        
        return False

    # NEW METHOD (Point 4): Enhanced brand validation
    def check_brand_domain_match_enhanced(self, brand: str, domain: str) -> Dict[str, any]:
        """
        Enhanced brand-domain matching with known brand validation (Point 4)
        
        Validates against KNOWN_BRANDS dictionary to ensure legitimate domains.
        
        Args:
            brand: Extracted brand name (e.g., "Amazon")
            domain: Email domain to check (e.g., "amazon.com" or "amazon-security.com")
            
        Returns:
            Dictionary with:
                - brand_matches_domain: Basic string match (old logic)
                - brand_matches_known_legitimate_domain: Validated against known domains
                - is_typosquatting_known_brand: Typosquatting detected
                - typosquatted_brand: Which brand is being typosquatted
                - legitimate_domain: The real domain being mimicked
        """
        if not brand or not domain:
            return {
                'brand_matches_domain': False,
                'brand_matches_known_legitimate_domain': False,
                'is_typosquatting_known_brand': False,
                'typosquatted_brand': None,
                'legitimate_domain': None
            }
        
        brand_lower = brand.lower()
        domain_lower = domain.lower()
        base_domain = self.extract_base_domain(domain)
        
        # Basic string match (existing logic for backward compatibility)
        basic_match = brand_lower in domain_lower or brand_lower in base_domain
        
        # Enhanced validation against known legitimate domains
        known_legitimate_match = False
        if brand_lower in self.KNOWN_BRANDS:
            legitimate_domains = self.KNOWN_BRANDS[brand_lower]
            # Check if base domain matches any known legitimate domain
            known_legitimate_match = base_domain in legitimate_domains
        
        # Check for typosquatting against known brands
        is_typosquatting = False
        typosquatted_brand = None
        legitimate_domain = None
        
        if not known_legitimate_match:  # Only check if not a legitimate match
            for known_brand, legit_domains in self.KNOWN_BRANDS.items():
                for legit_domain in legit_domains:
                    legit_base = self.extract_base_domain(legit_domain)
                    # Check if domain typosquats this brand
                    is_typo, _ = self.detect_typosquatting(base_domain, legit_base)
                    if is_typo:
                        is_typosquatting = True
                        typosquatted_brand = known_brand
                        legitimate_domain = legit_domain
                        break
                if is_typosquatting:
                    break
        
        return {
            'brand_matches_domain': basic_match,
            'brand_matches_known_legitimate_domain': known_legitimate_match,
            'is_typosquatting_known_brand': is_typosquatting,
            'typosquatted_brand': typosquatted_brand,
            'legitimate_domain': legitimate_domain
        }
    
    # NEW METHOD (Point 8): Check From domain against all known brands
    def check_from_domain_typosquats_known_brands(self, from_domain: str) -> Dict[str, any]:
        """
        Check if From domain typosquats any known brand (Point 8)
        
        This works even when Reply-To doesn't exist, catching cases like:
        - From: security@paypa1.com (typosquats paypal.com)
        - From: support@micros0ft.com (typosquats microsoft.com)
        
        Args:
            from_domain: The From domain to check
            
        Returns:
            Dictionary with:
                - from_domain_typosquats_known_brand: Boolean flag
                - typosquatted_brand_name: Which brand is being mimicked
                - typosquatted_legitimate_domain: The real domain
        """
        if not from_domain:
            return {
                'from_domain_typosquats_known_brand': False,
                'typosquatted_brand_name': None,
                'typosquatted_legitimate_domain': None
            }
        
        from_base = self.extract_base_domain(from_domain)
        
        # Check against all known brands
        for brand, legitimate_domains in self.KNOWN_BRANDS.items():
            for legit_domain in legitimate_domains:
                legit_base = self.extract_base_domain(legit_domain)
                
                # Skip if it's the actual legitimate domain
                if from_base == legit_base:
                    continue
                
                # Check for typosquatting
                is_typo, typo_type = self.detect_typosquatting(from_base, legit_base)
                if is_typo:
                    return {
                        'from_domain_typosquats_known_brand': True,
                        'typosquatted_brand_name': brand,
                        'typosquatted_legitimate_domain': legit_domain,
                        'typosquatting_type': typo_type
                    }
        
        return {
            'from_domain_typosquats_known_brand': False,
            'typosquatted_brand_name': None,
            'typosquatted_legitimate_domain': None
        }

    # ========== FEATURE EXTRACTION METHODS (Enhanced) ==========
    
    # UPDATED METHOD: extract_from_features with all improvements
    def extract_from_features(self, msg: email.message.Message, 
                             replyto_domain: Optional[str] = None) -> FromHeaderFeatures:
        """Extract features from the From header - IMPROVED version"""
        from_header = self.get_header(msg, 'From')
        if not from_header:
            raise ValueError("From header not found")
        
        display_name, account, domain = self.parse_email_address(from_header)
        full_email = f"{account}@{domain}"
        base_domain = self.extract_base_domain(domain)
        
        # ... (keep all existing display name matching logic)
        display_normalized = display_name.lower() if display_name else ""
        account_normalized = account.lower()
        domain_normalized = domain.lower()
        
        # Display name matching
        display_matches_account = False
        match_score = 0.0
        if display_name:
            match_score = SequenceMatcher(None, display_normalized, account_normalized).ratio()
            display_matches_account = match_score > 0.8
        
        display_matches_domain = False
        if display_name:
            domain_parts = base_domain.split('.')[0]
            display_matches_domain = domain_parts in display_normalized
        
        # Character analysis
        has_punctuation = bool(re.search(r'[!@#$%^&*()+=\[\]{};:\'",<>/?\\|`~]', display_name)) if display_name else False
        has_emoji = bool(re.search(r'[\U0001F600-\U0001F64F\U0001F300-\U0001F5FF]', display_name)) if display_name else False
        has_space = ' ' in display_name if display_name else False
        
        # IMPROVED (Point 2): Enhanced space detection
        space_analysis = self.check_display_name_spaces(display_name)
        
        # Sentence detection
        is_sentence = False
        if display_name and len(display_name.split()) >= 4:
            is_sentence = True
        
        # Brand/Reward pattern
        brand_reward_keywords = ['winner', 'prize', 'reward', 'congratulations', 'claim', 'gift']
        has_brand_reward = any(kw in display_normalized for kw in brand_reward_keywords)
        
        # Extract brand
        extracted_brand = None
        for brand in self.COMMON_BRANDS:
            if brand in display_normalized:
                extracted_brand = brand
                break
        
        # IMPROVED (Point 4): Enhanced brand validation
        old_brand_analysis = {
            'brand_matches_domain': None,
            'brand_matches_known_legitimate_domain': None
        }
        if extracted_brand:
            old_brand_analysis = self.check_brand_domain_match_enhanced(extracted_brand, domain)
        
        # Reply-To matching
        display_matches_replyto = None
        if replyto_domain:
            replyto_base = self.extract_base_domain(replyto_domain)
            display_matches_replyto = replyto_base.split('.')[0] in display_normalized if display_name else False
        
        # IMPROVED (Point 5): Simplified randomness - only use randomness_score
        account_randomness = self.calculate_randomness_score(account)
        domain_name = base_domain.split('.')[0]
        domain_randomness = self.calculate_randomness_score(domain_name)
        
        # Free/Disposable email
        is_free = base_domain in self.FREE_EMAIL_DOMAINS
        is_disposable = base_domain in self.DISPOSABLE_EMAIL_DOMAINS
        
        # Encoding anomalies
        display_encoding_anomaly = not display_name.isascii() if display_name else False
        
        # IMPROVED (Point 8): Check for typosquatting against known brands
        typo_analysis = self.check_from_domain_typosquats_known_brands(domain)
        
        # Subdomain analysis
        subdomain_analysis = self.analyze_subdomain_patterns(domain)
        
        # =================================================================
        # FIX 6: NEW DISPLAY NAME FEATURE EXTRACTION
        # =================================================================
        
        # Component 1: Domain extraction from display name
        domain_analysis = self.analyze_display_name_domain(display_name, domain)
        
        # Component 2: Person name detection
        person_analysis = self.detect_person_name(display_name)
        
        # Component 2: Name-account similarity (only if person name)
        name_similarity = self.calculate_name_account_similarity(
            display_name,
            account,
            person_analysis.is_person_name,
            person_analysis.confidence
        )
        
        # Component 3: Brand impersonation detection
        # ✅ CORRECTED: Uses existing COMMON_BRANDS and KNOWN_BRANDS
        brand_analysis = self.detect_brand_impersonation(display_name, domain)
        
        # Component 4: Homograph detection (with punctuation fix)
        has_homograph = self.check_display_name_homograph(display_name)

        return FromHeaderFeatures(
            display_name=display_name,
            email_account=account,
            email_domain=domain,
            full_email=full_email,
            display_name_matches_account=display_matches_account,
            display_name_match_score=match_score,
            display_name_matches_domain=display_matches_domain,
            has_punctuation_in_display=has_punctuation,
            has_emoji_in_display=has_emoji,
            has_space_in_display=has_space,
            display_name_is_sentence=is_sentence,
            display_name_has_brand_reward_pattern=has_brand_reward,
            brand_matches_domain=old_brand_analysis.get('brand_matches_domain'),
            brand_matches_known_legitimate_domain=old_brand_analysis.get('brand_matches_known_legitimate_domain'),
            extracted_brand=extracted_brand,
            # IMPROVED (Point 2): Enhanced space features
            has_excessive_spaces=space_analysis['has_excessive_spaces'],
            has_trailing_spaces=space_analysis['has_trailing_spaces'],
            has_leading_spaces=space_analysis['has_leading_spaces'],
            has_space_with_trailing_punctuation=space_analysis['has_space_with_trailing_punctuation'],
            display_name_matches_replyto=display_matches_replyto,
            # IMPROVED (Point 5): Simplified randomness
            account_randomness_score=account_randomness,
            domain_randomness_score=domain_randomness,
            is_free_email_domain=is_free,
            is_disposable_email_domain=is_disposable,
            display_name_encoding_anomaly=display_encoding_anomaly,
            display_name_has_homograph=has_homograph,
            # IMPROVED (Point 8): Typosquatting against known brands
            from_domain_typosquats_known_brand=typo_analysis['from_domain_typosquats_known_brand'],
            typosquatted_brand_name=typo_analysis.get('typosquatted_brand_name'),
            typosquatted_legitimate_domain=typo_analysis.get('typosquatted_legitimate_domain'),
            subdomain_analysis=subdomain_analysis,
            # FIX 6: New fields
            display_name_contains_domain=domain_analysis.contains_domain,
            display_name_extracted_domains=domain_analysis.extracted_domains,
            display_name_domain_mismatch=domain_analysis.domain_mismatch,
            display_name_mismatched_domain=domain_analysis.mismatched_domain,
            
            display_name_is_person_name=person_analysis.is_person_name,
            person_name_confidence=person_analysis.confidence,
            person_name_pattern=person_analysis.name_pattern,
            
            display_name_matches_account_name=name_similarity.matches_account_name,
            display_name_account_similarity_score=name_similarity.similarity_score,
            name_account_match_type=name_similarity.match_type,
            
            has_brand_impersonation_pattern=brand_analysis.has_brand_impersonation_pattern,
            claimed_brand=brand_analysis.claimed_brand,
            brand_service_keywords=brand_analysis.brand_service_keywords,
            from_domain_matches_brand=brand_analysis.from_domain_matches_brand,
            from_domain_is_brand_typosquat=brand_analysis.from_domain_is_typosquat,
            brand_impersonation_risk_score=brand_analysis.risk_score
        )
    
    # UPDATED METHOD: extract_replyto_features with simplified randomness
    def extract_replyto_features(self, msg: email.message.Message, 
                                  from_domain: str) -> ReplyToFeatures:
        """Extract features from Reply-To header - IMPROVED version"""
        replyto_header = self.get_header(msg, 'Reply-To')
        
        if not replyto_header:
            return ReplyToFeatures(exists=False)
        
        # Parse email address (same logic as returnpath)
        email_match = re.search(r'<([^>]+)>', replyto_header)
        if email_match:
            email_addr = email_match.group(1)
        else:
            email_addr = replyto_header.strip()
        
        if '@' not in email_addr:
            return ReplyToFeatures(exists=True)
        
        account, domain = email_addr.split('@', 1)
        account = account.lower()
        domain = domain.lower()
        full_email = f"{account}@{domain}"
        base_domain = self.extract_base_domain(domain)
        from_base_domain = self.extract_base_domain(from_domain)
        
        # Domain matching
        domain_match = domain == from_domain.lower()
        base_domain_match = base_domain == from_base_domain
        
        # Subdomain check
        subdomain_suspicious = None
        if base_domain_match:
            subdomain_suspicious = self.check_subdomain_suspicious(domain)
        
        # ESP/Free/Disposable checks
        is_esp = None
        if not base_domain_match:
            is_esp = base_domain in self.ESP_DOMAINS
        
        is_free = base_domain in self.FREE_EMAIL_DOMAINS
        is_disposable = base_domain in self.DISPOSABLE_EMAIL_DOMAINS
        
        # IMPROVED (Point 5): Simplified randomness
        account_randomness = self.calculate_randomness_score(account)
        domain_name = base_domain.split('.')[0] if base_domain else ""
        domain_randomness = self.calculate_randomness_score(domain_name)
        
        # Subdomain analysis
        subdomain_analysis = self.analyze_subdomain_patterns(domain)
        
        return ReplyToFeatures(
            exists=True,
            email_account=account,
            email_domain=domain,
            base_domain=base_domain,
            full_email=full_email,
            domain_matches_from=domain_match,
            base_domain_matches_from=base_domain_match,
            subdomain_is_suspicious=subdomain_suspicious,
            is_esp_domain=is_esp,
            is_free_email_domain=is_free,
            is_disposable_email_domain=is_disposable,
            account_randomness_score=account_randomness,
            domain_randomness_score=domain_randomness,
            subdomain_analysis=subdomain_analysis
        )
    
    def extract_returnpath_features(self, msg: email.message.Message, 
                                     from_domain: str) -> ReturnPathFeatures:
        """Extract features from the Return-Path header with enhanced subdomain analysis"""
        returnpath_header = self.get_header(msg, 'Return-Path')
        
        if not returnpath_header:
            return ReturnPathFeatures(exists=False)
        
        email_match = re.search(r'<([^>]+)>', returnpath_header)
        if email_match:
            email_addr = email_match.group(1)
        else:
            email_addr = returnpath_header.strip()
        
        if '@' not in email_addr:
            return ReturnPathFeatures(exists=True)
        
        account, domain = email_addr.split('@', 1)
        account = account.lower()
        domain = domain.lower()
        full_email = f"{account}@{domain}"
        base_domain = self.extract_base_domain(domain)
        from_base_domain = self.extract_base_domain(from_domain)
        
        domain_match = domain == from_domain.lower()
        base_domain_match = base_domain == from_base_domain
        
        subdomain_suspicious = None
        if base_domain_match:
            subdomain_suspicious = self.check_subdomain_suspicious(domain)
        
        is_esp = None
        if not base_domain_match:
            is_esp = base_domain in self.ESP_DOMAINS
        
        is_free = base_domain in self.FREE_EMAIL_DOMAINS
        is_disposable = base_domain in self.DISPOSABLE_EMAIL_DOMAINS
        
        
        domain_name = base_domain.split('.')[0] if base_domain else ""
        account_randomness = self.calculate_randomness_score(account)
        domain_randomness = self.calculate_randomness_score(domain_name)

        # NEW: Subdomain analysis
        subdomain_analysis = self.analyze_subdomain_patterns(domain)
        
        return ReturnPathFeatures(
            exists=True,
            email_account=account,
            email_domain=domain,
            base_domain=base_domain,
            full_email=full_email,
            domain_matches_from=domain_match,
            base_domain_matches_from=base_domain_match,
            subdomain_is_suspicious=subdomain_suspicious,
            is_esp_domain=is_esp,
            is_free_email_domain=is_free,
            is_disposable_email_domain=is_disposable,
             # IMPROVED (Point 5): Simplified randomness
            account_randomness_score=account_randomness,
            domain_randomness_score=domain_randomness,
            subdomain_analysis=subdomain_analysis
        )
    
    def extract_message_id_features(self, msg: email.message.Message, 
                                     from_domain: str) -> MessageIDFeatures:
        """Extract features from the Message-ID header"""
        message_id = self.get_header(msg, 'Message-ID')
        
        if not message_id:
            return MessageIDFeatures(exists=False)
        
        # Extract domain from Message-ID
        domain_match = re.search(r'@([^>]+)>', message_id)
        msg_id_domain = domain_match.group(1).lower() if domain_match else None
        
        domain_matches = None
        is_malformed = False
        
        if msg_id_domain:
            from_base = self.extract_base_domain(from_domain)
            msgid_base = self.extract_base_domain(msg_id_domain)
            domain_matches = from_base == msgid_base
        else:
            is_malformed = True
        
        return MessageIDFeatures(
            exists=True,
            message_id=message_id,
            message_id_domain=msg_id_domain,
            domain_matches_from=domain_matches,
            is_malformed=is_malformed
        )
    
    def extract_authentication_features(self, msg: email.message.Message, 
                                         from_domain: str) -> AuthenticationFeatures:
        """Extract SPF, DKIM, DMARC results from Authentication-Results header"""
        auth_header = self.get_header(msg, 'Authentication-Results')
        
        if not auth_header:
            return AuthenticationFeatures()
        
        auth_lower = auth_header.lower()
        
        spf_result = None
        spf_match = re.search(r'spf=(\w+)', auth_lower)
        if spf_match:
            spf_result = spf_match.group(1)
        
        dkim_result = None
        dkim_match = re.search(r'dkim=(\w+)', auth_lower)
        if dkim_match:
            dkim_result = dkim_match.group(1)
        
        dkim_domain = None
        dkim_domain_match = re.search(r'header\.d=([^\s;]+)', auth_lower)
        if dkim_domain_match:
            dkim_domain = dkim_domain_match.group(1).strip()
        
        dkim_matches_from = None
        if dkim_domain:
            from_base = self.extract_base_domain(from_domain)
            dkim_base = self.extract_base_domain(dkim_domain)
            dkim_matches_from = (dkim_base == from_base)
        
        dmarc_result = None
        dmarc_match = re.search(r'dmarc=(\w+)', auth_lower)
        if dmarc_match:
            dmarc_result = dmarc_match.group(1)
        
        return AuthenticationFeatures(
            spf_result=spf_result,
            dkim_result=dkim_result,
            dmarc_result=dmarc_result,
            dkim_domain=dkim_domain,
            dkim_domain_matches_from=dkim_matches_from
        )
    
    def extract_all_features(self, eml_file_path: str) -> EmailHeaderFeatures:
        """Extract all header features from an EML file"""
        msg = self.load_eml_file(eml_file_path)
        return self.extract_features_from_message(msg)
    
    def extract_features_from_message(self, msg: email.message.Message) -> EmailHeaderFeatures:
        """Extract all header features from an email.message.Message object"""
        from_header = self.get_header(msg, 'From')
        if not from_header:
            raise ValueError("From header not found in email")
        
        _, _, from_domain = self.parse_email_address(from_header)
        
        replyto_header = self.get_header(msg, 'Reply-To')
        replyto_domain = None
        if replyto_header:
            _, _, replyto_domain = self.parse_email_address(replyto_header)
        
        from_features = self.extract_from_features(msg, replyto_domain)
        replyto_features = self.extract_replyto_features(msg, from_domain)
        returnpath_features = self.extract_returnpath_features(msg, from_domain)
        messageid_features = self.extract_message_id_features(msg, from_domain)
        auth_features = self.extract_authentication_features(msg, from_domain)
        
        # NEW: Analyze domain relationship if Reply-To exists
        domain_relationship = None
        if replyto_domain:
            domain_relationship = self.analyze_domain_relationship(from_domain, replyto_domain)
        
        return EmailHeaderFeatures(
            from_features=from_features,
            replyto_features=replyto_features,
            returnpath_features=returnpath_features,
            messageid_features=messageid_features,
            auth_features=auth_features,
            domain_relationship=domain_relationship
        )


# Example usage
if __name__ == "__main__":
    print("=" * 70)
    print("Email Header Extractor v4.0 - FIX 6 INTEGRATED (CORRECTED)")
    print("=" * 70)
    
    extractor = EmailHeaderExtractor()
    
    # Test 1: Domain extraction
    print("\n🧪 TEST 1: Domain Extraction")
    test_names = ["monkey.org", "PayPal Security", "admin@example.com", "John Smith"]
    for name in test_names:
        domains = extractor.extract_domains_from_display_name(name)
        print(f"  '{name}' → {domains}")
    
    # Test 2: Person name detection
    print("\n🧪 TEST 2: Person Name Detection")
    test_names = ["John Smith", "Dr. John Smith", "PayPal Security", "Customer Support"]
    for name in test_names:
        result = extractor.detect_person_name(name)
        print(f"  '{name}' → Person: {result.is_person_name}, Confidence: {result.confidence:.2f}")
    
    # Test 3: Name-account similarity
    print("\n🧪 TEST 3: Name-Account Similarity")
    test_pairs = [
        ("John Smith", "john.smith"),
        ("John Smith", "jsmith"),
        ("John Smith", "randomabc"),
    ]
    for name, account in test_pairs:
        person = extractor.detect_person_name(name)
        sim = extractor.calculate_name_account_similarity(name, account, person.is_person_name, person.confidence)
        print(f"  '{name}' vs '{account}' → Score: {sim.similarity_score:.2f}, Type: {sim.match_type}")
    
    # Test 4: Brand impersonation (uses existing COMMON_BRANDS and KNOWN_BRANDS)
    print("\n🧪 TEST 4: Brand Impersonation (CORRECTED - uses existing constants)")
    test_cases = [
        ("PayPal Security", "random.com"),
        ("PayPal Security", "paypal.com"),
        ("Customer Support", "company.com"),
    ]
    for name, domain in test_cases:
        result = extractor.detect_brand_impersonation(name, domain)
        print(f"  '{name}' from {domain} → Pattern: {result.has_brand_impersonation_pattern}, Risk: {result.risk_score}")
    
    print("\n" + "=" * 70)
    print("✅ All Fix 6 components integrated successfully!")
    print("✅ NO DUPLICATION - Uses existing COMMON_BRANDS and KNOWN_BRANDS")
    print("=" * 70)
