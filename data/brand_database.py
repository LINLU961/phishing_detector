"""
Enhanced Brand Database with E-commerce Category
================================================

Added comprehensive e-commerce/online shopping brands including:
- eBay (per user request)
- Amazon (moved from tech to e-commerce)
- Major online retailers (Walmart, Target, etc.)
- Fashion/retail (Nike, Adidas, etc.)
- Other shopping platforms

E-commerce brands are Tier 2 (KNOWN) because:
- Frequently impersonated for account takeover
- Used in order confirmation phishing
- Payment information targeted
- But not as critical as banks/crypto

Author: Email Security Analysis System  
Date: 2025-12-09
Version: 4.1 - Improved Homograph Detection
"""

from typing import Dict, List, Set, Optional
import re
from homograph_detector import HomographDetector

class BrandDatabase:
    """
    Centralized database for brand and domain information with auto-tier detection.
    
    Each brand entry contains:
    - legitimate_domains: Authorized domains for this brand
    - keywords: Keywords to detect brand claims
    - is_high_value: Used for suspicious link detection
    - is_major_brand: Used for impersonation detection
    - category: Brand category (determines tier)
        * financial/payment/crypto → Tier 1 (CRITICAL)
        * tech/social/entertainment/productivity/ecommerce → Tier 2 (KNOWN)
        * others → Tier 3 (NONE)
    """
    
    # Critical categories (Tier 1 - highest risk)
    CRITICAL_CATEGORIES = {'financial', 'payment', 'crypto'}
    
    # Known categories (Tier 2 - moderate risk)
    KNOWN_CATEGORIES = {'tech', 'social', 'entertainment', 'productivity', 'ecommerce'}
    
    BRANDS = {
        # ====================================================================
        # FINANCIAL INSTITUTIONS (Tier 1 - CRITICAL)
        # ====================================================================
        'paypal': {
            'legitimate_domains': [
                'paypal.com', 'paypal.fr', 'paypal.co.uk', 'paypal.de',
                'paypal.ca', 'paypal.com.au', 'paypal.it', 'paypal.es'
            ],
            'keywords': ['paypal'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'chase': {
            'legitimate_domains': ['chase.com', 'jpmorgan.com', 'jpmorganchase.com'],
            'keywords': ['chase', 'jp morgan', 'jpmorgan chase', 'chase bank'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'bank_of_america': {
            'legitimate_domains': ['bankofamerica.com', 'bofa.com'],
            'keywords': ['bank of america', 'bofa'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'wells_fargo': {
            'legitimate_domains': ['wellsfargo.com'],
            'keywords': ['wells fargo', 'wellsfargo'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'citibank': {
            'legitimate_domains': ['citibank.com', 'citi.com', 'citigroup.com'],
            'keywords': ['citibank', 'citi', 'citigroup'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'american_express': {
            'legitimate_domains': ['americanexpress.com', 'amex.com', 'aexp.com'],
            'keywords': ['american express', 'amex'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'capital_one': {
            'legitimate_domains': ['capitalone.com'],
            'keywords': ['capital one', 'capitalone'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        
        # NEW: Additional US Banks
        'usaa': {
            'legitimate_domains': ['usaa.com'],
            'keywords': ['usaa', 'usaa bank', 'usaa federal savings bank'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'td_bank': {
            'legitimate_domains': ['tdbank.com', 'td.com'],
            'keywords': ['td bank', 'td ameritrade'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'us_bank': {
            'legitimate_domains': ['usbank.com'],
            'keywords': ['us bank', 'u.s. bank'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'pnc_bank': {
            'legitimate_domains': ['pnc.com'],
            'keywords': ['pnc', 'pnc bank'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'truist': {
            'legitimate_domains': ['truist.com'],
            'keywords': ['truist', 'truist bank'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'navy_federal': {
            'legitimate_domains': ['navyfederal.org'],
            'keywords': ['navy federal', 'navy federal credit union', 'nfcu'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'ally_bank': {
            'legitimate_domains': ['ally.com'],
            'keywords': ['ally', 'ally bank'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'discover': {
            'legitimate_domains': ['discover.com', 'discovercard.com'],
            'keywords': ['discover', 'discover card', 'discover bank'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        'synchrony': {
            'legitimate_domains': ['synchronybank.com', 'synchrony.com'],
            'keywords': ['synchrony', 'synchrony bank'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'financial'
        },
        
        # ====================================================================
        # PAYMENT SERVICES (Tier 1 - CRITICAL)
        # ====================================================================
        'venmo': {
            'legitimate_domains': ['venmo.com'],
            'keywords': ['venmo'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'payment'
        },
        'cash_app': {
            'legitimate_domains': ['cash.app', 'square.com'],
            'keywords': ['cash app', 'cashapp'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'payment'
        },
        'zelle': {
            'legitimate_domains': ['zellepay.com'],
            'keywords': ['zelle'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'payment'
        },
        'stripe': {
            'legitimate_domains': ['stripe.com'],
            'keywords': ['stripe'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'payment'
        },
        'square': {
            'legitimate_domains': ['square.com', 'squareup.com'],
            'keywords': ['square'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'payment'
        },
        
        # ====================================================================
        # CRYPTOCURRENCY (Tier 1 - CRITICAL)
        # ====================================================================
        'ledger': {
            'legitimate_domains': ['ledger.com', 'ledgerwallet.com'],
            'keywords': ['ledger', 'ledger wallet', 'ledger nano', 'ledger live'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'crypto'
        },
        'coinbase': {
            'legitimate_domains': ['coinbase.com'],
            'keywords': ['coinbase'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'crypto'
        },
        'metamask': {
            'legitimate_domains': ['metamask.io'],
            'keywords': ['metamask', 'meta mask'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'crypto'
        },
        'binance': {
            'legitimate_domains': ['binance.com', 'binance.us'],
            'keywords': ['binance'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'crypto'
        },
        'kraken': {
            'legitimate_domains': ['kraken.com'],
            'keywords': ['kraken'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'crypto'
        },
        
        # ====================================================================
        # E-COMMERCE / ONLINE SHOPPING (Tier 2 - KNOWN) ★ NEW CATEGORY ★
        # ====================================================================
        
        # Major Marketplaces
        'ebay': {
            'legitimate_domains': [
                'ebay.com', 'ebay.co.uk', 'ebay.de', 'ebay.fr', 'ebay.ca',
                'ebay.com.au', 'ebay.it', 'ebay.es', 'ebay.in'
            ],
            'keywords': ['ebay', 'e-bay', 'e bay'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'amazon': {
            'legitimate_domains': [
                'amazon.com', 'amazon.co.uk', 'amazon.de', 'amazon.fr',
                'amazon.ca', 'amazon.com.au', 'amazon.in', 'amazon.it',
                'amazon.es', 'amazon.co.jp', 'amazon.com.mx'
            ],
            'keywords': ['amazon', 'aws', 'prime'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'  # Moved from 'tech'
        },
        'etsy': {
            'legitimate_domains': ['etsy.com'],
            'keywords': ['etsy'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'aliexpress': {
            'legitimate_domains': ['aliexpress.com'],
            'keywords': ['aliexpress', 'ali express'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'alibaba': {
            'legitimate_domains': ['alibaba.com'],
            'keywords': ['alibaba'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        
        # Retail Chains
        'walmart': {
            'legitimate_domains': ['walmart.com'],
            'keywords': ['walmart', 'wal-mart', 'wal mart'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'target': {
            'legitimate_domains': ['target.com'],
            'keywords': ['target'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'best_buy': {
            'legitimate_domains': ['bestbuy.com'],
            'keywords': ['best buy', 'bestbuy'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'home_depot': {
            'legitimate_domains': ['homedepot.com'],
            'keywords': ['home depot', 'homedepot'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'lowes': {
            'legitimate_domains': ['lowes.com'],
            'keywords': ['lowes', 'lowe\'s'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'costco': {
            'legitimate_domains': ['costco.com'],
            'keywords': ['costco'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        
        # Fashion & Apparel
        'nike': {
            'legitimate_domains': ['nike.com'],
            'keywords': ['nike'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'adidas': {
            'legitimate_domains': ['adidas.com'],
            'keywords': ['adidas'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'zara': {
            'legitimate_domains': ['zara.com'],
            'keywords': ['zara'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'h_and_m': {
            'legitimate_domains': ['hm.com', 'hm.com'],
            'keywords': ['h&m', 'h and m', 'hm'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        
        # Online-Only Retailers
        'wayfair': {
            'legitimate_domains': ['wayfair.com'],
            'keywords': ['wayfair'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'overstock': {
            'legitimate_domains': ['overstock.com'],
            'keywords': ['overstock'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'newegg': {
            'legitimate_domains': ['newegg.com'],
            'keywords': ['newegg'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        
        # Luxury/Department Stores
        'nordstrom': {
            'legitimate_domains': ['nordstrom.com'],
            'keywords': ['nordstrom'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        'macys': {
            'legitimate_domains': ['macys.com'],
            'keywords': ['macys', 'macy\'s'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'ecommerce'
        },
        
        # ====================================================================
        # TECHNOLOGY COMPANIES (Tier 2 - KNOWN)
        # ====================================================================
        'apple': {
            'legitimate_domains': ['apple.com', 'icloud.com', 'me.com', 'mac.com'],
            'keywords': ['apple', 'icloud', 'itunes', 'app store', 'apple id'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'tech'
        },
        'microsoft': {
            'legitimate_domains': [
                'microsoft.com', 'outlook.com', 'live.com', 'hotmail.com',
                'office.com', 'office365.com', 'powerapps.com', 'powerbi.com', 
                'microsoftonline.com'
            ],
            'keywords': [
                'microsoft', 'windows', 'outlook', 'office365', 'xbox',
                'microsoft 365', 'office 365', 'microsoft office'
            ],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'tech'
        },
        'google': {
            'legitimate_domains': ['google.com', 'gmail.com', 'googlemail.com'],
            'keywords': ['google', 'gmail', 'youtube', 'android', 'google pay'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'tech'
        },

        'cpanel': {
            'legitimate_domains': ['cpanel.com', 'cpanel.net'],
            'keywords': ['cpanel', 'webmail', 'whm'],
            'is_high_value': False,  # Not financial, but commonly impersonated
            'is_major_brand': True,
            'category': 'tech'
        },
        
        # ====================================================================
        # SOCIAL MEDIA (Tier 2 - KNOWN)
        # ====================================================================
        'facebook': {
            'legitimate_domains': ['facebook.com', 'fb.com', 'meta.com', 'instagram.com'],
            'keywords': ['facebook', 'instagram', 'meta', 'whatsapp', 'fb'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'social'
        },
        'linkedin': {
            'legitimate_domains': ['linkedin.com'],
            'keywords': ['linkedin'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'social'
        },
        'twitter': {
            'legitimate_domains': ['twitter.com', 'x.com'],
            'keywords': ['twitter', 'x.com'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'social'
        },
        
        # ====================================================================
        # STREAMING & ENTERTAINMENT (Tier 2 - KNOWN)
        # ====================================================================
        'netflix': {
            'legitimate_domains': ['netflix.com'],
            'keywords': ['netflix'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'entertainment'
        },
        'spotify': {
            'legitimate_domains': ['spotify.com'],
            'keywords': ['spotify'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'entertainment'
        },
        'hulu': {
            'legitimate_domains': ['hulu.com'],
            'keywords': ['hulu'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'entertainment'
        },
        'disney_plus': {
            'legitimate_domains': ['disneyplus.com', 'disney.com'],
            'keywords': ['disney plus', 'disney+', 'disneyplus'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'entertainment'
        },
        
        # ====================================================================
        # BUSINESS & PRODUCTIVITY (Tier 2 - KNOWN)
        # ====================================================================
        'dropbox': {
            'legitimate_domains': ['dropbox.com'],
            'keywords': ['dropbox'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'productivity'
        },
        'docusign': {
            'legitimate_domains': ['docusign.com', 'docusign.net'],
            'keywords': ['docusign'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'productivity'
        },
        'adobe': {
            'legitimate_domains': ['adobe.com'],
            'keywords': ['adobe'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'productivity'
        },
        'slack': {
            'legitimate_domains': ['slack.com'],
            'keywords': ['slack'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'productivity'
        },
        'zoom': {
            'legitimate_domains': ['zoom.us', 'zoom.com'],
            'keywords': ['zoom'],
            'is_high_value': True,
            'is_major_brand': True,
            'category': 'productivity'
        },
    }
    
    # ========================================================================
    # TIER DETECTION METHODS
    # ========================================================================
    
    @classmethod
    def get_brand_tier(cls, brand: str) -> str:
        """
        Automatically determine brand tier based on category.
        
        Args:
            brand: Brand name
            
        Returns:
            'critical', 'known', or 'none'
        """
        brand_lower = brand.lower()
        if brand_lower not in cls.BRANDS:
            return 'none'
        
        brand_data = cls.BRANDS[brand_lower]
        
        # Only major brands get tiered
        if not brand_data.get('is_major_brand', False):
            return 'none'
        
        category = brand_data.get('category', '')
        
        # Tier 1 (CRITICAL): Financial, payment, crypto
        if category in cls.CRITICAL_CATEGORIES:
            return 'critical'
        
        # Tier 2 (KNOWN): Tech, social, entertainment, productivity, ecommerce
        elif category in cls.KNOWN_CATEGORIES:
            return 'known'
        
        # Tier 3 (NONE): Everything else
        else:
            return 'none'
    
    @classmethod
    def get_all_critical_brands(cls) -> List[str]:
        """Get all Tier 1 (critical) brands."""
        return [
            brand for brand, data in cls.BRANDS.items()
            if data.get('is_major_brand') and data.get('category') in cls.CRITICAL_CATEGORIES
        ]
    
    @classmethod
    def get_all_known_brands(cls) -> List[str]:
        """Get all Tier 2 (known) brands."""
        return [
            brand for brand, data in cls.BRANDS.items()
            if data.get('is_major_brand') and data.get('category') in cls.KNOWN_CATEGORIES
        ]
    
    @classmethod
    def get_brands_by_category(cls, category: str) -> List[str]:
        """Get all brands in a specific category."""
        return [
            brand for brand, data in cls.BRANDS.items()
            if data.get('category') == category and data.get('is_major_brand')
        ]
    
    # ========================================================================
    # UTILITY METHODS
    # ========================================================================
    
    @classmethod
    def is_legitimate_domain_for_brand(cls, brand: str, domain: str) -> bool:
        """
        Check if domain is legitimate for brand.
        
        Matches base domains to handle subdomains.
        Examples:
            - accounts.google.com matches google.com ✓
            - mail.google.com matches google.com ✓
            - google.evil.com does NOT match google.com ✗
        
        Args:
            brand: Brand name (e.g., 'paypal')
            domain: Domain to check
            
        Returns:
            True if domain is legitimate for this brand
        """
        brand_lower = brand.lower()
        if brand_lower not in cls.BRANDS:
            return False
        
        domain_lower = domain.lower()
        legitimate = cls.BRANDS[brand_lower]['legitimate_domains']
        
        # Extract base domain from input
        domain_base = cls._extract_base_domain(domain_lower)
        
        # Check if base domain matches any legitimate domain
        for legit_domain in legitimate:
            legit_base = cls._extract_base_domain(legit_domain.lower())
            if domain_base == legit_base:
                return True
        
        return False
    
    @classmethod
    def _extract_base_domain(cls, domain: str) -> str:
        """
        Extract base domain from full domain.
        
        Examples:
            accounts.google.com → google.com
            mail.google.com → google.com
            google.com → google.com
            paypal.co.uk → paypal.co.uk
        
        Args:
            domain: Full domain name
            
        Returns:
            Base domain (e.g., 'google.com')
        """
        if not domain:
            return ''
        
        # Remove protocol and path if present
        domain = domain.lower().strip()
        if '://' in domain:
            domain = domain.split('://')[1]
        if '/' in domain:
            domain = domain.split('/')[0]
        
        parts = domain.split('.')
        
        # Handle special TLDs (co.uk, com.au, etc.)
        # These need 3 parts: example.co.uk
        special_tlds = ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac']
        
        if len(parts) >= 3 and parts[-2] in special_tlds:
            # example.co.uk → example.co.uk
            return '.'.join(parts[-3:])
        elif len(parts) >= 2:
            # accounts.google.com → google.com
            return '.'.join(parts[-2:])
        else:
            # Single part domain
            return domain
            
    @classmethod
    def get_brand_by_domain(cls, domain: str) -> Optional[str]:
        """
        Get brand name by domain.
        
        Args:
            domain: Domain to look up
            
        Returns:
            Brand name if found, None otherwise
        """
        domain_lower = domain.lower()
        for brand_name, brand_data in cls.BRANDS.items():
            if domain_lower in [d.lower() for d in brand_data['legitimate_domains']]:
                return brand_name
        return None
    
    @classmethod
    def normalize_for_homographs(cls, text: str) -> str:
        """
        Normalize text to detect homograph attacks.
        
        Uses HomographDetector which now handles:
        - Unicode homographs: Greek (Μ, α), Cyrillic (а, е, о, с)
        - ASCII homographs: Capital I/l, Zero/o, One/l
        
        This enables detection of sophisticated attacks like:
        - "Μetαмαѕk" (Greek/Cyrillic) → "metamask"
        - "paypaI" (capital I) → "paypal"
        - "g00gle" (zeros) → "google"
        
        Args:
            text: Text to normalize
        
        Returns:
            Normalized text with homographs replaced
        
        Example:
            >>> normalize_for_homographs("paypaI.com")
            "paypal.com"
            >>> normalize_for_homographs("Μetαмαѕk.io")
            "metamask.io"
        """
        if not text:
            return ''
        
        # HomographDetector handles ALL homographs (Unicode + ASCII)
        return HomographDetector.normalize_text(text).lower()
    
    @classmethod
    def find_brand_in_email_username(cls, email_username: str) -> List[str]:
        """
        Find brands in email username without word boundaries.
        Email usernames often have brands concatenated with numbers.
        
        NOW WITH COMPREHENSIVE HOMOGRAPH DETECTION!
        Detects both normal and homograph variants:
        - Normal: "noreply_Netflix22528" → netflix ✅
        - ASCII: "support_PayPaI" (capital I) → paypal ✅  
        - Unicode: "noreply_Μetαмαѕk" (Greek/Cyrillic) → metamask ✅
        
        Args:
            email_username: Email local part (before @)
        
        Returns:
            List of brand names found
        
        Example:
            >>> find_brand_in_email_username("noreply_Netflix22528")
            ['netflix']
            >>> find_brand_in_email_username("support_PayPaI")
            ['paypal']
        """
        username_lower = email_username.lower()
        username_normalized = cls.normalize_for_homographs(email_username)
        found_brands = []
        
        for brand_name, brand_data in cls.BRANDS.items():
            if not brand_data.get('is_major_brand'):
                continue
            
            keywords = brand_data.get('keywords', [])
            
            for keyword in keywords:
                keyword_lower = keyword.lower()
                
                # Try exact match first (fast path)
                if keyword_lower in username_lower:
                    found_brands.append(brand_name)
                    break
                
                # Try homograph-normalized match
                if keyword_lower in username_normalized and username_normalized != username_lower:
                    found_brands.append(brand_name)
                    break
        
        return list(set(found_brands))

    @classmethod
    def is_major_brand(cls, brand: str) -> bool:
        """Check if brand is major brand (for impersonation detection)."""
        brand_lower = brand.lower()
        if brand_lower not in cls.BRANDS:
            return False
        return cls.BRANDS[brand_lower].get('is_major_brand', False)
    
    @classmethod
    def is_high_value_domain(cls, domain: str) -> bool:
        """Check if domain is high-value (for suspicious link detection)."""
        brand = cls.get_brand_by_domain(domain)
        if not brand:
            return False
        return cls.BRANDS[brand].get('is_high_value', False)
    
    @classmethod
    def get_brand_keywords(cls, brand: str) -> List[str]:
        """Get keywords for brand detection."""
        brand_lower = brand.lower()
        if brand_lower not in cls.BRANDS:
            return []
        return cls.BRANDS[brand_lower].get('keywords', [])
    
    @classmethod
    def find_brand_by_keyword(cls, text: str, enable_homograph_detection: bool = True) -> List[str]:
        """
        Find brands mentioned in text by keywords.
        
        NOW WITH COMPREHENSIVE HOMOGRAPH DETECTION!
        Detects both normal and homograph variants:
        - Normal: "paypal.com" → paypal ✅
        - ASCII: "paypaI.com" (capital I) → paypal ✅
        - ASCII: "g00gle.com" (zeros) → google ✅
        - Unicode: "Μetαмαѕk.io" (Greek/Cyrillic) → metamask ✅
        - Mixed: "Pаyра1.com" (Cyrillic + number) → paypal ✅
        
        Args:
            text: Text to search (domain, display name, subject, etc.)
            enable_homograph_detection: If True, also check normalized text
            
        Returns:
            List of brand names found
            
        Example:
            >>> find_brand_by_keyword("paypaI.com")  # ASCII homograph
            ['paypal']
            >>> find_brand_by_keyword("Μetαмαѕk.io")  # Unicode homograph
            ['metamask']
            >>> find_brand_by_keyword("g00gle.com")  # ASCII homograph
            ['google']
        """
        text_lower = text.lower()
        found_brands = []
        
        # Prepare normalized text for homograph detection (if enabled)
        if enable_homograph_detection:
            text_normalized = cls.normalize_for_homographs(text)
        else:
            text_normalized = text_lower
        
        # Search for brands (check BOTH original and normalized)
        for brand_name, brand_data in cls.BRANDS.items():
            if not brand_data.get('is_major_brand'):
                continue
            
            keywords = brand_data.get('keywords', [])
            
            for keyword in keywords:
                # Use word boundaries to avoid partial matches
                pattern = r'\b' + re.escape(keyword) + r'\b'
                
                # Try exact match first (fast path)
                if re.search(pattern, text_lower):
                    found_brands.append(brand_name)
                    break
                
                # Try homograph-normalized match (if enabled and different from original)
                if enable_homograph_detection and text_normalized != text_lower:
                    if re.search(pattern, text_normalized):
                        found_brands.append(brand_name)
                        break
        
        return found_brands
    
    @classmethod
    def get_all_major_brands(cls) -> Dict:
        """Get all major brands (for backward compatibility)."""
        return {
            brand: data
            for brand, data in cls.BRANDS.items()
            if data.get('is_major_brand')
        }
    
    @classmethod
    def get_all_high_value_domains(cls) -> Set[str]:
        """Get all high-value domains (for backward compatibility)."""
        domains = set()
        for brand_data in cls.BRANDS.values():
            if brand_data.get('is_high_value'):
                domains.update(brand_data['legitimate_domains'])
        return domains
    
    @classmethod
    def get_all_known_domains(cls) -> Set[str]:
        """Get all known domains (for backward compatibility)."""
        domains = set()
        for brand_data in cls.BRANDS.values():
            domains.update(brand_data['legitimate_domains'])
        return domains

    # ============================================================================
    # FREE HOSTING SERVICES
    # ============================================================================

    FREE_HOSTING_SERVICES = {
        # Website builders
        'jimdo.com': {'type': 'website_builder', 'risk_level': 'medium'},
        'weebly.com': {'type': 'website_builder', 'risk_level': 'medium'},
        'wix.com': {'type': 'website_builder', 'risk_level': 'low'},
        'wordpress.com': {'type': 'blogging_platform', 'risk_level': 'low'},
        'blogger.com': {'type': 'blogging_platform', 'risk_level': 'medium'},
        'blogspot.com': {'type': 'blogging_platform', 'risk_level': 'medium'},
        'sites.google.com': {'type': 'website_builder', 'risk_level': 'medium'},
        'yola.com': {'type': 'website_builder', 'risk_level': 'medium'},
        
        # Free hosting providers
        '000webhost.com': {'type': 'free_hosting', 'risk_level': 'high'},
        'freehostia.com': {'type': 'free_hosting', 'risk_level': 'high'},
        'infinityfree.net': {'type': 'free_hosting', 'risk_level': 'high'},
        'freehosting.com': {'type': 'free_hosting', 'risk_level': 'high'},
        
        # Cloud storage (when used as hosting)
        'storage.googleapis.com': {'type': 'cloud_storage', 'risk_level': 'medium'},
        'dl.dropboxusercontent.com': {'type': 'cloud_storage', 'risk_level': 'medium'},
        's3.amazonaws.com': {'type': 'cloud_storage', 'risk_level': 'low'},
        
        # Static hosting
        'github.io': {'type': 'static_hosting', 'risk_level': 'low'},
        'netlify.app': {'type': 'static_hosting', 'risk_level': 'low'},
        'vercel.app': {'type': 'static_hosting', 'risk_level': 'low'}
    }

    @classmethod
    def is_free_hosting(cls, domain: str) -> dict:
        """
        Check if domain is a free hosting service.
        
        Args:
            domain: Domain to check
            
        Returns:
            {
                'is_free_hosting': bool,
                'service': str or None,
                'type': str or None,
                'risk_level': str or None
            }
        """
        if not domain:
            return {
                'is_free_hosting': False,
                'service': None,
                'type': None,
                'risk_level': None
            }
        
        domain_lower = domain.lower()
        
        # Check exact match
        if domain_lower in cls.FREE_HOSTING_SERVICES:
            info = cls.FREE_HOSTING_SERVICES[domain_lower]
            return {
                'is_free_hosting': True,
                'service': domain_lower,
                'type': info['type'],
                'risk_level': info['risk_level']
            }
        
        # Check if subdomain of free hosting
        for service, info in cls.FREE_HOSTING_SERVICES.items():
            if domain_lower.endswith('.' + service):
                return {
                    'is_free_hosting': True,
                    'service': service,
                    'type': info['type'],
                    'risk_level': info['risk_level']
                }
        
        return {
            'is_free_hosting': False,
            'service': None,
            'type': None,
            'risk_level': None
        }

    @classmethod
    def get_free_hosting_risk(cls, domain: str) -> int:
        """
        Get risk score for free hosting domain.
        
        Args:
            domain: Domain to check
            
        Returns:
            Risk score (0-10)
        """
        result = cls.is_free_hosting(domain)
        
        if not result['is_free_hosting']:
            return 0
        
        risk_level = result['risk_level']
        
        risk_scores = {
            'high': 10,
            'medium': 5,
            'low': 2
        }
        
        return risk_scores.get(risk_level, 5)
        
# Convenience functions
def is_brand_impersonation(claimed_brand: str, verified_domain: str) -> bool:
    """Check if domain is impersonating brand."""
    return not BrandDatabase.is_legitimate_domain_for_brand(claimed_brand, verified_domain)

def find_brands_in_text(text: str) -> List[str]:
    """Find brand mentions in text."""
    return BrandDatabase.find_brand_by_keyword(text)

def get_brand_tier(brand: str) -> str:
    """Get tier for brand (critical/known/none)."""
    return BrandDatabase.get_brand_tier(brand)


# ============================================================================
# TESTING
# ============================================================================

if __name__ == '__main__':
    print("Brand Database v4.0 - E-commerce Enhanced")
    print("=" * 80)
    
    critical = BrandDatabase.get_all_critical_brands()
    known = BrandDatabase.get_all_known_brands()
    ecommerce = BrandDatabase.get_brands_by_category('ecommerce')
    
    print(f"\nTier 1 (CRITICAL) - {len(critical)} brands:")
    print(f"  {', '.join(critical[:10])}")
    if len(critical) > 10:
        print(f"  ... and {len(critical) - 10} more")
    
    print(f"\nTier 2 (KNOWN) - {len(known)} brands:")
    print(f"  {', '.join(known[:15])}")
    if len(known) > 15:
        print(f"  ... and {len(known) - 15} more")
    
    print(f"\nE-commerce brands - {len(ecommerce)} brands:")
    print(f"  {', '.join(ecommerce)}")
    
    print("\n" + "=" * 80)
    print("Example tier detection:")
    test_brands = ['paypal', 'usaa', 'ebay', 'amazon', 'walmart', 'netflix', 'nike']
    for brand in test_brands:
        tier = BrandDatabase.get_brand_tier(brand)
        category = BrandDatabase.BRANDS.get(brand, {}).get('category', 'unknown')
        print(f"  {brand:15} → tier: {tier:10} (category: {category})")
    
    print("\n" + "=" * 80)
    print("Test eBay detection:")
    test_texts = [
        "eBay Security Alert",
        "Your ebay order has been shipped",
        "E-Bay Account Verification"
    ]
    for text in test_texts:
        brands = BrandDatabase.find_brand_by_keyword(text)
        print(f"  '{text}' → {brands}")
