"""
Unicode Homograph Detection for Brand Impersonation
===================================================

Detects brand impersonation using Unicode lookalike characters (homoglyphs).

Example attack:
  Visual: "MetaMask"
  Actual: "ΜetаМаѕk" (Greek Μ, Cyrillic а, М, ѕ)
  
This bypasses simple string matching but looks identical to users.

Author: Email Security Analysis System
Date: 2025-12-03
"""

import re
import unicodedata
from typing import List, Set, Dict


class HomographDetector:
    """
    Detects Unicode homograph attacks in text.
    
    Converts lookalike characters to their ASCII equivalents before matching.
    """
    
    # Comprehensive homograph mapping
    # Maps lookalike Unicode characters to their ASCII equivalents
    HOMOGLYPHS = {
        # ================================================================
        # ASCII HOMOGRAPHS (Common typosquatting attacks)
        # ================================================================
        # These handle attacks like "paypaI" (capital I), "g00gle" (zeros)
        'I': 'l',   # Uppercase I → lowercase l (paypaI → paypal)
        'O': 'o',   # Uppercase O → lowercase o
        '0': 'o',   # Zero → lowercase o (g00gle → google)
        '1': 'l',   # One → lowercase l (paypa1 → paypal)
        
        # ================================================================
        # UNICODE HOMOGRAPHS
        # ================================================================
        # Greek letters that look like Latin
        'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I',
        'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T',
        'Υ': 'Y', 'Χ': 'X',
        'α': 'a', 'β': 'b', 'γ': 'y', 'ε': 'e', 'ζ': 'z', 'η': 'n',
        'ι': 'i', 'κ': 'k', 'μ': 'u', 'ν': 'v', 'ο': 'o', 'ρ': 'p',
        'τ': 't', 'υ': 'u', 'χ': 'x',
        
        # Cyrillic letters that look like Latin
        'А': 'A', 'В': 'B', 'С': 'C', 'Е': 'E', 'Н': 'H', 'І': 'I',
        'Ј': 'J', 'К': 'K', 'М': 'M', 'О': 'O', 'Р': 'P', 'Ѕ': 'S',
        'Т': 'T', 'Х': 'X', 'Ү': 'Y', 'Ӏ': 'I',
        'а': 'a', 'с': 'c', 'е': 'e', 'і': 'i', 'ј': 'j', 'о': 'o',
        'р': 'p', 'ѕ': 's', 'х': 'x', 'у': 'y', 'ӏ': 'i',
        
        # Numbers and symbols
        '０': '0', '１': '1', '２': '2', '３': '3', '４': '4',
        '５': '5', '６': '6', '７': '7', '８': '8', '９': '9',
        '－': '-', '＿': '_', '．': '.',
        
        # Mathematical symbols
        '∕': '/', '⁄': '/', '⋅': '.', '∙': '.',
        
        # Other lookalikes
        'Ⅰ': 'I', 'Ⅴ': 'V', 'Ⅹ': 'X', 'Ⅼ': 'L', 'Ⅽ': 'C', 'Ⅾ': 'D', 'Ⅿ': 'M',
        'ⅰ': 'i', 'ⅴ': 'v', 'ⅹ': 'x', 'ⅼ': 'l', 'ⅽ': 'c', 'ⅾ': 'd', 'ⅿ': 'm',
    }
    
    @classmethod
    def normalize_text(cls, text: str) -> str:
        """
        Normalize text by converting homoglyphs to ASCII equivalents.
        
        Args:
            text: Text that may contain homoglyphs
            
        Returns:
            Normalized text with ASCII characters
        """
        if not text:
            return ''
        
        # Step 1: Replace known homoglyphs
        normalized = ''
        for char in text:
            normalized += cls.HOMOGLYPHS.get(char, char)
        
        # Step 2: Unicode NFKD normalization (decomposes characters)
        normalized = unicodedata.normalize('NFKD', normalized)
        
        # Step 3: Remove combining characters (accents, etc.)
        normalized = ''.join(
            char for char in normalized
            if not unicodedata.combining(char)
        )
        
        # Step 4: Try to convert to ASCII, ignore errors
        try:
            normalized = normalized.encode('ascii', 'ignore').decode('ascii')
        except:
            pass
        
        return normalized
    
    @classmethod
    def detect_homograph_attack(cls, text: str, target: str) -> Dict:
        """
        Detect if text contains homograph version of target.
        
        Args:
            text: Text to search (e.g., display name)
            target: Target brand name (e.g., 'metamask')
            
        Returns:
            {
                'detected': bool,
                'original': str,  # Original text
                'normalized': str,  # Normalized text
                'matches': List[str],  # Matched portions
                'confidence': float  # 0-1
            }
        """
        if not text or not target:
            return {'detected': False}
        
        # Normalize both
        text_normalized = cls.normalize_text(text).lower()
        target_normalized = cls.normalize_text(target).lower()
        
        # Check if normalized target is in normalized text
        if target_normalized in text_normalized:
            # Calculate confidence based on character differences
            confidence = cls._calculate_confidence(text, target)
            
            return {
                'detected': True,
                'original': text,
                'normalized': text_normalized,
                'target': target,
                'matches': [target_normalized],
                'confidence': confidence
            }
        
        return {'detected': False}
    
    @classmethod
    def _calculate_confidence(cls, text: str, target: str) -> float:
        """
        Calculate confidence that text contains homograph attack.
        
        Higher confidence = more non-ASCII characters used.
        """
        text_lower = text.lower()
        target_lower = target.lower()
        
        # Count non-ASCII characters that look like ASCII
        non_ascii_count = 0
        for char in text:
            if ord(char) > 127 and char in cls.HOMOGLYPHS:
                non_ascii_count += 1
        
        # If no non-ASCII homoglyphs, might be legitimate
        if non_ascii_count == 0:
            return 0.0
        
        # More homoglyphs = higher confidence of attack
        # 1-2 chars: low confidence (might be typo)
        # 3-5 chars: medium confidence
        # 6+ chars: high confidence
        if non_ascii_count >= 6:
            return 0.9
        elif non_ascii_count >= 3:
            return 0.7
        else:
            return 0.5
    
    @classmethod
    def find_brands_with_homograph_detection(cls, text: str, 
                                             brand_keywords: Dict[str, List[str]]) -> List[Dict]:
        """
        Find brands in text, detecting both normal and homograph matches.
        
        Args:
            text: Text to search
            brand_keywords: Dict of {brand_name: [keyword1, keyword2, ...]}
            
        Returns:
            List of matches with homograph detection info
        """
        if not text:
            return []
        
        matches = []
        text_lower = text.lower()
        text_normalized = cls.normalize_text(text).lower()
        
        for brand_name, keywords in brand_keywords.items():
            for keyword in keywords:
                keyword_lower = keyword.lower()
                keyword_normalized = cls.normalize_text(keyword).lower()
                
                # Check 1: Normal match
                pattern = r'\b' + re.escape(keyword_lower) + r'\b'
                if re.search(pattern, text_lower):
                    matches.append({
                        'brand': brand_name,
                        'keyword': keyword,
                        'match_type': 'exact',
                        'homograph_attack': False,
                        'confidence': 1.0
                    })
                    break
                
                # Check 2: Homograph match
                pattern_normalized = r'\b' + re.escape(keyword_normalized) + r'\b'
                if re.search(pattern_normalized, text_normalized):
                    confidence = cls._calculate_confidence(text, keyword)
                    matches.append({
                        'brand': brand_name,
                        'keyword': keyword,
                        'match_type': 'homograph',
                        'homograph_attack': True,
                        'confidence': confidence,
                        'original_text': text,
                        'normalized_text': text_normalized
                    })
                    break
        
        return matches


# Convenience function for brand database integration
def find_brands_with_homograph_protection(text: str, brand_database) -> List[str]:
    """
    Find brands in text with homograph attack protection.
    
    Args:
        text: Text to search
        brand_database: BrandDatabase class
        
    Returns:
        List of brand names found (including homograph matches)
    """
    if not text:
        return []
    
    # Build brand keywords dict
    brand_keywords = {}
    for brand_name, brand_data in brand_database.BRANDS.items():
        if brand_data.get('is_major_brand'):
            keywords = brand_data.get('keywords', [])
            if keywords:
                brand_keywords[brand_name] = keywords
    
    # Find brands with homograph detection
    matches = HomographDetector.find_brands_with_homograph_detection(
        text, brand_keywords
    )
    
    # Return unique brand names
    return list(set(match['brand'] for match in matches))


# Testing
if __name__ == '__main__':
    print("Homograph Detection Test")
    print("=" * 80)
    
    # Test case 1: Your MetaMask email
    test_text = "ΜetаМаѕk Help's First Site"
    print(f"Original text: {test_text}")
    print(f"Normalized:    {HomographDetector.normalize_text(test_text)}")
    
    result = HomographDetector.detect_homograph_attack(test_text, 'metamask')
    print(f"Detection:     {result}")
    print()
    
    # Test case 2: PayPal homograph
    test_text2 = "Ρаураӏ Security"  # Cyrillic/Greek lookalikes
    print(f"Original text: {test_text2}")
    print(f"Normalized:    {HomographDetector.normalize_text(test_text2)}")
    
    result2 = HomographDetector.detect_homograph_attack(test_text2, 'paypal')
    print(f"Detection:     {result2}")
    print()
    
    # Test case 3: Legitimate text
    test_text3 = "PayPal Official"
    print(f"Original text: {test_text3}")
    print(f"Normalized:    {HomographDetector.normalize_text(test_text3)}")
    
    result3 = HomographDetector.detect_homograph_attack(test_text3, 'paypal')
    print(f"Detection:     {result3}")
