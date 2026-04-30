"""
Actionable Keyword Classifier for Phishing Detection
====================================================

Detects Call-To-Action (CTA) URLs in phishing emails by identifying
actionable keywords near URLs using advanced pattern matching and
obfuscation detection.

Author: Email Security Analysis System
Version: 1.1.0 (optimized imports)
Date: 2025-01-13
"""

# =============================================================================
# STANDARD LIBRARY IMPORTS
# =============================================================================

import csv
import json
import re
import unicodedata
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urlparse

# =============================================================================
# LOCAL APPLICATION IMPORTS
# =============================================================================

from structured_keywords_data import (
    CTA_NOUNS,
    CTA_VERBS,
    HIGH_RISK_COMBINATIONS,
    LOW_RISK_COMBINATIONS,
)

# =============================================================================
# OPTIONAL DEPENDENCIES (for convenience function analyze_email_for_cta)
# =============================================================================

try:
    from email_domain_extractor import EmailDomainExtractor
    from email_feature_extractor import extract_email_features
    FEATURE_EXTRACTORS_AVAILABLE = True
except ImportError:
    FEATURE_EXTRACTORS_AVAILABLE = False
    # Note: Main classifier works without these, only convenience function needs them

class ActionableKeywordClassifier:
    """
    Classifies URLs in emails based on actionable keywords (CTA detection).
    
    This classifier uses a comprehensive taxonomy of phishing keywords
    with fuzzy matching and obfuscation detection to identify high-risk
    URLs that request user action.
    """
    
    def __init__(self, taxonomy_path: Optional[str] = None,
                 context_window: int = 100,
                 enable_fuzzy_matching: bool = True,
                 enable_obfuscation_detection: bool = True):
        """
        Initialize the actionable keyword classifier.
        
        Args:
            taxonomy_path: Path to keyword_taxonomy.csv (auto-detects if None)
            context_window: Number of characters around URL to analyze (default: 150)
            enable_fuzzy_matching: Enable fuzzy/obfuscated keyword matching
            enable_obfuscation_detection: Enable obfuscation scoring
        """
        self.context_window = context_window
        self.enable_fuzzy_matching = enable_fuzzy_matching
        self.enable_obfuscation_detection = enable_obfuscation_detection
        
        # Load taxonomy
        self.taxonomy = self._load_taxonomy(taxonomy_path)
        
        # Build pattern matchers
        self._build_pattern_matchers()
        
        # Build fuzzy matchers (if enabled)
        if self.enable_fuzzy_matching:
            self._build_fuzzy_matchers()
        
        # Obfuscation detection patterns
        if self.enable_obfuscation_detection:
            self._build_obfuscation_patterns()

        # Load structured keyword data (NEW)
        self._init_structured_keywords()

    def _init_structured_keywords(self):
        """
        Initialize structured verb+noun keyword data.
        
        Loads CTA verbs, nouns, and combination rules for flexible pattern matching.
        Builds reverse lookup tables for fast matching.
        """
        
        self.cta_verbs = CTA_VERBS
        self.cta_nouns = CTA_NOUNS
        self.high_risk_combinations = HIGH_RISK_COMBINATIONS
        self.low_risk_combinations = LOW_RISK_COMBINATIONS
        
        # Build reverse lookup tables
        self.verb_lookup = self._build_verb_lookup()
        self.noun_lookup = self._build_noun_lookup()

    def _build_verb_lookup(self) -> dict:
        """
        Build reverse lookup: normalized_form -> base_verb.
        
        Handles grammar variations:
            'login' -> 'log'
            'signin' -> 'sign'
            'logging' -> 'log'
            'verified' -> 'verify'
        
        Returns:
            Dict mapping normalized forms to base verbs
        """
        lookup = {}
        
        for base_verb, info in self.cta_verbs.items():
            # Add base form
            lookup[base_verb] = base_verb
            
            # Add all variants
            for variant in info.get('variants', []):
                lookup[variant] = base_verb
        
        return lookup

    def _build_noun_lookup(self) -> dict:
        """
        Build reverse lookup: normalized_form -> base_noun.
        
        Handles plural forms and abbreviations:
            'accounts' -> 'account'
            'passwords' -> 'password'
            'info' -> 'information'
        
        Returns:
            Dict mapping normalized forms to base nouns
        """
        lookup = {}
        
        for base_noun, info in self.cta_nouns.items():
            # Add base form
            lookup[base_noun] = base_noun
            
            # Add all variants
            for variant in info.get('variants', []):
                lookup[variant] = base_noun
        
        return lookup

    def match_structured_keywords(self, text: str, source: str = 'context') -> list:
        """
        Match CTA patterns using verb+noun structure.
        
        Handles:
        - Grammar variations (sign in, signin, sign-in all normalized)
        - Verb variants (logging, logged -> 'log')
        - Noun variants (accounts -> 'account')
        - Verb+noun combinations with proximity matching
        - Combination rules (high-risk boost, low-risk penalty)
        
        Args:
            text: Text to search (will be normalized)
            source: Source of text ('context', 'link_text', 'url')
            
        Returns:
            List of keyword matches with threat levels
            
        Example:
            >>> match_structured_keywords("Please log in to your account", "context")
            [
                {'keyword': 'log', 'type': 'VERB', 'cta_keyword_strength': 'HIGH', ...},
                {'keyword': 'account', 'type': 'NOUN', 'cta_keyword_strength': 'HIGH', ...},
                {'keyword': 'log account', 'type': 'VERB_NOUN', 'cta_keyword_strength': 'CRITICAL', ...}
            ]
        """
        matches = []
        
        # Normalize text (removes punctuation, etc.)
        normalized = self._normalize_text(text.lower())
        words = normalized.split()
        
        if not words:
            return matches
        
        # Track found items to avoid duplicates
        found_verbs = set()
        found_nouns = set()
        found_combinations = set()
        
        # Pass 1: Find standalone verbs and nouns
        for word in words:
            # Check if verb
            if word in self.verb_lookup:
                base_verb = self.verb_lookup[word]
                if base_verb not in found_verbs:
                    verb_info = self.cta_verbs[base_verb]
                    matches.append({
                        'keyword': base_verb,
                        'matched_form': word,
                        'type': 'VERB',
                        #'cta_keyword_strength': verb_info['cta_keyword_strength'],
                        'cta_keyword_strength': verb_info.get('threat_level', 'MEDIUM'),
                        'category': verb_info['category'],
                        'source': source,
                        'match_type': 'structured_verb',
                        'position': 0,
                        'taxonomy_entry': None,
                    })
                    found_verbs.add(base_verb)
            
            # Check if noun
            if word in self.noun_lookup:
                base_noun = self.noun_lookup[word]
                if base_noun not in found_nouns:
                    noun_info = self.cta_nouns[base_noun]
                    matches.append({
                        'keyword': base_noun,
                        'matched_form': word,
                        'type': 'NOUN',
                        #'cta_keyword_strength': noun_info['cta_keyword_strength'],
                        'cta_keyword_strength': noun_info.get('threat_level', 'MEDIUM'),
                        'category': noun_info['category'],
                        'source': source,
                        'match_type': 'structured_noun',
                        'position': 0,
                        'taxonomy_entry': None,
                    })
                    found_nouns.add(base_noun)
        
        # Pass 2: Find verb+noun combinations
        # Look for patterns: "verb [filler words] noun" within 4 words
        for i, word in enumerate(words):
            # Check if this word is a verb
            if word not in self.verb_lookup:
                continue
            
            base_verb = self.verb_lookup[word]
            
            # Look ahead for BEST noun (within 4 words, max 6 absolute positions)
            # Define filler words to skip
            filler_words = ['the', 'your', 'my', 'our', 'a', 'an', 'to', 'for', 'of',
                           'and', 'or', 'this', 'that', 'these', 'those', 'in', 'on',
                           'at', 'by', 'with']
            
            candidate_nouns = []
            for j in range(i + 1, min(i + 5, len(words))):
                if j - i > 6:          # CTA-5: hard cap on absolute span
                    break
                lookahead_word = words[j]
                if lookahead_word in filler_words:
                    continue
                if lookahead_word in self.noun_lookup:
                    candidate_nouns.append((lookahead_word, self.noun_lookup[lookahead_word]))

            if candidate_nouns:
                # Select noun producing highest-threat combination
                best_word, best_noun = max(
                    candidate_nouns,
                    key=lambda pair: self._calculate_combination_threat(base_verb, pair[1])[1]
                )
                combo_key = (base_verb, best_noun)
                if combo_key not in found_combinations:
                    cta_keyword_strength, boost = self._calculate_combination_threat(base_verb, best_noun)
                    matches.append({
                        'keyword':           f"{base_verb} {best_noun}",
                        'matched_form':      f"{word} {best_word}",
                        'type':              'VERB_NOUN',
                        'cta_keyword_strength': cta_keyword_strength,
                        'verb':              base_verb,
                        'noun':              best_noun,
                        'confidence_boost':  boost,
                        'category':          'VERB_NOUN_COMBINATION',
                        'source':            source,
                        'match_type':        'structured_combination',
                        'position':          0,
                        'taxonomy_entry':    None,
                    })
                    found_combinations.add(combo_key)
                    
                    # Found noun, stop looking ahead for this verb
                    break
        
        return matches

    def _calculate_combination_threat(self, verb: str, noun: str) -> tuple:
        """
        Calculate threat level and confidence boost for verb+noun combination.
        
        IMPROVED: Uses smarter boost calculation that considers individual
        threat levels to make high-threat combinations more powerful.
        
        This fixes the issue where high-threat combinations like "click access"
        (HIGH + HIGH) were only worth 30 points, below the 40% detection threshold.
        
        Priority:
        1. Check high-risk combinations list (manually defined critical patterns)
        2. Check low-risk combinations list (known safe patterns)
        3. Calculate boost based on BOTH individual threat levels (IMPROVED)
        
        Args:
            verb: Base verb (e.g., 'verify', 'click', 'access')
            noun: Base noun (e.g., 'account', 'form', 'portal')
            
        Returns:
            Tuple of (cta_keyword_strength, confidence_boost)
            
        Examples:
            >>> _calculate_combination_threat('verify', 'account')
            ('CRITICAL', 40)  # In high-risk list
            
            >>> _calculate_combination_threat('click', 'access')
            ('HIGH', 40)  # HIGH + HIGH = 40 (BOOSTED from 30!)
            
            >>> _calculate_combination_threat('access', 'form')
            ('MEDIUM', 15)  # MEDIUM + LOW = 15 (reduced from 20)
            
            >>> _calculate_combination_threat('complete', 'form')
            ('LOW', -10)  # In low-risk list
        """
        combo_key = (verb, noun)
        
        # Priority 1: Check manually-defined high-risk combinations
        # These are critical patterns that are always high priority
        if combo_key in self.high_risk_combinations:
            combo_info = self.high_risk_combinations[combo_key]
            return (combo_info['threat'], combo_info['boost'])
        
        # Priority 2: Check manually-defined low-risk combinations
        # These are known safe patterns (e.g., "complete form")
        if combo_key in self.low_risk_combinations:
            combo_info = self.low_risk_combinations[combo_key]
            return (combo_info['threat'], combo_info['penalty'])
        
        # Priority 3: Calculate dynamically based on individual threat levels
        # This is where the improvement happens!
        verb_info = self.cta_verbs[verb]
        noun_info = self.cta_nouns[noun]
        
        #verb_threat = verb_info['cta_keyword_strength']
        #noun_threat = noun_info['cta_keyword_strength']
        verb_threat = verb_info.get('threat_level', 'MEDIUM')
        noun_threat = noun_info.get('threat_level', 'MEDIUM')
        
        # Map threat levels to numeric values
        threat_map = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
        reverse_map = {4: 'CRITICAL', 3: 'HIGH', 2: 'MEDIUM', 1: 'LOW'}
        
        verb_level = threat_map.get(verb_threat, 2)
        noun_level = threat_map.get(noun_threat, 2)
        
        # Calculate average for threat level classification
        avg_threat = (verb_level + noun_level) / 2
        cta_keyword_strength = reverse_map[min(4, int(avg_threat + 0.5))]
        
        # ========================================================================
        # IMPROVED: Smarter boost calculation
        # ========================================================================
        # Consider BOTH individual threats, not just average
        # This makes high-threat combinations more powerful and detection more robust
        
        # Pattern 1: Both HIGH or higher (3+) → Very strong (40 points)
        # Examples: click+access, verify+information, secure+account
        if verb_level >= 3 and noun_level >= 3:
            boost = 40
            cta_keyword_strength = 'HIGH'  # Ensure it's classified as HIGH
        
        # Pattern 2: One HIGH, one MEDIUM → Strong (35 points)
        # Examples: click+form (if form were medium), access+portal
        elif (verb_level == 3 and noun_level == 2) or (verb_level == 2 and noun_level == 3):
            boost = 35
            cta_keyword_strength = 'HIGH'
        
        # Pattern 3: Both MEDIUM → Moderate (25 points)
        # Examples: update+profile, tap+link
        elif verb_level == 2 and noun_level == 2:
            boost = 25
            cta_keyword_strength = 'MEDIUM'
        
        # Pattern 4: One HIGH, one LOW → Moderate-weak (25 points)
        # Examples: click+file, verify+document
        elif (verb_level == 3 and noun_level == 1) or (verb_level == 1 and noun_level == 3):
            boost = 25
            cta_keyword_strength = 'MEDIUM'
        
        # Pattern 5: One MEDIUM, one LOW → Weak (15 points)
        # Examples: access+form, update+file
        elif (verb_level == 2 and noun_level == 1) or (verb_level == 1 and noun_level == 2):
            boost = 15
            cta_keyword_strength = 'MEDIUM'
        
        # Pattern 6: Both LOW → Very weak (8 points)
        # Examples: view+file, open+document
        elif verb_level == 1 and noun_level == 1:
            boost = 8
            cta_keyword_strength = 'LOW'
        
        # Fallback: Use average-based calculation (shouldn't reach here)
        else:
            boost_map = {'CRITICAL': 40, 'HIGH': 30, 'MEDIUM': 20, 'LOW': 10}
            boost = boost_map.get(cta_keyword_strength, 20)
        
        return (cta_keyword_strength, boost)

    def calculate_structured_confidence(self, matches: list) -> int:
        """
        Calculate confidence score from structured keyword matches.
        
        Scoring strategy:
        - If VERB_NOUN combinations found: Use their boosts (highest priority)
        - Else: Sum standalone VERB and NOUN scores
        
        Weights:
        - VERB_NOUN combinations: confidence_boost value (40/30/20/10 or negative)
        - Standalone VERBs (no combinations): 20 (HIGH), 15 (MEDIUM), 10 (LOW)
        - Standalone NOUNs (no combinations): 15 (HIGH), 10 (MEDIUM), 5 (LOW)
        
        Args:
            matches: List of structured keyword matches
            
        Returns:
            Confidence score (0-100)
            
        Example:
            # With combination: "verify account"
            matches = [
                {'type': 'VERB', 'keyword': 'verify'},
                {'type': 'NOUN', 'keyword': 'account'},
                {'type': 'VERB_NOUN', 'confidence_boost': 40}
            ]
            Result: 40 (only count combination, not standalone)
            
            # Without combination: "click" and "access"
            matches = [
                {'type': 'VERB', 'keyword': 'click', 'cta_keyword_strength': 'HIGH'},
                {'type': 'VERB', 'keyword': 'access', 'cta_keyword_strength': 'MEDIUM'}
            ]
            Result: 20 + 15 = 35
        """
        confidence = 0
        
        # Separate by type
        combinations = [m for m in matches if m.get('type') == 'VERB_NOUN']
        verbs = [m for m in matches if m.get('type') == 'VERB']
        nouns = [m for m in matches if m.get('type') == 'NOUN']
        
        # Priority 1: If we have combinations, only count those
        if combinations:
            for match in combinations:
                confidence += match.get('confidence_boost', 0)
        else:
            # Priority 2: Count standalone verbs
            for match in verbs:
                threat = match.get('cta_keyword_strength', 'LOW')
                if threat == 'HIGH':
                    confidence += 20
                elif threat == 'MEDIUM':
                    confidence += 15
                else:  # LOW
                    confidence += 10
            
            # Priority 3: Count standalone nouns
            for match in nouns:
                threat = match.get('cta_keyword_strength', 'LOW')
                if threat == 'HIGH':
                    confidence += 15
                elif threat == 'MEDIUM':
                    confidence += 10
                else:  # LOW
                    confidence += 5
        
        # Cap at 100
        return min(confidence, 100)

    def _deduplicate_structured_matches(self, matches: list) -> list:
        """
        Remove duplicate matches, keeping highest confidence/threat.
        
        Priority:
        1. Source (link_text > url > context)  ← NEW!
        2. VERB_NOUN combinations > standalone VERBs/NOUNs
        3. Higher threat level > lower threat level
        """
        seen = {}
        
        for match in matches:
            keyword = match.get('keyword', '')
            
            if keyword not in seen:
                seen[keyword] = match
            else:
                existing = seen[keyword]
                
                # ============================================================
                # NEW: Priority 0 - Source priority (link_text beats context)
                # ============================================================
                source_priority = {'link_text': 3, 'url': 2, 'context': 1}
                match_source_score = source_priority.get(match.get('source', 'context'), 1)
                existing_source_score = source_priority.get(existing.get('source', 'context'), 1)
                
                if match_source_score > existing_source_score:
                    # Match has higher priority source - keep it
                    seen[keyword] = match
                    continue
                elif match_source_score < existing_source_score:
                    # Existing has higher priority source - keep existing
                    continue
                # Same source priority - check other factors
                # ============================================================
                
                # Priority 1: Combinations over standalone
                if match.get('type') == 'VERB_NOUN' and existing.get('type') != 'VERB_NOUN':
                    seen[keyword] = match
                elif existing.get('type') == 'VERB_NOUN' and match.get('type') != 'VERB_NOUN':
                    continue
                else:
                    # Both same type, keep higher threat level
                    threat_map = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
                    match_threat = threat_map.get(match.get('cta_keyword_strength', 'LOW'), 1)
                    existing_threat = threat_map.get(existing.get('cta_keyword_strength', 'LOW'), 1)
                    
                    if match_threat > existing_threat:
                        seen[keyword] = match
        
        return list(seen.values())  

    @staticmethod
    def deduplicate_keywords(keywords: List[str]) -> List[str]:
        """
        Remove duplicate keywords while preserving order.
        
        Args:
            keywords: List of matched keywords (may have duplicates)
            
        Returns:
            List of unique keywords in order of first appearance
            
        Example:
            >>> deduplicate_keywords(['Sign On', 'click on', 'click on'])
            ['Sign On', 'click on']
        """
        seen = set()
        unique = []
        for keyword in keywords:
            keyword_lower = keyword.lower()
            if keyword_lower not in seen:
                seen.add(keyword_lower)
                unique.append(keyword)
        return unique
    
    def _load_taxonomy(self, taxonomy_path: Optional[str] = None) -> List[Dict]:
        """Load keyword taxonomy from CSV file."""
        if taxonomy_path is None:
            # Try common locations
            possible_paths = [
                'keyword_taxonomy.csv',
                '/mnt/user-data/outputs/keyword_taxonomy.csv',
                Path(__file__).parent / 'keyword_taxonomy.csv',
            ]
            
            for path in possible_paths:
                if Path(path).exists():
                    taxonomy_path = path
                    break
            
            if taxonomy_path is None:
                raise FileNotFoundError(
                    "keyword_taxonomy.csv not found. Please provide taxonomy_path."
                )
        
        taxonomy = []
        with open(taxonomy_path, 'r', encoding='utf-8') as f:
            reader = csv.DictReader(f)
            for row in reader:
                taxonomy.append({
                    'id': row['ID'],
                    'category': row['Category'],
                    'keyword': row['Keyword'],
                    'frequency': int(row['Frequency']),
                    'cta_keyword_strength': row['cta_keyword_strength'],
                    'pattern': row['Matched_Pattern'],
                    'obfuscation_score': int(row['Obfuscation_Score']),
                    'obfuscation_indicators': row['Obfuscation_Indicators'],
                    'description': row['Description']
                })
        
        return taxonomy
    
    def _build_pattern_matchers(self):
        """Build regex patterns for fast keyword matching."""
        self.keyword_patterns = {
            'CRITICAL': [],
            'HIGH': [],
            'MEDIUM': [],
            'LOW': []
        }
        
        # Group keywords by threat level
        for entry in self.taxonomy:
            cta_keyword_strength = entry['cta_keyword_strength']
            keyword = entry['keyword']
            
            # Escape special regex chars but keep spaces
            escaped = re.escape(keyword)
            
            # Make spaces flexible (allow multiple spaces, newlines, etc.)
            flexible = escaped.replace(r'\ ', r'\s+')
            
            # Create case-insensitive pattern
            # Add word boundaries to prevent substring matches (e.g., "log" in "catalog")
            pattern = re.compile(r'\b' + flexible + r'\b', re.IGNORECASE)
            
            self.keyword_patterns[cta_keyword_strength].append({
                'pattern': pattern,
                'keyword': keyword,
                'entry': entry
            })
    
    def _build_fuzzy_matchers(self):
        """Build fuzzy matching patterns for obfuscation detection."""
        # Leet speak substitutions
        self.leet_map = {
            'a': '[a4@аά]',
            'e': '[e3éеė]',
            'i': '[i1!|íіị]',
            'o': '[o0оọό]',
            's': '[s5$]',
            't': '[t7+]',
            'l': '[l1|іị]',
            'c': '[c(<сċ]',
            'g': '[g9]',
            'b': '[b8]',
        }
        
        # Build fuzzy patterns for high-priority keywords
        self.fuzzy_patterns = []
        
        priority_keywords = [
            'click here', 'verify account', 'verify information',
            'confirm identity', 'update account', 'login', 'sign on',
            'reset password', 'restore access', 'activate now'
        ]
        
        for keyword in priority_keywords:
            fuzzy_pattern = self._create_fuzzy_pattern(keyword)
            if fuzzy_pattern:
                self.fuzzy_patterns.append({
                    'pattern': fuzzy_pattern,
                    'keyword': keyword,
                    'type': 'fuzzy'
                })
    
    def _create_fuzzy_pattern(self, keyword: str) -> Optional[re.Pattern]:
        """
        Create a fuzzy regex pattern for a keyword.
        
        Handles:
        - Leet speak (1 for i, 3 for e, etc.)
        - Flexible separators between words (spaces, dashes, underscores)
        - Spaces inserted inside words (c lick, cl ick, etc.)
        """
        try:
            pattern_parts = []
            
            for word in keyword.lower().split():
                # Apply leet substitutions to each character
                fuzzy_chars = []
                for char in word:
                    if char in self.leet_map:
                        fuzzy_chars.append(self.leet_map[char])
                    else:
                        fuzzy_chars.append(char)
                
                # NEW: Allow optional spaces/separators between characters within word
                # This catches: c lick, cl ick, c-lick, etc.
                fuzzy_word = r'[\s\-_]*'.join(fuzzy_chars)
                
                pattern_parts.append(fuzzy_word)
            
            # Join words with flexible spacing/separators
            pattern_str = r'[\s\-_]+'.join(pattern_parts)  # Changed * to + (require at least one separator)
            
            return re.compile(pattern_str, re.IGNORECASE)
        
        except Exception as e:
            # Silently skip - exact matching will be used instead
            return None
    
    def _build_obfuscation_patterns(self):
        """Build patterns for obfuscation detection."""
        self.obfuscation_patterns = {
            # Homoglyph detection (Cyrillic/Greek in Latin text)
            'homoglyph': re.compile(r'[\u0400-\u04FF\u0370-\u03FF]'),
            
            # Multiple consecutive spaces
            'spacing': re.compile(r'\s{2,}'),
            
            # Letter spacing (c l i c k)
            'letter_spacing': re.compile(r'\b\w\s+\w\s+\w\s+\w\b'),
            
            # ALL CAPS with urgency
            'caps_urgency': re.compile(r'\b[A-Z]{3,}\s+(?:NOW|IMMEDIATELY|URGENT)\b'),
            
            # Embedded separators
            'separators': re.compile(r'\w[\-_\.]\w'),
            
            # Zero-width characters
            'zero_width': re.compile(r'[\u200B-\u200D\uFEFF]'),
            
            # Repeated characters (cliiick)
            'repetition': re.compile(r'([a-z])\1{2,}', re.IGNORECASE),
        }
    
    def normalize_text(self, text: str) -> str:
        """
        Normalize text for matching.
        
        Performs:
        - Lowercase conversion
        - Unicode normalization (NFD)
        - Accent removal
        - Multiple space collapse
        """
        # Lowercase
        text = text.lower()
        
        # Unicode normalization
        text = unicodedata.normalize('NFD', text)
        
        # Remove accents
        text = ''.join(
            char for char in text
            if unicodedata.category(char) != 'Mn'
        )
        
        # Collapse multiple spaces
        text = re.sub(r'\s+', ' ', text)
        
        return text
    
    def _normalize_unicode_homoglyphs(self, text: str) -> str:
        """
        Normalize Unicode homoglyphs to prevent evasion.
        
        Phishers use Greek/Cyrillic letters that look like Latin letters:
        - "Cοnfirm" (Greek omicron) → "Confirm" (Latin o)
        - User sees: looks identical
        - Code sees: different Unicode characters (breaks matching!)
        
        This converts common homoglyphs to their Latin equivalents.
        
        Args:
            text: Text with potential Unicode homoglyphs
            
        Returns:
            Text with Latin characters
            
        Examples:
            >>> _normalize_unicode_homoglyphs("Cοnfirm")  # Greek omicron
            "Confirm"  # Latin o
            
            >>> _normalize_unicode_homoglyphs("Updαte")  # Greek alpha
            "Update"  # Latin a
        """
        
        if not text:
            return text
        
        # Step 1: NFD normalization (decompose combined characters)
        text = unicodedata.normalize('NFD', text)
        
        # Step 2: Remove combining marks
        text = ''.join(char for char in text 
                       if unicodedata.category(char) != 'Mn')
        
        # Step 3: Homoglyph mapping
        # Common substitutions used by phishers
        homoglyph_map = {
            # Greek letters → Latin equivalents
            'α': 'a', 'Α': 'A',  # Greek alpha
            'β': 'b', 'Β': 'B',  # Greek beta
            'ε': 'e', 'Ε': 'E',  # Greek epsilon
            'ι': 'i', 'Ι': 'I',  # Greek iota
            'κ': 'k', 'Κ': 'K',  # Greek kappa
            'ν': 'v', 'Ν': 'V',  # Greek nu
            'ο': 'o', 'Ο': 'O',  # Greek omicron (VERY COMMON!)
            'ρ': 'p', 'Ρ': 'P',  # Greek rho
            'τ': 't', 'Τ': 'T',  # Greek tau
            'υ': 'y', 'Υ': 'Y',  # Greek upsilon
            'χ': 'x', 'Χ': 'X',  # Greek chi
            
            # Cyrillic letters → Latin equivalents
            'а': 'a', 'А': 'A',  # Cyrillic a
            'е': 'e', 'Е': 'E',  # Cyrillic e (Ye)
            'і': 'i', 'І': 'I',  # Cyrillic i
            'о': 'o', 'О': 'O',  # Cyrillic o
            'р': 'p', 'Р': 'P',  # Cyrillic r (looks like p)
            'с': 'c', 'С': 'C',  # Cyrillic s (looks like c)
            'у': 'y', 'У': 'Y',  # Cyrillic u (looks like y)
            'х': 'x', 'Х': 'X',  # Cyrillic h (looks like x)
            
            # More Cyrillic
            'ԁ': 'd', 'Ԁ': 'D',
            'ѕ': 's', 'Ѕ': 'S',
            'һ': 'h', 'Һ': 'H',
            'ј': 'j', 'Ј': 'J',
            'ԛ': 'q', 'Ԛ': 'Q',
        }
        
        # Apply mapping
        for homoglyph, latin in homoglyph_map.items():
            text = text.replace(homoglyph, latin)
        
        # Step 4: NFC normalization (recompose)
        text = unicodedata.normalize('NFC', text)
        
        return text

    def normalize_for_obfuscation(self, text: str) -> str:
        """
        Aggressive normalization to remove common obfuscation techniques.
        
        Handles:
        - Embedded separators (sign.in → signin, s.i.g.n → sign)
        - Letter spacing (s i g n → sign)
        - Multiple spaces (sign  in → signin)
        - Leet speak (cl1ck → click, s1gn → sign)
        - Zero-width characters
        
        Args:
            text: Text to normalize
            
        Returns:
            Normalized text with obfuscation removed
        """
        # Lowercase
        text = text.lower()
        
        # Leet speak normalization
        leet_map = {
            '1': 'i', '!': 'i',
            '3': 'e',
            '4': 'a', '@': 'a',
            '5': 's', '$': 's',
            '7': 't',
            '0': 'o',
            '9': 'g',
        }
        for leet, normal in leet_map.items():
            text = text.replace(leet, normal)
        
        # Remove common separators between letters
        # sign.in → signin, s.i.g.n → sign, ver ify → verify
        text = re.sub(r'([a-z])[\.\-_\s]+([a-z])', r'\1\2', text)
        
        # Collapse remaining multiple spaces
        text = re.sub(r'\s+', ' ', text)
        
        # Remove zero-width characters
        text = re.sub(r'[\u200B-\u200D\uFEFF]', '', text)
        
        # Unicode normalization (handle homoglyphs)
        import unicodedata
        text = unicodedata.normalize('NFKD', text)
        text = ''.join([c for c in text if not unicodedata.combining(c)])
        
        return text.strip()

    def detect_obfuscation(self, text: str) -> Dict:
        """
        Detect obfuscation techniques in text.
        
        Returns:
            Dictionary with obfuscation score and detected techniques
        """
        if not self.enable_obfuscation_detection:
            return {'score': 0, 'techniques': []}
        
        score = 0
        techniques = []
        
        # Check each obfuscation pattern
        if self.obfuscation_patterns['homoglyph'].search(text):
            score += 3
            techniques.append('HOMOGLYPH')
        
        if self.obfuscation_patterns['spacing'].search(text):
            score += 2
            techniques.append('SUSPICIOUS_SPACING')
        
        if self.obfuscation_patterns['letter_spacing'].search(text):
            score += 2
            techniques.append('LETTER_SPACING')
        
        if self.obfuscation_patterns['caps_urgency'].search(text):
            score += 3
            techniques.append('CAPS_URGENCY')
        
        if self.obfuscation_patterns['separators'].search(text):
            score += 2
            techniques.append('EMBEDDED_SEPARATORS')
        
        if self.obfuscation_patterns['zero_width'].search(text):
            score += 3
            techniques.append('ZERO_WIDTH_CHARS')
        
        if self.obfuscation_patterns['repetition'].search(text):
            score += 1
            techniques.append('CHAR_REPETITION')
        
        return {
            'score': score,
            'techniques': techniques
        }
    
    def find_all_cta_keywords(self, email_content: str) -> List[Dict]:
        """
        Find all CTA keyword occurrences in email with their positions.
        
        This enables keyword-first matching strategy where we:
        1. Find all CTAs in the email
        2. Check if URLs exist near each CTA
        3. Match based on proximity
        
        Args:
            email_content: Full email text (cleaned)
            
        Returns:
            List of CTA matches with positions and context windows,
            deduplicated by position to avoid counting same match multiple times
        """
        cta_matches = []
        seen_positions = set()  # Track (position, keyword) to deduplicate
        
        for keyword_info in self.taxonomy:
            pattern_str = keyword_info['pattern']
            
            # Handle GENERAL_PATTERN - create pattern from keyword
            if pattern_str == 'GENERAL_PATTERN':
                # Escape special regex characters and create word boundary pattern
                keyword_escaped = re.escape(keyword_info['keyword'])
                pattern_str = r'\b' + keyword_escaped.replace(r'\ ', r'\s*') + r'\b'
            
            # Compile pattern if it's a string
            if isinstance(pattern_str, str):
                try:
                    pattern = re.compile(pattern_str, re.IGNORECASE)
                except:
                    # Skip invalid patterns
                    continue
            else:
                pattern = pattern_str
            
            # Find all occurrences of this keyword
            for match in pattern.finditer(email_content):
                # Create unique key for this match position and matched text
                # This prevents duplicate entries when multiple taxonomy entries
                # use the same regex pattern
                match_key = (match.start(), match.group(0).lower())
                
                if match_key in seen_positions:
                    # Already recorded this exact match
                    continue
                
                seen_positions.add(match_key)
                
                # Calculate context window around this keyword
                window_start = max(0, match.start() - self.context_window)
                window_end = min(len(email_content), match.end() + self.context_window)
                
                cta_matches.append({
                    'keyword': keyword_info['keyword'],
                    'position': match.start(),
                    'end_position': match.end(),
                    'matched_text': match.group(0),
                    'cta_keyword_strength': keyword_info['cta_keyword_strength'],
                    'category': keyword_info['category'],
                    'context_start': window_start,
                    'context_end': window_end,
                    'context_text': email_content[window_start:window_end]
                })
        
        # Sort by position
        cta_matches.sort(key=lambda x: x['position'])
        
        return cta_matches
    
    def extract_url_context(self, content: str, url: str, 
                           window: Optional[int] = None,
                           raw_html: Optional[str] = None,
                           cta_keywords: Optional[List[Dict]] = None) -> Dict:
        """
        Extract context around a URL in email content.
        
        Uses keyword-first strategy for HTML emails:
        1. Find all CTA keywords in email with positions
        2. For URLs hidden in href, find URL position in HTML
        3. Check which CTA keywords are near the URL
        4. Return context from matching CTA regions
        
        Args:
            content: Cleaned email content (text)
            url: The URL to find
            window: Context window size (uses self.context_window if None)
            raw_html: Optional raw HTML to find URL position
            cta_keywords: Pre-computed CTA keyword matches (for efficiency)
            
        Returns:
            Dictionary with context information
        """
        if window is None:
            window = self.context_window
        
        # Try to find URL in cleaned content (Method A: Direct visibility)
        url_pos = content.find(url)
        
        if url_pos == -1:
            # Try without protocol
            url_no_protocol = re.sub(r'^https?://', '', url)
            url_pos = content.find(url_no_protocol)
        
        if url_pos == -1:
            # Try to find just the domain
            try:
                parsed = urlparse(url)
                domain = parsed.netloc
                url_pos = content.find(domain)
            except:
                pass
        
        # Method A: URL found in cleaned content (easy case)
        if url_pos != -1:
            start = max(0, url_pos - window)
            end = min(len(content), url_pos + len(url) + window)
            
            return {
                'found': True,
                'position': url_pos,
                'before': content[start:url_pos],
                'after': content[url_pos + len(url):end],
                'full_context': content[start:end],
                'method': 'direct'
            }
        
        # Method B: URL hidden in href - use keyword-first strategy
        if raw_html:
            # Find URL position in HTML
            html_pos = raw_html.find(url)
            
            # Also try URL-encoded versions
            if html_pos == -1:
                try:
                    encoded_url = quote(url, safe=':/?#[]@!$&\'()*+,;=')
                    html_pos = raw_html.find(encoded_url)
                except:
                    pass
            
            if html_pos != -1:
                # Found URL in HTML - now use keyword-first strategy
                # Extract HTML region around URL (larger window for HTML)
                html_window = window * 3  # Larger because of HTML tags
                html_start = max(0, html_pos - html_window)
                html_end = min(len(raw_html), html_pos + len(url) + html_window)
                html_region = raw_html[html_start:html_end]
                
                # Clean this HTML region
                try:
                    from bs4 import BeautifulSoup
                    import quopri
                    
                    # Decode quoted-printable if present
                    try:
                        html_region_decoded = quopri.decodestring(html_region.encode()).decode('utf-8', errors='ignore')
                    except:
                        html_region_decoded = html_region
                    
                    # Remove all style attributes to prevent CSS leakage
                    html_region_clean = re.sub(r'\s*style\s*=\s*["\'][^"\']*["\']', '', html_region_decoded, flags=re.IGNORECASE)
                    
                    soup = BeautifulSoup(html_region_clean, 'html.parser')
                    
                    # Remove non-content tags
                    for tag in soup(['script', 'style', 'head', 'meta', 'link', 'noscript']):
                        tag.decompose()
                    
                    # Get text
                    region_text = soup.get_text(separator=' ', strip=True)
                    region_text = re.sub(r'\s+', ' ', region_text).strip()
                    
                    # If we have pre-computed CTA keywords, use keyword-first matching
                    if cta_keywords:
                        # Find which CTAs appear in this region
                        matching_ctas = []
                        for cta in cta_keywords:
                            # Check if CTA keyword appears in this cleaned region
                            if cta['matched_text'].lower() in region_text.lower():
                                matching_ctas.append(cta)
                        
                        if matching_ctas:
                            # Use the CTA context that's closest to the URL
                            # (the one that appears in the region)
                            best_cta = matching_ctas[0]
                            
                            return {
                                'found': True,
                                'position': html_pos,
                                'before': '',
                                'after': '',
                                'full_context': region_text,
                                'method': 'keyword_first',
                                'matched_ctas': matching_ctas
                            }
                    
                    # No pre-computed CTAs or none matched - use region as-is
                    return {
                        'found': True,
                        'position': html_pos,
                        'before': '',
                        'after': '',
                        'full_context': region_text,
                        'method': 'html_region'
                    }
                
                except Exception as e:
                    # BeautifulSoup failed, fall through to default
                    pass
        
        # Method C: Fallback - use entire cleaned content for keyword matching
        # This handles cases where URL is deeply hidden but CTAs are visible
        if cta_keywords and len(cta_keywords) > 0:
            # Use entire cleaned email, but rely on CTA keyword positions
            # to determine if this URL should be matched
            return {
                'found': False,  # URL not directly found
                'position': -1,
                'before': '',
                'after': '',
                'full_context': content,  # Use entire cleaned email
                'method': 'full_content_keyword_first'
            }
        
        # Method D: Last resort - use beginning of content
        if len(content) > window * 2:
            context = content[:window * 2]
        else:
            context = content
        
        return {
            'found': False,
            'position': -1,
            'before': '',
            'after': '',
            'full_context': context,
            'method': 'fallback'
        }
    
    def extract_url_context_simple(self, url: str, content: str, 
                                   raw_html: Optional[str] = None,
                                   window: Optional[int] = None) -> str:
        """
        Extract context around a specific URL - SIMPLE URL-first approach.
        
        This focuses on ONE URL at a time, extracting text only around that URL.
        No cross-contamination from distant keywords.
        
        Args:
            url: The URL to find
            content: Cleaned email text
            raw_html: Raw HTML (for hidden URLs in href attributes)
            window: Context window size (uses self.context_window if None)
            
        Returns:
            Context string around this URL (empty if not found)
        """
        if window is None:
            window = self.context_window
        
        # Method 1: URL visible in cleaned text
        url_pos = content.find(url)
        
        if url_pos == -1:
            # Try without protocol
            url_no_protocol = re.sub(r'^https?://', '', url)
            url_pos = content.find(url_no_protocol)
        
        if url_pos == -1:
            # Try just domain
            try:
                domain = urlparse(url).netloc
                url_pos = content.find(domain)
            except:
                pass
        
        # Found in text - extract context
        if url_pos != -1:
            start = max(0, url_pos - window)
            end = min(len(content), url_pos + len(url) + window)
            return content[start:end]
        
        # Method 2: URL hidden in HTML (in href attribute)
        if raw_html:
            # Find <a> tag with this URL
            # Try multiple patterns for robustness
            patterns = [
                rf'<a[^>]*href=["\']?{re.escape(url)}["\']?[^>]*>([^<]*)</a>',
                rf'<a[^>]*href=["\']?{re.escape(url[:60])}[^>]*>([^<]*)</a>',  # Partial URL
            ]
            
            for pattern in patterns:
                match = re.search(pattern, raw_html, re.IGNORECASE)
                if match:
                    # Get HTML region around the <a> tag
                    match_pos = match.start()
                    html_start = max(0, match_pos - window * 2)  # Wider window for HTML tags
                    html_end = min(len(raw_html), match_pos + len(match.group(0)) + window * 2)
                    html_region = raw_html[html_start:html_end]
                    
                    # Convert HTML to text
                    try:
                        from bs4 import BeautifulSoup
                        soup = BeautifulSoup(html_region, 'html.parser')
                        text_context = soup.get_text(separator=' ')
                        # Clean up whitespace
                        text_context = ' '.join(text_context.split())
                        return text_context
                    except:
                        # Fallback: rough HTML stripping
                        text_context = re.sub(r'<[^>]+>', ' ', html_region)
                        text_context = ' '.join(text_context.split())
                        return text_context
        
        # Not found - return empty context
        return ""

    def match_keywords_in_context(self, context, link_text=None, url=None):
        """
        Enhanced keyword matching with structured verb+noun approach.
        
        Combines:
        1. Fixed high-confidence phrases (existing)
        2. Structured verb+noun patterns (new)
        """
        all_matches = []
        
        # Method 1: Fixed phrases (existing)
        fixed_matches = self._search_keywords_in_text(context, 'context')
        all_matches.extend(fixed_matches)
        
        # Method 2: Structured patterns (NEW)
        structured_matches = self.match_structured_keywords(context, 'context')
        all_matches.extend(structured_matches)
        
        # Search link_text if provided
        if link_text:
            fixed_link = self._search_keywords_in_text(link_text, 'link_text')
            all_matches.extend(fixed_link)
            
            # NEW: Add structured matching for link_text
            structured_link = self.match_structured_keywords(link_text, 'link_text')
            all_matches.extend(structured_link)
        
        # Search URL if provided
        if url:
            url_matches = self._search_keywords_in_url(url)
            all_matches.extend(url_matches)
            
            # NEW: Add structured matching for URL
            structured_url = self.match_structured_keywords(url, 'url')
            all_matches.extend(structured_url)
        
        # Deduplicate (keep highest threat level)
        deduplicated = self._deduplicate_structured_matches(all_matches)
        
        return deduplicated

    def _search_keywords_in_text(self, text: str, source: str) -> List[Dict]:
        """
        Search for keywords in a text string, tagging with source.
        
        Args:
            text: Text to search in
            source: Source identifier ('link_text', 'context', etc.)
        
        Returns:
            List of matched keywords with 'source' field
        """
        matches = []
        
        if not text or not text.strip():
            return matches
        
        # Normalize text for matching
        # FIRST: Normalize Unicode homoglyphs (Fix 4)
        text = self._normalize_unicode_homoglyphs(text)
        
        # THEN: Apply regular normalization
        normalized = self.normalize_text(text)
        
        # PASS 1: Try exact patterns first (by threat level priority)
        for cta_keyword_strength in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            for pattern_info in self.keyword_patterns[cta_keyword_strength]:
                match = pattern_info['pattern'].search(text)
                if match:
                    matches.append({
                        'keyword': pattern_info['keyword'],
                        'cta_keyword_strength': cta_keyword_strength,
                        'category': pattern_info['entry']['category'],
                        'match_type': 'exact',
                        'matched_text': match.group(0),
                        'position': match.start(),
                        'taxonomy_entry': pattern_info['entry'],
                        'source': source  # ← NEW: Track source!
                    })
        
        # PASS 2: Normalization-based fuzzy matching (if no exact matches)
        if self.enable_fuzzy_matching and not matches:
            # Apply aggressive normalization to remove obfuscation
            deobfuscated = self.normalize_for_obfuscation(text)
            
            # Try all keywords from taxonomy
            for cta_keyword_strength in self.keyword_patterns:
                for pattern_info in self.keyword_patterns[cta_keyword_strength]:
                    keyword = pattern_info['keyword'].lower()
                    normalized_kw = self.normalize_for_obfuscation(keyword)
                    
                    # Check if normalized keyword appears in deobfuscated text
                    if normalized_kw in deobfuscated:
                        matches.append({
                            'keyword': pattern_info['keyword'],
                            'cta_keyword_strength': 'HIGH',  # Obfuscated = suspicious
                            'category': pattern_info['entry']['category'],
                            'match_type': 'fuzzy_normalized',
                            'matched_text': keyword,
                            'position': 0,
                            'taxonomy_entry': pattern_info['entry'],
                            'source': source  # ← NEW: Track source!
                        })
                        break
                
                if matches:
                    break
            
            # If still no matches, try priority keywords
            if not matches:
                priority_keywords = [
                    # Click/action commands
                    'click here', 'click', 'sign in', 'sign on', 'log in', 'login',
                    'log', 'logging',
                    
                    # Verification keywords
                    'verify account', 'verify information', 'verify', 'verification',
                    'confirm identity', 'confirm', 'confirmation',
                    'validate account', 'validate', 'validation',
                    
                    # Account actions
                    'update account', 'update', 'activate', 'reactivate',
                    'restore access', 'restore', 'reset password', 'reset',
                    
                    # Registration
                    'register', 'registration', 'claim',
                    
                    # Downloads
                    'download', 'secure', 'security',
                ]
                
                for keyword in priority_keywords:
                    normalized_kw = self.normalize_for_obfuscation(keyword)
                    if normalized_kw in deobfuscated:
                        matches.append({
                            'keyword': keyword,
                            'cta_keyword_strength': 'HIGH',
                            'category': 'OBFUSCATED',
                            'match_type': 'fuzzy_normalized',
                            'matched_text': keyword,
                            'position': 0,
                            'taxonomy_entry': None,
                            'source': source  # ← NEW: Track source!
                        })
        
        return matches    
    
    def _search_keywords_in_url(self, url: str, source: str = 'url') -> List[Dict]:
        """
        Search for keywords in URL path and domain.
        
        Extracts keywords from:
        - URL path segments (e.g., /login, /verify, /confirm)
        - Query parameters
        
        Args:
            url: URL to search in
            source: Source identifier (default: 'url')
        
        Returns:
            List of matched keywords with 'source' field
        """
        matches = []
        
        if not url or not url.strip():
            return matches
        
        # Extract path from URL
        try:
            from urllib.parse import urlparse, parse_qs
            parsed = urlparse(url)
            
            # Get path segments
            path = parsed.path.lower()
            path_segments = [seg for seg in path.split('/') if seg]
            
            # Get query parameters
            query_params = parse_qs(parsed.query)
            query_text = ' '.join([k.lower() for k in query_params.keys()])
            
            # Combine for searching
            url_text = ' '.join(path_segments) + ' ' + query_text
            
        except Exception:
            # If parsing fails, just use the URL as-is
            url_text = url.lower()
        
        # Search for priority keywords in URL
        priority_keywords = [
            'login', 'signin', 'sign-in', 'log-in',
            'verify', 'verification', 'confirm', 'confirmation',
            'validate', 'validation', 'authenticate', 'auth',
            'update', 'reset', 'restore', 'recover',
            'activate', 'reactivate', 'enable',
            'register', 'signup', 'sign-up',
            'account', 'profile', 'user',
            'secure', 'security', 'protect'
        ]
        
        # Normalize for matching
        url_text_normalized = self.normalize_for_obfuscation(url_text)
        
        for keyword in priority_keywords:
            keyword_normalized = self.normalize_for_obfuscation(keyword)
            
            if keyword_normalized in url_text_normalized:
                matches.append({
                    'keyword': keyword,
                    'cta_keyword_strength': 'MEDIUM',  # URL keywords = medium threat
                    'category': 'URL_PATH',
                    'match_type': 'url_path',
                    'matched_text': keyword,
                    'position': 0,
                    'taxonomy_entry': None,
                    'source': source  # ← Track source!
                })
        
        return matches
        
    def classify_url(self, url: str, context: str, 
                     link_text: str = '',
                     existing_analysis: Optional[Dict] = None) -> Dict:
        """
        Classify a single URL based on actionable keywords in context.
        
        Args:
            url: The URL to classify
            context: Text context around the URL
            link_text: The visible text in the link (optional)
            existing_analysis: Optional existing URL analysis from domain extractor
        
        Returns:
            Dictionary with classification results including source-aware confidence
        """
        # ========================================================================
        # NEW: Store original unnormalized text for obfuscation detection
        # ========================================================================
        # The context and link_text have already been normalized by email_domain_extractor
        # But we need originals to detect if keywords were hidden by obfuscation
        # Note: Since normalization happens in extractor, we'll check against the
        # existing_analysis for the original link_text
        context_original = context  # Keep a copy before any processing in this method
        link_text_original = link_text

        # ========================================================================
        # Match keywords with source tracking
        # ========================================================================
        keyword_matches = self.match_keywords_in_context(
            context=context,
            link_text=link_text,
            url=url
        )
        
        # Detect obfuscation
        obfuscation = self.detect_obfuscation(context)

        # ========================================================================
        # NEW: Detect keyword obfuscation
        # ========================================================================
        # Check if keywords were found only after obfuscation was removed
        # The extractor already detected if link text had obfuscation
        has_keyword_obfuscation = False
        
        if existing_analysis and existing_analysis.get('link_text_obfuscated'):
            # Link text had obfuscation (soft hyphens, Unicode tricks)
            # If we found keywords, they were hidden by obfuscation
            if keyword_matches:
                has_keyword_obfuscation = True
        
        # ========================================================================
        # Calculate CTA confidence with adaptive priority
        # ========================================================================
        cta_confidence = self._calculate_cta_confidence(
            keyword_matches=keyword_matches,
            obfuscation=obfuscation,
            context=context,
            link_text=link_text,
            url=url
        )
        
        # Determine keyword category (what type of CTA)
        cta_category = self._determine_cta_category(keyword_matches)
        
        # Extract matched keywords list
        matched_keywords = [m['keyword'] for m in keyword_matches]
        matched_keywords = self.deduplicate_keywords(matched_keywords)
        
        # Get primary category
        primary_category = keyword_matches[0]['category'] if keyword_matches else 'NONE'
        
        # ========================================================================
        # NEW: Add source information to results
        # ========================================================================
        keywords_by_source = {
            'link_text': [m['keyword'] for m in keyword_matches if m.get('source') == 'link_text'],
            'url': [m['keyword'] for m in keyword_matches if m.get('source') == 'url'],
            'context': [m['keyword'] for m in keyword_matches if m.get('source') == 'context']
        }
        
        return {
            'url': url,
            'has_cta': len(keyword_matches) > 0,
            'cta_confidence': cta_confidence,
            'cta_category': cta_category,
            'matched_keywords': matched_keywords,
            'keyword_matches': keyword_matches,
            'keywords_by_source': keywords_by_source,  
            'primary_category': primary_category,
            'obfuscation': obfuscation,
            'context': context,
            'keyword_count': len(keyword_matches),
            'highest_cta_keyword_strength': keyword_matches[0]['cta_keyword_strength'] if keyword_matches else 'NONE',
            'visible': existing_analysis.get('visible', False), 
            # FIX: Preserve visibility_type and text from existing_analysis
            'visibility_type': existing_analysis.get('visibility_type', 'unknown') if existing_analysis else 'unknown',
            'text': existing_analysis.get('text', '') if existing_analysis else '',  # ← CRITICAL FIX: Preserve link text
            'keyword_obfuscated': has_keyword_obfuscation,
            'link_text_obfuscated': existing_analysis.get('link_text_obfuscated', False) if existing_analysis else False
        }
    
    def _is_url_deception_pattern(self, link_text: str, actual_url: str) -> bool:
        """
        Detect when link text displays a URL that's different from the actual href.
        
        This is a common phishing technique where the visible text looks like
        a legitimate URL (e.g., "https://www.paypal.com") but the actual link
        goes to a phishing site (e.g., "http://phishing.site").
        
        Args:
            link_text: The visible text in the link
            actual_url: The actual href destination
        
        Returns:
            True if URL deception pattern is detected
        
        Examples:
            link_text = "https://www.paypal.com/login"
            actual_url = "http://phishing.site/fake.html"
            → Returns True (different domains)
            
            link_text = "Click here"
            actual_url = "http://phishing.site"
            → Returns False (link text is not a URL)
        """
        if not link_text or not actual_url:
            return False
        
        # Check if link text looks like a URL
        link_text_lower = link_text.strip().lower()
        if not link_text_lower.startswith(('http://', 'https://', 'www.')):
            return False
        
        # Extract domains from both URLs
        try:
            # For link text (might need to add http:// if starts with www.)
            if link_text_lower.startswith('www.'):
                link_text_with_scheme = 'http://' + link_text_lower
            else:
                link_text_with_scheme = link_text_lower
            
            # Extract domain from link text
            link_text_domain = self._extract_domain(link_text_with_scheme)
            
            # Extract domain from actual URL
            actual_domain = self._extract_domain(actual_url)
            
            # If both domains exist and are different, it's deception
            if link_text_domain and actual_domain:
                # Normalize domains (remove www. for comparison)
                link_text_domain_normalized = link_text_domain.replace('www.', '')
                actual_domain_normalized = actual_domain.replace('www.', '')
                
                # Different domains = deception
                if link_text_domain_normalized != actual_domain_normalized:
                    return True
        
        except Exception:
            # If extraction fails, be conservative
            return False
        
        return False

    def _is_generic_link_text(self, link_text: str) -> bool:
        """
        Detect if link text is generic/vague (e.g., "here", "click", "link").
        
        Generic link text provides little information about the link's purpose,
        so we rely more on context keywords in such cases.
        
        Args:
            link_text: The visible text in the link
        
        Returns:
            True if link text is generic
        
        Examples:
            "click here" → True
            "here" → True
            "Verify Your Account" → False
        """
        if not link_text:
            return True  # Empty text is generic
        
        link_text_lower = link_text.strip().lower()
        
        # List of generic terms
        generic_terms = {
            'here', 'click', 'link', 'this', 'button',
            'click here', 'click this', 'tap here', 'press here',
            'this link', 'the link', 'this button',
            'continue', 'proceed', 'next', 'go',
            'more', 'details', 'information', 'read more',
            'learn more', 'find out', 'see more'
        }
        
        # Check if text is purely generic
        if link_text_lower in generic_terms:
            return True
        
        # Check if text is very short (1-2 words) and generic
        words = link_text_lower.split()
        if len(words) <= 2:
            # Check if all words are generic
            if all(word in generic_terms for word in words):
                return True
        
        return False

    def _is_long_boilerplate_context(self, context: str, threshold: int = 500) -> bool:
        """
        Detect if context is unusually long, suggesting boilerplate text.
        
        Long context often contains standard disclaimers, footers, or help text
        that includes many keywords but isn't directly related to the link.
        
        Args:
            context: The surrounding text context
            threshold: Character count threshold for "long" (default: 500)
        
        Returns:
            True if context is longer than threshold
        
        Examples:
            300 chars of text → False
            800 chars of footer text → True
        """
        if not context:
            return False
        
        return len(context.strip()) > threshold

    def _extract_domain(self, url: str) -> str:
        """
        Extract domain from URL.
        
        Args:
            url: Full URL
        
        Returns:
            Domain name (e.g., "example.com")
        
        Examples:
            "http://www.example.com/path" → "www.example.com"
            "https://subdomain.example.com" → "subdomain.example.com"
        """

        try:
            # Parse URL
            parsed = urlparse(url)
            
            # Get netloc (domain)
            domain = parsed.netloc
            
            # If no netloc, might be missing scheme
            if not domain:
                # Try to extract domain with regex
                match = re.search(r'(?:https?://)?(?:www\.)?([^/]+)', url)
                if match:
                    domain = match.group(1)
            
            return domain.lower()
        
        except Exception:
            return ''    

    def _normalize_text(self, text: str) -> str:
        """
        Normalize text for keyword matching.
        
        Handles:
        - Newlines → spaces
        - Multiple spaces → single space
        - Punctuation → removed (periods, commas, etc.) [FIXED]
        - Hyphens → spaces (so "click-here" → "click here") [IMPROVED]
        - Underscores → spaces (so "log_in" → "log in") [ADDED]
        - Lowercase
        
        Args:
            text: Raw text
            
        Returns:
            Normalized text
            
        Examples:
            >>> _normalize_text("Form.")
            "form"  # Period removed
            
            >>> _normalize_text("click-here")
            "click here"  # Hyphen becomes space
            
            >>> _normalize_text("log_in")
            "log in"  # Underscore becomes space
        """
        if not text:
            return ""
        
        # Replace newlines and tabs with spaces
        text = text.replace('\n', ' ').replace('\r', ' ').replace('\t', ' ')
        
        # Replace hyphens and underscores with spaces
        # (Don't remove them - that would join words incorrectly)
        text = text.replace('-', ' ')
        text = text.replace('_', ' ')
        
        # Remove common punctuation that might be attached to words
        # This fixes "form." → "form" matching issue
        punctuation_to_remove = '.,:;!?()[]{}"\''
        for punct in punctuation_to_remove:
            text = text.replace(punct, ' ')  # Replace with space to avoid joining words
        
        # Collapse multiple spaces into single space
        text = ' '.join(text.split())
        
        # Lowercase
        text = text.lower()
        
        return text.strip()
    
    def _extract_context_from_html(self, url: str, raw_html: str) -> str:
        """
        Extract context from HTML link element and surrounding paragraphs.
        
        IMPROVED (Option 1): HTML-structure-aware context extraction.
        
        This method:
        1. Finds the link element in the HTML DOM
        2. Extracts 2-3 previous sibling elements (paragraphs before link)
        3. Extracts the parent element text (paragraph containing link)
        4. Extracts 1 next sibling element (paragraph after link)
        5. Combines all into contextual window
        
        Benefits over plain text method:
        - Respects paragraph/element boundaries (no mid-sentence cuts)
        - Handles complex layouts (tables, divs, nested structures)
        - Works with image links (no link text)
        - Semantic structure awareness
        - Excludes noise (style tags, scripts, etc.)
        
        Args:
            url: The URL to find context for
            raw_html: Raw HTML content of the email
            
        Returns:
            Context text including surrounding paragraphs
            
        Example:
            HTML:
                <p>Please click hyperlink below to access TowerNET Client Form.</p>
                <p><a href="http://...">http://session...</a></p>
                <p>Thank you for choosing Capital One Bank.</p>
            
            Returns:
                "Please click hyperlink below to access TowerNET Client Form. 
                 http://session... Thank you for choosing Capital One Bank."
        """
        try:
            from bs4 import BeautifulSoup, NavigableString
            soup = BeautifulSoup(raw_html, 'html.parser')
            
            # Remove noise tags first (prevent gibberish in context)
            for tag in soup.find_all(['style', 'script', 'noscript', 'meta']):
                tag.decompose()
            
            # ====================================================================
            # STEP 1: Find the link element
            # ====================================================================
            link = None
            
            # Try exact match first
            link = soup.find('a', href=url)
            
            # If not found, try partial match (for long/truncated URLs)
            if not link and len(url) > 20:
                # Use first 50 chars for matching (handles URL truncation)
                url_prefix = url[:50]
                link = soup.find('a', href=lambda x: x and url_prefix in x)
            
            # Also check <area> tags (image maps)
            if not link:
                link = soup.find('area', href=url)
                if not link and len(url) > 20:
                    url_prefix = url[:50]
                    link = soup.find('area', href=lambda x: x and url_prefix in x)
            
            # If still not found, return empty (can't extract context)
            if not link:
                return ""
            
            # ====================================================================
            # STEP 2: Get the parent element (handle nested tags)
            # ====================================================================
            parent = link.parent
            if not parent:
                # No parent, just return link text as fallback
                return link.get_text(strip=True)

            # IMPORTANT FIX: Navigate up to find block-level container
            # Links may be wrapped in inline tags (<font>, <span>, <b>) inside blocks (<p>, <div>)
            # We need the block-level element to find siblings
            #
            # Example: <p><font><a href="...">URL</a></font></p>
            #   link.parent = <font> (no siblings!)
            #   Need to find: <p> (has previous <p> siblings)

            container = parent
            block_tags = {'p', 'div', 'td', 'th', 'li', 'h1', 'h2', 'h3', 'h4', 'h5', 'h6',
                          'article', 'section', 'header', 'footer', 'main', 'aside'}

            # Navigate up max 5 levels to find block container
            for _ in range(5):
                if container.name in block_tags:
                    break
                if container.parent:
                    container = container.parent
                else:
                    break

            # ====================================================================
            # STEP 3: Build context from surrounding elements
            # ====================================================================
            context_parts = []

            # --------------------------------------------------------------------
            # 3A: Extract PREVIOUS sibling elements (paragraphs before link)
            # --------------------------------------------------------------------
            prev_elements = []
            current = container  # Use block container, not immediate parent
            
            # Look back up to 3 sibling elements
            for _ in range(3):
                prev_sibling = current.previous_sibling
                
                # Skip NavigableStrings that are just whitespace
                while prev_sibling and isinstance(prev_sibling, NavigableString):
                    if prev_sibling.strip():
                        # Non-empty text node, treat as content
                        break
                    prev_sibling = prev_sibling.previous_sibling
                
                if prev_sibling and hasattr(prev_sibling, 'get_text'):
                    # Found a tag element
                    text = prev_sibling.get_text(strip=True)
                    
                    # Only include if it has meaningful content
                    if text and len(text) > 10:
                        prev_elements.append(text)
                        current = prev_sibling
                    else:
                        # Empty or very short element, keep looking
                        current = prev_sibling
                else:
                    # No more siblings or hit a text node
                    break
            
            # Add previous elements in correct order (reverse since we went backwards)
            prev_elements.reverse()
            context_parts.extend(prev_elements)
            
            # --------------------------------------------------------------------
            # 3B: Extract CURRENT parent element (paragraph containing link)
            # --------------------------------------------------------------------
            parent_text = parent.get_text(strip=True)
            if parent_text:
                context_parts.append(parent_text)
            
            # --------------------------------------------------------------------
            # 3C: Extract NEXT sibling element (paragraph after link)
            # --------------------------------------------------------------------
            # This might capture additional context like "Thank you for..."
            
            next_sibling = parent.next_sibling
            
            # Skip whitespace NavigableStrings
            while next_sibling and isinstance(next_sibling, NavigableString):
                if next_sibling.strip():
                    # Non-empty text node
                    break
                next_sibling = next_sibling.next_sibling
            
            if next_sibling and hasattr(next_sibling, 'get_text'):
                next_text = next_sibling.get_text(strip=True)
                if next_text and len(next_text) > 10:
                    context_parts.append(next_text)
            
            # ====================================================================
            # STEP 4: Combine all context parts
            # ====================================================================
            if not context_parts:
                # No context found, return link text as fallback
                return link.get_text(strip=True)
            
            # Join all parts with spaces
            full_context = ' '.join(context_parts)
            
            # ====================================================================
            # STEP 5: Limit context length to avoid noise
            # ====================================================================
            # If context is very long, it might include too much irrelevant text
            # Keep it focused around the link
            
            if len(full_context) > 600:
                # Context too long, trim to keep relevant portion
                # Strategy: Keep middle portion (around where link appears)
                
                # Find approximate link position in combined text
                link_text = link.get_text(strip=True)
                if link_text and link_text in full_context:
                    link_pos = full_context.find(link_text)
                    
                    # Extract ±250 chars around link position
                    start = max(0, link_pos - 250)
                    end = min(len(full_context), link_pos + 250)
                    full_context = full_context[start:end]
                else:
                    # Can't find link in context, just truncate from middle
                    start = max(0, len(full_context)//2 - 300)
                    end = min(len(full_context), len(full_context)//2 + 300)
                    full_context = full_context[start:end]
            
            # Return the extracted context
            return full_context if full_context.strip() else link.get_text(strip=True)
            
        except Exception as e:
            # If HTML parsing fails for any reason, return empty
            # The calling method will fall back to plain text extraction
            return ""
    
    def _extract_context_multi_level(self, url: str, url_info: Dict, 
                                      email_content: str, raw_html: str) -> str:
        """
        Extract context using multi-level priority strategy.
        
        Priority order:
        1. HTML element extraction (link text from HTML)
        2. Plain text search (fallback)
        
        Args:
            url: The URL to find context for
            url_info: URL info dict (may have visibility_type)
            email_content: Plain text email content
            raw_html: Raw HTML content
            
        Returns:
            Context text (normalized)
        """
        # Level 1: Extract from HTML element
        if raw_html:
            html_context = self._extract_context_from_html(url, raw_html)
            if html_context:
                return self._normalize_text(html_context)
        
        # Level 2: Search in plain text (fallback)
        plain_context = self.extract_url_context_simple(
            url=url,
            content=email_content,
            raw_html=raw_html,
            window=self.context_window
        )
        
        if plain_context:
            return self._normalize_text(plain_context)
        
        return ""
    
    def _extract_keywords_from_url_path(self, url: str) -> List[str]:
        """
        Extract CTA keywords from URL path.
        
        Example:
            URL: https://bank.com/account/verification/confirm
            Returns: ['account', 'verification', 'confirm']
        
        Args:
            url: The URL to analyze
            
        Returns:
            List of CTA keywords found in path
        """
        try:

            parsed = urlparse(url)
            path = parsed.path.lower()
            
            # Split path by common separators
            path_parts = re.split(r'[/_\-\.]', path)
            
            # CTA keywords to look for
            cta_keywords = {
                'verify', 'verification', 'validate', 'validation',
                'confirm', 'confirmation', 'confirmed',
                'activate', 'activation', 'reactivate',
                'login', 'signin', 'sign-in', 'log-in',
                'account', 'update', 'renew', 'refresh',
                'reset', 'restore', 'recover', 'recovery',
                'secure', 'security', 'protect',
                'authenticate', 'authentication'
            }
            
            # Find matching keywords
            found_keywords = []
            for part in path_parts:
                if part in cta_keywords:
                    found_keywords.append(part)
                # Also check if keyword is substring (e.g., "reactivation" contains "activate")
                else:
                    for keyword in cta_keywords:
                        if keyword in part and len(keyword) >= 5:  # Avoid short matches
                            found_keywords.append(keyword)
                            break
            
            return found_keywords
            
        except Exception as e:
            return []
    
    def _extract_keywords_from_subject(self, subject: str) -> List[str]:
        """
        Extract CTA keywords from email subject line.
        
        Example:
            Subject: "Urgent: Verify Your Account Now"
            Returns: ['urgent', 'verify', 'account']
        
        Args:
            subject: Email subject line
            
        Returns:
            List of CTA keywords found in subject
        """
        if not subject:
            return []
        
        subject_lower = subject.lower()
        
        # CTA keywords (same as path keywords + urgency keywords)
        cta_keywords = {
            'verify', 'verification', 'validate', 'validation',
            'confirm', 'confirmation', 'confirmed',
            'activate', 'activation', 'reactivate',
            'login', 'signin', 'sign-in', 'log-in',
            'account', 'update', 'renew', 'refresh',
            'reset', 'restore', 'recover', 'recovery',
            'secure', 'security', 'protect',
            'authenticate', 'authentication',
            'urgent', 'immediate', 'action', 'required',
            'suspended', 'locked', 'blocked'
        }
        
        found_keywords = []
        for keyword in cta_keywords:
            if keyword in subject_lower:
                found_keywords.append(keyword)
        
        return found_keywords
    
    def _is_image_only_email(self, email_content: str, 
                                 extracted_urls: List[Dict],
                                 url_info: Dict) -> bool:
            """
            Detect if this is an image-only email pattern.
            
            Image-only emails have:
            1. Minimal visible text content (< 200 chars)
            2. Current link has no text (image-based link)
            3. Current link is image-type (image-link, image-map, etc.)
            4. Majority of links (>50%) are image-based (not text-based)
            
            Note: Multiple links are allowed! Image-only refers to content type,
            not link count. Phishing emails can have multiple image buttons.
            
            Args:
                email_content: Full email text content (visible text)
                extracted_urls: All URLs found in the email
                url_info: Current URL being analyzed
                
            Returns:
                True if this appears to be an image-only email pattern
                
            Examples:
                - Pure phishing: 5 image buttons, <100 chars text → True
                - Newsletter: 1 image banner + 5 text links, 800 chars → False
                - Mixed: 3 image + 2 text links, 150 chars → True (60% image)
            """
            # Criterion 1: Minimal visible text in email
            visible_text = email_content.strip()
            visible_text_length = len(visible_text)
            
            #if visible_text_length > 200:
                # Too much visible text - not image-only
                #return False
            
            # Criterion 2: Current link has no text (must be image-based)
            link_text = url_info.get('text', '')
            if link_text and link_text.strip():
                # This link has text - not image-only for this link
                return False
            
            # Criterion 3: Current link is image-based type
            visibility_type = url_info.get('visibility_type', '')
            image_based_types = [
                'image-link',        # Standard <a><img></a>
                'image-map',         # <area> in <map>
                'css-background',    # CSS background-image link
                'form-image-button'  # <input type="image">
            ]
            
            if visibility_type not in image_based_types:
                # Current link is not image-based
                return False
            
            # Criterion 4: Majority of ALL links in email are image-based
            # This prevents false positives from mixed-content emails
            # (e.g., newsletter with 1 image banner + 10 text links)
            
            image_based_count = 0
            text_based_count = 0
            
            for url in extracted_urls:
                url_visibility = url.get('visibility_type', '')
                url_text = url.get('text', '')
                
                # Count as image-based if it's an image type
                if url_visibility in image_based_types:
                    image_based_count += 1
                # Count as text-based if it has link text
                elif url_text and url_text.strip():
                    text_based_count += 1
                # If neither (shouldn't happen), don't count
            
            # Calculate total and ratio
            total_links = image_based_count + text_based_count
            
            if total_links == 0:
                # No links counted - shouldn't happen
                return False
            
            # Require more than 50% of links to be image-based
            image_ratio = image_based_count / total_links
            
            if image_ratio <= 0.5:
                # Too many text links - not image-only
                # Examples:
                #   1 image + 2 text = 33% → False
                #   2 image + 2 text = 50% → False (not >50%)
                #   3 image + 2 text = 60% → True
                return False
            
            # All criteria met - this is an image-only email
            return True

    def _detect_image_only_phishing_pattern(self, url_info: Dict, 
                                             email_content: str,
                                             all_urls: List[Dict]) -> float:
        """
        Detect image-only phishing patterns (Tier 2).
        
        This is used when:
        - Image-based link detected
        - NO keywords found in URL, subject, or context (Tier 0/1 failed)
        - Need to determine if this is likely a CTA anyway
        
        Pattern indicators:
        1. Single prominent link in email
        2. Minimal text content (< 100 chars)
        3. Text appears to be gibberish or obfuscated
        4. Email structure matches image-only phishing
        
        Args:
            url_info: URL information dict
            email_content: Plain text email content
            all_urls: All URLs in the email (to count)
            
        Returns:
            Confidence score (0-60) based on pattern matching
        """
        confidence = 0
        
        # Pattern 1: Single prominent link (or very few links)
        # Rationale: If there's only one link, it's likely the primary CTA
        visible_urls = [u for u in all_urls if u.get('visible', False)]
        if len(visible_urls) == 1:
            confidence += 25
        elif len(visible_urls) <= 2:
            confidence += 15
        
        # Pattern 2: Minimal text content
        # Rationale: Image-only emails have very little text
        text_length = len(email_content.strip())
        if text_length < 50:
            confidence += 20
        elif text_length < 100:
            confidence += 15
        elif text_length < 200:
            confidence += 10
        
        # Pattern 3: Gibberish detection
        # Check if text appears to be random/obfuscated
        if self._is_gibberish_text(email_content):
            confidence += 15
        
        # Pattern 4: Image-to-text ratio
        # If email has images but minimal text, likely image-based
        # (This would require image count from email analysis)
        # Skipping for now as we don't have image count
        
        # Cap at 60 (medium confidence - we're not very certain)
        return min(confidence, 60)
    
    def _is_gibberish_text(self, text: str) -> bool:
        """
        Detect if text appears to be gibberish or obfuscated.
        
        Indicators:
        - Very low or very high word count for length
        - Random character sequences
        - Unusual spacing
        - Hidden white text markers
        
        Args:
            text: Text to analyze
            
        Returns:
            True if text appears to be gibberish
        """
        if not text or len(text) < 10:
            return False
        
        text = text.strip()
        
        # Check for hidden text markers
        hidden_markers = ['#FFFFF', 'color:#fff', 'display:none', 'visibility:hidden']
        if any(marker.lower() in text.lower() for marker in hidden_markers):
            return True
        
        # Check word count vs character count ratio
        words = text.split()
        if len(words) == 0:
            return True
        
        avg_word_length = len(text) / len(words)
        
        # Very long "words" suggest obfuscation
        if avg_word_length > 15:
            return True
        
        # Check for random character patterns
        # If text has many non-alphabetic characters
        alpha_chars = sum(c.isalpha() for c in text)
        total_chars = len(text)
        
        if total_chars > 0:
            alpha_ratio = alpha_chars / total_chars
            # Less than 50% alphabetic characters = likely gibberish
            if alpha_ratio < 0.5:
                return True
        
        return False

    def _calculate_cta_confidence(self, keyword_matches: List[Dict], 
                              obfuscation: Dict,
                              context: str,
                              link_text: str = '',
                              url: str = '') -> float:
        """
        Calculate CTA confidence score (0-100) with ADAPTIVE PRIORITY.
        
        Uses source-aware confidence calculation:
        - Keywords in link_text: Highest confidence (direct CTA)
        - Keywords in URL: Medium confidence (indirect indication)
        - Keywords in context: Variable confidence (depends on patterns)
        
        Adaptive adjustments:
        - URL deception pattern: Boosts context keyword confidence
        - Generic link text: Boosts context keyword confidence
        - Long boilerplate: Reduces context keyword confidence
        
        Args:
            keyword_matches: List of matched keywords with 'source' field
            obfuscation: Obfuscation detection results
            context: Text context around URL
            link_text: The visible text in the link
            url: The URL being analyzed
        
        Returns:
            Confidence score 0-100
        """

        if not keyword_matches:
            return 0.0
        
        # ========================================================================
        # STEP 1: Group keywords by source
        # ========================================================================
        keywords_by_source = {
            'link_text': [],
            'url': [],
            'context': []
        }
        

        for match in keyword_matches:
            source = match.get('source', 'context')  # Default to context
            if source in keywords_by_source:
                keywords_by_source[source].append(match)
        
        # ========================================================================
        # STEP 2: Detect patterns affecting priority
        # ========================================================================
        has_url_deception = self._is_url_deception_pattern(link_text, url)
        has_generic_link_text = self._is_generic_link_text(link_text)
        has_long_context = self._is_long_boilerplate_context(context)
        
        # ========================================================================
        # STEP 3: Calculate base confidence from sources (ADAPTIVE PRIORITY)
        # ========================================================================
        confidence = 0.0
        
        # SOURCE 1: Link text keywords (HIGHEST PRIORITY)
        if keywords_by_source['link_text']:
            link_text_boost = 70  # Base boost for link text keywords
            
            # REDUCE if link text is deceptive (fake URL)
            if has_url_deception:
                link_text_boost = 40  # Link text is unreliable
            elif has_generic_link_text:
                link_text_boost = 50  # Generic text is less informative
            
            confidence += link_text_boost
        
        # SOURCE 2: URL keywords (MEDIUM PRIORITY)
        if keywords_by_source['url']:
            url_boost = 20  # Stable boost for URL keywords
            confidence += url_boost
        
        # SOURCE 3: Context keywords (ADAPTIVE PRIORITY)
        if keywords_by_source['context']:
            context_boost_per_keyword = 10  # Base boost per context keyword
            
            # INCREASE if link text is unreliable (context becomes more important)
            if has_url_deception:
                # Link text shows fake URL → trust context more
                context_boost_per_keyword = 25
            elif has_generic_link_text:
                # Generic link text → context provides the real CTA info
                context_boost_per_keyword = 20
            elif not link_text or not link_text.strip():
                # No link text at all → context is primary source
                context_boost_per_keyword = 15
            
            # REDUCE if context is very long (likely boilerplate)
            if has_long_context:
                context_boost_per_keyword = max(5, context_boost_per_keyword - 5)
            
            # Apply boost (multiply by number of context keywords)
            num_context_keywords = len(keywords_by_source['context'])
            confidence += context_boost_per_keyword * num_context_keywords
        
        # ========================================================================
        # STEP 4: Add keyword specificity bonus (existing logic)
        # ========================================================================
        specificity_bonus = self._calculate_keyword_specificity(keyword_matches)
        confidence += specificity_bonus
        
        # ========================================================================
        # STEP 5: Add context clarity bonus (existing logic)
        # ========================================================================
        clarity_bonus = self._calculate_context_clarity(keyword_matches, context)
        confidence += clarity_bonus
        
        # ========================================================================
        # STEP 6: Cap at 100 and return
        # ========================================================================
        return min(confidence, 100.0)


    def _calculate_keyword_specificity(self, keyword_matches: List[Dict]) -> float:
        """
        Calculate specificity bonus based on keyword type.
        
        More specific keywords = higher confidence in CTA detection.
        
        Specificity tiers:
        - Tier 1 (30 pts): Very specific account/security actions
          Example: "verify your account", "confirm your identity"
          
        - Tier 2 (25 pts): Authentication actions
          Example: "sign in", "log in", "sign on"
          
        - Tier 3 (20 pts): Account modification actions
          Example: "update account", "reset password", "change password"
          
        - Tier 4 (15 pts): Moderate CTAs
          Example: "click here", "download now", "register now"
          
        - Tier 5 (10 pts): Generic CTAs
          Example: "click", "visit", "view"
        
        Returns the highest specificity score from all matched keywords.
        """
        max_specificity = 0
        
        for match in keyword_matches:
            keyword = match['keyword'].lower()
            
            # Tier 1: Very specific account/security CTAs (30 points)
            tier1_keywords = [
                'verify your account', 'verify account', 'verify your identity',
                'confirm your identity', 'confirm identity', 'confirm your account',
                'validate your account', 'validate account',
                'suspend', 'suspended', 'locked', 'unusual activity',
                'security alert', 'urgent action required'
            ]
            if any(kw in keyword for kw in tier1_keywords):
                specificity = 30
            
            # Tier 2: Authentication actions (25 points)
            elif any(kw in keyword for kw in ['sign in', 'log in', 'sign on', 'login', 'signin']):
                specificity = 25
            
            # Tier 3: Account modification actions (20 points)
            elif any(kw in keyword for kw in [
                'update', 'reset password', 'change password', 
                'restore access', 'reactivate', 'unlock'
            ]):
                specificity = 20
            
            # Tier 4: Moderate specificity CTAs (15 points)
            elif any(kw in keyword for kw in [
                'click here', 'click on', 'tap here', 'press here',
                'download now', 'register now', 'sign up', 'subscribe'
            ]):
                specificity = 15
            
            # Tier 5: Generic CTAs (10 points)
            elif keyword in ['click', 'here', 'visit', 'view', 'see', 'read']:
                specificity = 10
            
            # Default: Matched keyword (12 points)
            else:
                specificity = 12
            
            max_specificity = max(max_specificity, specificity)
        
        return float(max_specificity)


    def _calculate_context_clarity(self, keyword_matches: List[Dict], context: str) -> float:
        """
        Calculate context clarity bonus based on action verbs near keywords.
        
        Clear action language increases confidence that this is genuinely a CTA.
        
        Checks if action verbs are present NEAR the matched keywords (within 50 chars),
        not just anywhere in the context.
        
        Returns:
            Clarity bonus: 0-10 points
        """
        action_verbs = [
            'click', 'tap', 'press', 'select',
            'visit', 'go to', 'navigate',
            'follow', 'proceed',
            'access', 'open'
        ]
        
        context_lower = context.lower()
        
        # Check if action verbs are near any matched keyword
        for match in keyword_matches:
            keyword = match['keyword'].lower()
            
            # Find keyword position in context
            keyword_pos = context_lower.find(keyword)
            
            if keyword_pos != -1:
                # Extract text around keyword (±50 chars)
                start = max(0, keyword_pos - 50)
                end = min(len(context_lower), keyword_pos + len(keyword) + 50)
                nearby_text = context_lower[start:end]
                
                # Check if any action verb is nearby
                if any(verb in nearby_text for verb in action_verbs):
                    return 10.0  # Found action verb near keyword
        
        # No action verbs near keywords, but check if they exist anywhere
        # (less confidence boost)
        if any(verb in context_lower for verb in action_verbs):
            return 5.0
        
        return 0.0
    
    def _determine_cta_category(self, keyword_matches: List[Dict]) -> str:
        """
        Determine the category of CTA based on matched keywords.
        
        Categories:
        - ACCOUNT_VERIFICATION: Verify/confirm account/identity
        - ACCOUNT_MANAGEMENT: Update/restore/change account
        - AUTHENTICATION: Login/sign-on
        - SECURITY_ACTION: Security updates/alerts
        - CONTENT_ACCESS: View/download content
        - NAVIGATION: General click/visit commands
        - OTHER: Other CTAs
        """
        if not keyword_matches:
            return 'NONE'
        
        # Count keywords by category
        category_counts = defaultdict(int)
        for match in keyword_matches:
            category_counts[match['category']] += 1
        
        # Return most common category
        primary_category = max(category_counts.items(), key=lambda x: x[1])[0]
        
        # Map to simplified categories
        category_map = {
            'VERIFICATION_REQUESTS': 'ACCOUNT_VERIFICATION',
            'ACCOUNT_ACTIONS': 'ACCOUNT_MANAGEMENT',
            'LOGIN_PROMPTS': 'AUTHENTICATION',
            'SECURITY_THEATER': 'SECURITY_ACTION',
            'CONTENT_ACCESS': 'CONTENT_ACCESS',
            'CLICK_COMMANDS': 'NAVIGATION',
            'NAVIGATION_COMMANDS': 'NAVIGATION',
            'URGENCY_TRIGGERS': 'URGENCY_ACTION',
        }
        
        return category_map.get(primary_category, 'OTHER')
    
    def classify_cta_urls(self, email_content: str, 
                         extracted_urls: List[Dict],
                         url_analysis: Optional[List[Dict]] = None,
                         raw_html: Optional[str] = None,
                         subject: Optional[str] = None,
                         url_deception: Optional[List[Dict]] = None) -> Dict:
        """
        Classify all URLs in an email for CTA detection.
        
        Uses URL-first strategy for precise matching:
        1. For each visible URL, extract context around THAT URL only (±100 chars)
        2. Match keywords in that specific context
        3. Only URLs with keywords in their OWN context are CTAs
        
        This prevents distant URLs from matching nearby keywords,
        improving precision and reducing noise for risk scoring.
        
        Args:
            email_content: Full email body text (cleaned)
            extracted_urls: List of URL dicts from domain extractor
                           Each should have: {'url': '...', 'domain': '...', ...}
            url_analysis: Optional (deprecated - properties now in extracted_urls)
            raw_html: Optional raw HTML for better context extraction
            subject: Optional email subject line (for image-only CTA detection)
        Returns:
            Dictionary with classification results and statistics
        """
        results = {
            'cta_urls': [],
            'non_cta_urls': [],
            'high_confidence_cta_urls': [],
            'medium_confidence_cta_urls': [],
            'statistics': {
                'total_urls': len(extracted_urls),
                'visible_urls': sum(1 for u in extracted_urls if u.get('visible', False)),
                'invisible_urls': sum(1 for u in extracted_urls if not u.get('visible', False)),
                'cta_urls_found': 0,
                'non_cta_count': 0,
                'high_confidence_count': 0,
                'medium_confidence_count': 0,
                'low_confidence_count': 0,
                'obfuscated_count': 0,
                'skipped_invisible': 0,
                'skipped_resources': 0,
            },
            'cta_categories': {},
            'url_deception': url_deception if url_deception else []  # NEW: Add deception data
        }
        
        # Extract subject keywords ONCE before loop (email-level signal)
        # Subject keywords should not be applied multiple times to different URLs
        subject_keywords = self._extract_keywords_from_subject(subject) if subject else []
        subject_boost_applied = False  # Track whether subject boost has been used
        
        # Process each URL independently (URL-first strategy)
        for url_info in extracted_urls:
            url = url_info.get('url', '')
            
            if not url:
                continue
            
            # ==============================================================
            # IMPROVEMENT 1: Only classify VISIBLE URLs as CTAs
            # ==============================================================
            # CTAs (Call-To-Action) are elements users can SEE and CLICK.
            # Invisible elements (tracking pixels, resources, text-only URLs)
            # are not CTAs because they don't involve user action.
            #
            # This filter ensures:
            # 1. Semantic correctness: CTAs must be visible
            # 2. Module 3 alignment: Risk model focuses on user clicks
            # 3. Cleaner logic: No visibility conditionals needed
            # ==============================================================
            
            is_visible = url_info.get('visible', False)
            visibility_type = url_info.get('visibility_type', 'unknown')
            
            # Skip invisible URLs from CTA classification
            if not is_visible:
                # Add to non-CTA list with explanation
                results['non_cta_urls'].append({
                    'url': url,
                    'domain': url_info.get('domain', ''),
                    'visibility_type': visibility_type,
                    'visible': False,
                    'has_cta': False,
                    'cta_confidence': 0,
                    'skip_reason': 'NOT_VISIBLE',
                    'note': 'Invisible URLs are not classified as CTAs (users cannot click them)'
                })
                results['statistics']['skipped_invisible'] += 1
                continue
            
            # Also skip resource URLs (even if marked visible)
            resource_types = ['image-resource', 'css-resource', 'js-resource', 
                              'font-resource', 'other-resource', 'embedded-resource']
            
            if visibility_type in resource_types:
                results['non_cta_urls'].append({
                    'url': url,
                    'domain': url_info.get('domain', ''),
                    'visibility_type': visibility_type,
                    'visible': is_visible,
                    'has_cta': False,
                    'cta_confidence': 0,
                    'skip_reason': 'RESOURCE_FILE',
                    'note': 'Resource files (images, CSS, JS) are not CTAs'
                })
                results['statistics']['skipped_resources'] += 1
                continue
            
            # Only visible, non-resource URLs reach this point
            # Now proceed with CTA classification

            # ==============================================================
            # MULTI-LEVEL CONTEXT EXTRACTION (FIXED)
            # ==============================================================
            # Extract link text separately
            link_text = url_info.get('text', '')
            
            # PRIORITY 1: Pre-provided full context (e.g., PDF text, HTML parent context)
            provided_context = url_info.get('context', '')
            
            # IMPORTANT FIX: Validate that provided context is meaningful
            # Some URL extractors provide 'context' field with just the URL itself
            # which prevents proper context extraction from HTML
            use_provided_context = False
            if provided_context:
                normalized_context = self._normalize_text(provided_context)
                normalized_url = self._normalize_text(url)
                
                # Only use provided context if it's substantially different from the URL
                # and has meaningful length (more than just the URL)
                if (len(normalized_context.strip()) > 10 and  # Has some content
                    normalized_context.strip() != normalized_url.strip()):  # Not just the URL
                    use_provided_context = True
            
            # PRIORITY 2: Extract full context from HTML/plain text
            if use_provided_context:
                # Use provided context (validated as meaningful)
                full_context = self._normalize_text(provided_context)
                context_source = 'provided_context'
            else:
                # Extract from email using multi-level strategy
                # This gets surrounding text + link text
                full_context = self._extract_context_multi_level(
                    url=url,
                    url_info=url_info,
                    email_content=email_content,
                    raw_html=raw_html
                )
                context_source = 'extracted'
            
            # If no context extracted, use link_text as fallback
            if not full_context or not full_context.strip():
                full_context = link_text if link_text else email_content[:200]
                context_source = 'link_text_fallback'
            
            # Classify with BOTH link_text and full context
            classification = self.classify_url(
                url=url,
                context=full_context,      # ← Full surrounding text (150+ chars)
                link_text=link_text,       # ← Pass link_text separately!
                existing_analysis=url_info
            )
            
            # Add metadata
            classification['domain'] = url_info.get('domain', '')
            classification['context_source'] = context_source
            
            # Map highest_cta_keyword_strength to cta_keyword_strength
            if 'highest_cta_keyword_strength' in classification:
                classification['cta_keyword_strength'] = classification['highest_cta_keyword_strength']
            elif classification.get('has_cta'):
                classification['cta_keyword_strength'] = 'MEDIUM'
            else:
                classification['cta_keyword_strength'] = 'VERY_LOW'

            # Ensure link_text is set
            if classification.get('has_cta') and not classification.get('link_text'):
                classification['link_text'] = link_text or url_info.get('text', '')
                
            
            # ==============================================================
            # Subject as 4th fallback source for text-based links
            # ==============================================================
            # If link_text, URL path, and context all failed to find keywords,
            # check subject line as final low-weight fallback
            # (CTA-2 already extracted subject_keywords before the loop)
            if not classification.get('has_cta') and subject_keywords:
                # Match subject keywords using existing infrastructure
                subject_matches = self.match_keywords_in_context(
                    ' '.join(subject_keywords),  # convert list to searchable text
                    # source='subject'
                )
                
                if subject_matches:
                    # Calculate subject-based confidence (lower than link_text/url/context)
                    subject_confidence = 30  # Conservative weight for subject fallback
                    
                    classification['has_cta'] = True
                    classification['cta_confidence'] = subject_confidence
                    classification['matched_keywords'] = [m['keyword'] for m in subject_matches]
                    classification['keyword_matches'] = subject_matches
                    classification['cta_category'] = 'SUBJECT_BASED_CTA'
                    classification['detection_source'] = 'subject'   
                     
            # ==============================================================
            # MULTI-TIER IMAGE-BASED CTA DETECTION
            # ==============================================================
            # For image-only emails (no visible text near link), use fallback
            # detection with multiple tiers of increasing sophistication:
            #
            # TIER 0 (Context + Link Text): Best case — already handled
            #   - Nearby text has keywords OR alt text has keywords
            #   - Context extraction finds it and keywords match
            #   - This is the BEST case and already works
            #   - Example: Email 221 - "Please click here:" <img>
            #   - Note: Link text includes alt text from image tags
            #
            # TIER 1 (URL/Subject Keywords): For image-only emails
            #   - No nearby text, but URL path or subject has keywords
            #   - Check URL: /account/verification → "verification"
            #   - Check subject: "Verify Account" → "verify", "account"
            #   - Example: Email 104 - URL path + subject keywords
            #
            # TIER 2 (Statistical Patterns): For truly obfuscated emails
            #   - No keywords anywhere (pure image-only phishing)
            #   - Detect suspicious patterns (single link, minimal text, etc.)
            #   - Lower confidence, flagged for review
            #
            # TIER 3 (OCR): Optional (not implemented)
            #   - Extract text FROM the image itself
            #   - Computationally expensive, left for future
            #   - Would use pytesseract to read image text
            # ==============================================================
            
            # Only apply if current detection has low/no confidence
            if not classification['has_cta'] or classification['cta_confidence'] < 50:
                visibility_type = url_info.get('visibility_type', 'unknown')
                
                # Only apply to image-based links (no text content)
                if visibility_type in ['image-link', 'image-map', 'css-background', 'form-image-button']:
                    
                    # ========================================================
                    # TIER 1: URL Path + Subject Keywords
                    # ========================================================
                    url_keywords = self._extract_keywords_from_url_path(url)
                    
                    # CTA-2: Use pre-extracted subject keywords, apply at most once
                    if url_keywords or (subject_keywords and not subject_boost_applied):
                        # Found keywords - apply Tier 1
                        enhanced_confidence = 0
                        if url_keywords:
                            enhanced_confidence += 40  # URL path keywords
                        
                        if subject_keywords and not subject_boost_applied:
                            # Adaptive subject keyword weight based on email type
                            is_image_only = self._is_image_only_email(
                                email_content=email_content,
                                extracted_urls=extracted_urls,
                                url_info=url_info
                            )
                            
                            if is_image_only:
                                enhanced_confidence += 50  # Pure image-only: subject is PRIMARY
                            elif visibility_type == 'image-map':
                                enhanced_confidence += 50  # Image-map: subject important
                            else:
                                enhanced_confidence += 30  # Mixed-content: conservative
                            
                            subject_boost_applied = True  # Mark as used
                        
                        # Only override if better than original
                        if enhanced_confidence > classification.get('cta_confidence', 0):
                            all_keywords = url_keywords + (subject_keywords if not subject_boost_applied else [])
                            
                            classification['has_cta'] = True
                            classification['cta_confidence'] = min(enhanced_confidence, 100)
                            classification['matched_keywords'] = all_keywords
                            classification['cta_category'] = 'IMAGE_BASED_CTA_TIER1'
                            classification['detection_tier'] = 'TIER_1_URL_SUBJECT'
                            classification['url_path_keywords'] = url_keywords
                            classification['subject_keywords'] = subject_keywords if not subject_boost_applied else []
                            
                            classification['keyword_matches'] = [
                                {'keyword': kw, 'category': 'IMAGE_BASED_CTA', 'cta_keyword_strength': 'MEDIUM'}
                                for kw in all_keywords
                            ]
                    
                    # ========================================================
                    # TIER 2: Statistical Pattern Detection
                    # ========================================================
                    # Only apply if Tier 1 didn't find anything
                    elif not classification.get('has_cta'):
                        pattern_confidence = self._detect_image_only_phishing_pattern(
                            url_info=url_info,
                            email_content=email_content,
                            all_urls=extracted_urls
                        )
                        
                        if pattern_confidence > 0:
                            classification['has_cta'] = True
                            classification['cta_confidence'] = pattern_confidence
                            classification['matched_keywords'] = []
                            classification['cta_category'] = 'IMAGE_BASED_CTA_TIER2'
                            classification['detection_tier'] = 'TIER_2_PATTERN'
                            classification['pattern_based'] = True
                            
                            # Add explanation
                            classification['keyword_matches'] = [
                                {'keyword': 'statistical_pattern', 'category': 'IMAGE_PATTERN', 'cta_keyword_strength': 'LOW'}
                            ]
                    
                    # ========================================================
                    # TIER 3: OCR (Optional - Future Enhancement)
                    # ========================================================
                    # TODO: Implement OCR-based text extraction
                    # 
                    # Use case: For high-risk emails where Tiers 1-2 fail
                    # 
                    # Implementation approach:
                    # 1. Check if email is from high-risk sender (banks, financial)
                    # 2. Extract image data from email
                    # 3. Use pytesseract to perform OCR on image
                    # 4. Extract CTA keywords from OCR text
                    # 5. If keywords found, boost confidence to 80%
                    #
                    # Required libraries:
                    # - pip install pytesseract pillow
                    # - System: apt-get install tesseract-ocr
                    #
                    # Performance considerations:
                    # - OCR is computationally expensive
                    # - Cache results to avoid repeated OCR
                    # - Only run for high-risk senders
                    # - Consider async processing
                    #
                    # Example code (not active):
                    # """
                    # if is_high_risk_sender(email_from):
                    #     try:
                    #         image_data = extract_image_from_email(url_info, msg)
                    #         if image_data:
                    #             from PIL import Image
                    #             import pytesseract
                    #             from io import BytesIO
                    #             
                    #             img = Image.open(BytesIO(image_data))
                    #             ocr_text = pytesseract.image_to_string(img)
                    #             ocr_keywords = self._extract_cta_keywords(ocr_text)
                    #             
                    #             if ocr_keywords:
                    #                 classification['has_cta'] = True
                    #                 classification['cta_confidence'] = 80
                    #                 classification['matched_keywords'] = ocr_keywords
                    #                 classification['detection_tier'] = 'TIER_3_OCR'
                    #                 classification['ocr_text'] = ocr_text
                    #     except Exception as e:
                    #         # Log OCR failure but continue
                    #         pass
                    # """
                    # ========================================================
            
            # CTA-4: Differentiate threshold by detection tier
            # Text-based keyword matches are higher quality evidence than
            # image-based statistical patterns
            detection_tier = classification.get('detection_tier', '')
            
            if detection_tier == 'TIER_2_PATTERN':
                # Image Tier 2: statistical pattern only
                threshold = 60
            elif detection_tier == 'TIER_1_URL_SUBJECT':
                # Image Tier 1: URL path + subject keywords
                threshold = 50
            else:
                # Text-based keyword match (default, includes Tier 0)
                threshold = 40
            
            if classification['has_cta'] and classification['cta_confidence'] >= threshold:
                # It's a CTA
                results['cta_urls'].append(classification)
                results['statistics']['cta_urls_found'] += 1
                
                # Count by confidence level
                confidence = classification['cta_confidence']
                if confidence >= 70:
                    results['statistics']['high_confidence_count'] += 1
                    results['high_confidence_cta_urls'].append(classification)
                elif confidence >= 50:
                    results['statistics']['medium_confidence_count'] += 1
                    results['medium_confidence_cta_urls'].append(classification)
                else:
                    results['statistics']['low_confidence_count'] += 1
                
                # Count by category
                category = classification['cta_category']
                results['cta_categories'][category] = results['cta_categories'].get(category, 0) + 1
                
                # Count obfuscation
                if classification['obfuscation']['score'] > 0:
                    results['statistics']['obfuscated_count'] += 1
            else:
                # Not a CTA
                results['non_cta_urls'].append(classification)
                results['statistics']['non_cta_count'] += 1
        
        # Sort by confidence score (highest first)
        results['cta_urls'].sort(key=lambda x: x['cta_confidence'], reverse=True)
        results['high_confidence_cta_urls'].sort(key=lambda x: x['cta_confidence'], reverse=True)
        results['medium_confidence_cta_urls'].sort(key=lambda x: x['cta_confidence'], reverse=True)
        
        # ==============================================================
        # IMPROVEMENT 3: Enhanced output structure for Module 3
        # ==============================================================
        # Categorize all URLs by type for easier consumption by Module 3
        # This provides a clear separation of:
        # 1. Visible CTAs (user actions) → Primary risk
        # 2. URL deception (spoofing) → Critical risk
        # 3. Invisible URLs (tracking) → Secondary analysis
        # 4. Resources (images, CSS) → No risk
        # ==============================================================
        
        # Categorize non-CTA URLs by reason
        invisible_urls = []
        resource_urls = []
        low_confidence_urls = []
        
        for non_cta in results['non_cta_urls']:
            skip_reason = non_cta.get('skip_reason', '')
            
            if skip_reason == 'NOT_VISIBLE':
                invisible_urls.append(non_cta)
            elif skip_reason == 'RESOURCE_FILE':
                resource_urls.append(non_cta)
            elif non_cta.get('has_cta') == False and non_cta.get('cta_confidence', 0) < 40:
                # URLs that were classified but didn't meet CTA threshold
                low_confidence_urls.append(non_cta)
            else:
                # Keep in non_cta_urls if doesn't fit above categories
                pass
        
        # Add categorized results
        results['invisible_urls'] = invisible_urls
        results['resource_urls'] = resource_urls
        results['low_confidence_urls'] = low_confidence_urls
        
        # Update statistics
        results['statistics']['invisible_url_count'] = len(invisible_urls)
        results['statistics']['resource_url_count'] = len(resource_urls)
        results['statistics']['low_confidence_count_detailed'] = len(low_confidence_urls)
        
        # Add summary for Module 3
        results['module3_summary'] = {
            'total_visible_urls': results['statistics']['visible_urls'],
            'cta_count': results['statistics']['cta_urls_found'],
            'high_risk_ctas': results['statistics']['high_confidence_count'],
            'obfuscated_ctas': results['statistics']['obfuscated_count'],
            'url_deception_detected': len(results.get('url_deception', [])) > 0,
            'primary_risk_sources': [
                'visible_cta_urls',  # Users clicking malicious links
                'url_deception'      # Link text spoofing
            ]
        }
        
        return results
    
    def get_summary_report(self, classification_results: Dict) -> str:
        """
        Generate a human-readable summary of classification results.
        
        Args:
            classification_results: Output from classify_cta_urls()
            
        Returns:
            Formatted string report
        """
        stats = classification_results['statistics']
        
        lines = [
            "="*80,
            "ACTIONABLE KEYWORD (CTA) CLASSIFICATION REPORT",
            "="*80,
            "",
            "📊 STATISTICS:",
            f"  Total URLs analyzed: {stats['total_urls']}",
            f"  CTA URLs found: {stats['cta_urls_found']}",
            f"  High-confidence CTAs: {stats['high_confidence_count']} (≥70% confidence)",
            "",
            "🎯 CONFIDENCE BREAKDOWN:",
            f"  🟢 High (≥70%): {stats['high_confidence_count']}",
            f"  🟡 Medium (50-69%): {stats['medium_confidence_count']}",
            f"  🔵 Low (<50%): {stats['low_confidence_count']}",
            "",
            f"🎭 OBFUSCATION:",
            f"  URLs with obfuscation: {stats['obfuscated_count']}",
            "",
        ]
        
        # Show category breakdown
        if stats['by_category']:
            lines.append("📋 CTA CATEGORIES:")
            for category, count in sorted(stats['by_category'].items(), 
                                         key=lambda x: x[1], reverse=True):
                lines.append(f"  • {category}: {count}")
            lines.append("")
        
        # Show top 5 high-confidence URLs
        if classification_results['high_confidence_cta_urls']:
            lines.append("⚡ TOP HIGH-CONFIDENCE CTA URLs:")
            lines.append("")
            
            for i, url_info in enumerate(classification_results['high_confidence_cta_urls'][:5], 1):
                lines.append(f"{i}. URL: {url_info['url'][:70]}...")
                lines.append(f"   Confidence: {url_info['cta_confidence']:.1f}%")
                lines.append(f"   Category: {url_info['cta_category']}")
                lines.append(f"   Keywords: {', '.join(url_info['matched_keywords'][:3])}")
                if url_info['obfuscation']['techniques']:
                    lines.append(f"   Obfuscation: {', '.join(url_info['obfuscation']['techniques'])}")
                lines.append("")
        else:
            lines.append("✓ No CTA URLs detected")
            lines.append("")
        
        lines.append("="*80)
        lines.append("")
        lines.append("NOTE: Confidence indicates how certain we are this is a CTA URL.")
        lines.append("Risk assessment (phishing likelihood) should be done separately")
        lines.append("based on brand impersonation and domain matching analysis.")
        
        return '\n'.join(lines)


# ============================================================================
# CONVENIENCE FUNCTIONS
# ============================================================================

def analyze_email_for_cta(eml_path: str, 
                         taxonomy_path: Optional[str] = None) -> Dict:
    """
    Quick analysis function for a single email file.
    
    Note: Requires email_feature_extractor and email_domain_extractor modules.
    
    Args:
        eml_path: Path to .eml file
        taxonomy_path: Optional path to keyword_taxonomy.csv
        
    Returns:
        Dictionary with CTA classification results
        
    Raises:
        ImportError: If required modules are not available
    """
    # Check if optional dependencies are available
    if not FEATURE_EXTRACTORS_AVAILABLE:
        raise ImportError(
            "email_feature_extractor and email_domain_extractor are required. "
            "Install them or use the ActionableKeywordClassifier class directly."
        )
    
    # Modules already imported at module top - just use them
    email_features = extract_email_features(eml_path)
    if not email_features:
        return {'error': 'Failed to extract email features'}
    
    # Extract domains and URLs
    domain_extractor = EmailDomainExtractor()
    domain_results = domain_extractor.extract_domains_from_eml(eml_path)
    
    # Get email content
    email_content = email_features['content_features']['text_content']
    
    # Initialize CTA classifier
    classifier = ActionableKeywordClassifier(taxonomy_path=taxonomy_path)
    
    # Classify CTA URLs (focus on click-request domains)
    cta_results = classifier.classify_cta_urls(
        email_content=email_content,
        extracted_urls=domain_results.get('all_urls', []),
        url_analysis=None
    )
    
    return cta_results


# ============================================================================
# TESTING & EXAMPLES
# ============================================================================

if __name__ == '__main__':
    import sys
    
    print("="*80)
    print("ACTIONABLE KEYWORD CLASSIFIER")
    print("="*80)
    print("\nThis module classifies URLs in phishing emails based on")
    print("actionable keywords (Call-To-Action detection).")
    print("\nFeatures:")
    print("  ✓ 77 keywords from phishing taxonomy")
    print("  ✓ Obfuscation detection (leet speak, homoglyphs, spacing)")
    print("  ✓ Context-aware matching (150 char window)")
    print("  ✓ CTA risk scoring (0-100)")
    print("  ✓ Threat levels (CRITICAL/HIGH/MEDIUM/LOW)")
    print("="*80)
    
    if len(sys.argv) > 1:
        eml_path = sys.argv[1]
        
        print(f"\n📧 Analyzing: {eml_path}")
        print("-"*80)
        
        try:
            # Run analysis
            results = analyze_email_for_cta(eml_path)
            
            # Print summary
            classifier = ActionableKeywordClassifier()
            summary = classifier.get_summary_report(results)
            print(summary)
            
        except FileNotFoundError as e:
            print(f"\n❌ Error: {e}")
        except Exception as e:
            print(f"\n❌ Unexpected error: {e}")
            import traceback
            traceback.print_exc()
    
    else:
        print("\nUsage:")
        print("  python actionable_keyword_classifier.py <path_to_eml_file>")
        print("\nExample:")
        print("  python actionable_keyword_classifier.py phishing_sample.eml")
        print("\nProgrammatic usage:")
        print("""
from actionable_keyword_classifier import ActionableKeywordClassifier

# Initialize
classifier = ActionableKeywordClassifier()

# Classify URLs
results = classifier.classify_cta_urls(
    email_content=email_text,
    extracted_urls=url_list,
    url_analysis=url_analysis_list
)

# Print summary
print(classifier.get_summary_report(results))

# Access results
for url in results['high_risk_cta_urls']:
    print(f"Risk: {url['cta_risk_score']}")
    print(f"Keywords: {url['matched_keywords']}")
    print(f"Threat: {url['cta_keyword_strength']}")
""")
