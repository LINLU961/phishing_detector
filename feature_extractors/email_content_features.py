"""
Email Content Features Extraction Module (Improved)
====================================================
Enhanced version with proper HTML cleaning to extract only visible content.

This version removes hidden/obfuscated content before analysis to ensure
content features represent what the user actually sees.

Author: Email Security Analysis System
Version: 2.1.0
"""

import email
import re
from email import policy
from email.parser import BytesParser
from typing import Dict, List, Tuple, Optional
from pathlib import Path
from bs4 import BeautifulSoup

# Optional: html2text (fallback if available)
try:
    import html2text
    HAS_HTML2TEXT = True
except ImportError:
    HAS_HTML2TEXT = False


class EmailContentFeatureExtractor:
    """
    Extracts content-based features from email messages for phishing detection.
    
    This class provides methods to analyze email content and identify patterns
    commonly associated with phishing attempts, including urgency indicators,
    financial scams, account recovery attempts, legal threats, and romance scams.
    
    Version 2.0: Enhanced with HTML cleaning to extract only VISIBLE content.
    Version 2.1: Added optional PDF text extraction for comprehensive content analysis.
    """
    
    def __init__(self, clean_html=True, extract_pdf_text=False):
        """
        Initialize the feature extractor with predefined keyword patterns.
        
        Args:
            clean_html: If True, removes hidden/obfuscated content before analysis.
                       This ensures content features reflect what users actually see.
                       Set to False for backward compatibility (not recommended).
            extract_pdf_text: If True, extracts text from PDF attachments for analysis.
                             This is useful for detecting phishing content hidden in PDFs.
                             Default: False (for performance). Enable for deep analysis.
        """
        self.clean_html = clean_html
        self.extract_pdf_text = extract_pdf_text
        
        # 1. Urgency-related terms
        self.urgency_terms = [
            r'\b(urgent|immediately|asap|right now|time sensitive|act now|limited time)\b',
            r'\b(expires?|expir(ing|ation)|deadline|final notice|last chance)\b',
            r'\b(within \d+ (hours?|minutes?|days?))\b',
            r'\b(suspend(ed)?|terminat(e|ed|ion)|deactivat(e|ed))\b',
            r'\b(before it\'?s too late|don\'?t miss|hurry|quick(ly)?)\b',
            r'\b(immediate action|respond (now|immediately)|act fast)\b',
            r'\b(emergency|critical|important|attention required)\b',
        ]
        
        # 2. Financial-related terms
        self.financial_terms = [
            r'\b(cryptocurrency|crypto|bitcoin|ethereum|btc|eth|blockchain)\b',
            r'\b(wallet|digital wallet|metamask|coinbase|binance)\b',
            r'\b(reward|prize|winner|won|jackpot|lottery)\b',
            r'\b(cash|money|payment|transfer|wire|deposit)\b',
            r'\b(investment|profit|returns?|earn|income)\b',
            r'\b(\$\d+|\d+\s*(dollars?|usd|gbp|eur))\b',
            r'\b(claim (your|now)|redeem|collect)\b',
            r'\b(bonus|rebate|refund|reimbursement)\b',
            r'\b(million|thousand|hundred)\s+(dollars?|pounds?|euros?)\b',
            r'\b(bank account|credit card|debit card|payment method)\b',
        ]
        
        # 3. Recovery phrase / Account safety terms (IMPROVED v2.1)
        self.recovery_terms = [
            # Recovery/seed phrases
            r'\b(recovery phrase|seed phrase|private key|backup phrase)\b',
            
            # Account verification (improved)
            r'\b(verify|confirm)\s+(your\s+)?(account|identity|email|credentials)\b',
            r'\baccount\s+(verification|confirmation)\s+(required|needed)\b',
            
            # Account status issues
            r'\baccount\s+(suspended|locked|compromised|breach|breached|hacked|disabled|restricted|limited)\b',
            r'\b(suspended|locked|disabled|restricted)\s+account\b',
            
            # Security alerts (improved)
            r'\bsecurity\s+(alert|warning|notice|issue|problem|concern|notification)\b',
            r'\b(security|safety)\s+(check|review|verification)\s+(required|needed)\b',
            
            # Unusual/suspicious activity (FIXED - was too strict)
            r'\bunusual\s+(\w+\s+)?activity\b',
            r'\bsuspicious\s+(\w+\s+)?activity\b',
            r'\bunauthorized\s+(\w+\s+)?access\b',
            r'\bdetected\s+(something\s+)?(unusual|suspicious)\b',
            
            # Sign-in/Login patterns (NEW - critical missing patterns)
            r'\b(sign.?in|log.?in|login)\s+(to|from|activity|attempt|detected|alert|notification)\b',
            r'\b(unusual|suspicious|recent|new)\s+(sign.?in|log.?in|login)\b',
            r'\blogged?\s+in(to)?\s+(your\s+)?account\b',
            r'\baccount\s+(sign.?in|log.?in|login|access)\b',
            
            # New device/location alerts (NEW)
            r'\b(new|unrecognized|unknown|different)\s+(device|location|computer|browser)\b',
            r'\blogged?\s+in\s+from\s+(a\s+)?(new|different|unrecognized)\b',
            
            # Access restoration
            r'\b(restore|regain|recover)\s+(access|account)\b',
            r'\brecover\s+your\s+account\b',
            
            # Credential updates
            r'\bupdate\s+(your\s+)?(password|credentials|information|security|details)\b',
            r'\b(password|credential|account)\s+(update|change)\s+(required|needed)\b',
            
            # Two-factor authentication
            r'\b(two.factor|2fa|multi.factor|mfa|two.step)\b',
            r'\bverification\s+code\b',
            
            # Action prompts
            r'\bclick\s+(here|below|this\s+link)\s+to\s+(verify|confirm|secure|review)\b',
            r'\b(verify|confirm|secure|review)\s+your\s+account\b',
            
            # Password issues
            r'\bpassword\s+(reset|change|expir|expired|update)\b',
            r'\breset\s+your\s+password\b',
            
            # "If this wasn't you" pattern (NEW - very common in phishing)
            r'\bif\s+this\s+(wasn\'?t|was\s+not)\s+you\b',
            r'\bif\s+you\s+(did\s+not|didn\'?t)\s+(make|authorize|request|initiate)\b',
            
            # Account activity review (NEW)
            r'\breview\s+(your\s+)?(recent\s+)?(account\s+)?activity\b',
            r'\baccount\s+was\s+(accessed|used|logged|modified)\b',
        ]
        
        # 4. Legal-related terms
        self.legal_terms = [
            r'\b(summons|subpoena|court (order|notice|appearance))\b',
            r'\b(lawsuit|legal action|litigation|prosecution)\b',
            r'\b(fine|penalty|violation|infringement)\b',
            r'\b(irs|tax|hmrc|revenue|customs)\b',
            r'\b(arrest warrant|warrant|law enforcement)\b',
            r'\b(compliance|regulation|violation|breach)\b',
            r'\b(attorney|lawyer|legal representative|counsel)\b',
            r'\b(judgment|settlement|damages|liability)\b',
            r'\b(copyright|trademark|intellectual property)\b',
            r'\b(cease and desist|legal notice|formal complaint)\b',
        ]
        
        # 5. Romance-related terms
        self.romance_terms = [
            r'\b(love|beloved|sweetheart|honey|dear|darling)\b',
            r'\b(lonely|alone|companion|relationship|marriage)\b',
            r'\b(meet(ing)?|date|dinner|coffee)\b',
            r'\b(attractive|beautiful|handsome|gorgeous)\b',
            r'\b(soul ?mate|perfect match|meant to be)\b',
            r'\b(trust|honest|sincere|genuine feelings)\b',
            r'\b(profile|photo|picture) (caught my (eye|attention))\b',
            r'\b(god.?fearing|christian|religious|faithful)\b',
            r'\b(widow(er)?|divorce|single)\b',
            r'\b(help me|need (your )?help|assistance)\b',
        ]
        
        # PRE-COMPILE all regex patterns for performance
        self.urgency_patterns = [
            re.compile(pattern, re.IGNORECASE) 
            for pattern in self.urgency_terms
        ]
        
        self.financial_patterns = [
            re.compile(pattern, re.IGNORECASE) 
            for pattern in self.financial_terms
        ]
        
        self.recovery_patterns = [
            re.compile(pattern, re.IGNORECASE) 
            for pattern in self.recovery_terms
        ]

        self.legal_patterns = [
            re.compile(pattern, re.IGNORECASE) 
            for pattern in self.legal_terms
        ]
        
        self.romance_patterns = [
            re.compile(pattern, re.IGNORECASE) 
            for pattern in self.romance_terms
        ]

        # HTML to text converter (optional, fallback if html2text available)
        if HAS_HTML2TEXT:
            self.html_converter = html2text.HTML2Text()
            self.html_converter.ignore_links = False
            self.html_converter.ignore_images = True
            self.html_converter.ignore_emphasis = False
        else:
            self.html_converter = None
    
    def clean_html_for_visible_content(self, html: str) -> str:
        """
        Clean HTML to extract only VISIBLE content (what users actually see).
        
        Removes:
        - Elements with display:none
        - Elements with visibility:hidden
        - Elements with opacity:0
        - Elements with font-size:0 or extremely small
        - Elements with width:0 or height:0
        - Pre-header text (hidden in email, visible in preview)
        
        This ensures content analysis reflects what users can actually see,
        preventing hidden spam keywords from inflating risk scores.
        
        Args:
            html: Raw HTML string
            
        Returns:
            Cleaned HTML with only visible elements
        """
        soup = BeautifulSoup(html, 'html.parser')
        
        # ====================================================================
        # NEW: Parse <style> tags to detect class-based hidden styles
        # ====================================================================
        style_defs = {}
        for style_tag in soup.find_all('style'):
            style_content = style_tag.string
            if style_content:
                # Parse CSS class definitions
                # Example: .style1 { color: #FFFFFF; font-size: 9px; }
                class_patterns = re.findall(
                    r'\.([a-zA-Z0-9_-]+)\s*\{([^}]+)\}', 
                    style_content, 
                    re.DOTALL
                )
                for class_name, style_rules in class_patterns:
                    style_defs[class_name] = style_rules.lower()
        # ====================================================================
        
        # ====================================================================
        # Safe tags to replace when they have white/tiny text (Fix 8)
        # These are inline text elements typically used for obfuscation
        # DO NOT include structural tags (div, tr, td, a) - they contain content!
        # ====================================================================
        SAFE_TO_REPLACE_TAGS = {'span', 'font', 'b', 'i', 'strong', 'em', 'small', 'sup', 'sub', 'mark', 'code'}
        # ====================================================================

        # Find and remove hidden elements
        elements_to_remove = []

        
        for element in soup.find_all(True):  # Find all tags
            # Check inline styles
            style = element.get('style', '').lower()
            
            # Remove if hidden by CSS
            # Use regex with negative lookbehind to avoid false positives
            # (e.g., border-width:0, max-width:0, min-width:0 should NOT match)
            hidden_patterns = [
                r'\bdisplay\s*:\s*none\b',
                r'\bvisibility\s*:\s*hidden\b',
                r'\bopacity\s*:\s*0+(?:\.0+)?\b',
                r'(?<!-)\bheight\s*:\s*0+(?:px|pt|em)?\b',  # Excludes max-height, min-height
                r'(?<!-)\bwidth\s*:\s*0+(?:px|pt|em)?\b',   # Excludes border-width, max-width, min-width
            ]
            
            if any(re.search(pattern, style) for pattern in hidden_patterns):
                elements_to_remove.append(element)
                continue
            
            # Remove if font size is zero or extremely small
            # Check for patterns like: font-size:0, font-size:0px, font-size:0.0000001vw
            if re.search(r'font-size:\s*0+(?:\.0+)?\s*(?:px|pt|em|vw|vh)?', style):
                elements_to_remove.append(element)
                continue
            
            # Check for extremely small font sizes (obfuscation)
            tiny_font_match = re.search(r'font-size:\s*0*\.0{5,}', style)
            if tiny_font_match:
                elements_to_remove.append(element)
                continue
            
            # Remove pre-header elements by class name
            classes = element.get('class', [])
            if isinstance(classes, list):
                class_str = ' '.join(classes).lower()
                if any(name in class_str for name in ['preheader', 'pre-header', 'preview-text']):
                    elements_to_remove.append(element)
                    continue
                
                # Check for generic hidden classes
                if any(hidden in class_str for hidden in ['hidden', 'hide', 'invisible', 'd-none']):
                    elements_to_remove.append(element)
                    continue

            # ====================================================================
            # NEW: Check for CSS-hidden separator characters (Fix 8)
            # ====================================================================
            # Phishers use white text on white background to hide characters
            # Example: "Renew<span style='color:#FFF'>w</span>now"
            # Users see: "Renew now" (space)
            # Code sees: "Renewwnow" (breaks keyword matching!)
            # ====================================================================
            
            # Check inline style for white/invisible text
            is_invisible_text = False
            
            if style:
                
                # Check 1: White text (various formats)
                white_color_patterns = [
                    r'color\s*:\s*#fff\b',
                    r'color\s*:\s*#ffffff\b',
                    r'color\s*:\s*white\b',
                    r'color\s*:\s*rgb\s*\(\s*255\s*,\s*255\s*,\s*255\s*\)',
                ]
                
                if any(re.search(pattern, style, re.IGNORECASE) for pattern in white_color_patterns):
                    is_invisible_text = True
                
                # Check 2: Very small font (< 10px) often used with white text
                small_font_match = re.search(r'font-size\s*:\s*(\d+)px', style, re.IGNORECASE)
                if small_font_match:
                    font_size = int(small_font_match.group(1))
                    if font_size < 10:
                        # Very small fonts are often invisible separators
                        is_invisible_text = True
                
                # If text is invisible, mark for removal
                #if is_invisible_text:
                #    elements_to_remove.append(element)
                #    continue

                # If text is invisible, replace with space (Fix 8)
                if is_invisible_text:
                    # ONLY replace inline text elements, NOT structural elements
                    if element.name in SAFE_TO_REPLACE_TAGS:
                        element.replace_with(' ')
                        continue

    # For structural elements, just skip (don't replace)

            # Check class-based CSS styles for hidden text
            # Parse <style> tags to get class definitions
            # Check class-based CSS styles for hidden text
            if not is_invisible_text and classes:
                if isinstance(classes, list):
                    for cls in classes:
                        # Check if this class has hidden styles
                        if cls in style_defs:
                            class_style = style_defs[cls]
                            
                            # Check for white color in class definition
                            #white_patterns = ['#fff', '#ffffff', 'white', 'rgb(255']
                            #if any(white in class_style for white in white_patterns):
                            #    elements_to_remove.append(element)
                            #    break

                            # Check for white color in class definition
                            white_patterns = ['#fff', '#ffffff', 'white', 'rgb(255']
                            if any(white in class_style for white in white_patterns):
                                # ONLY replace inline text elements!
                                if element.name in SAFE_TO_REPLACE_TAGS:
                                    element.replace_with(' ')
                                    break    
                            
                            # Check for tiny font in class definition
                            #font_match = re.search(r'font-size\s*:\s*(\d+)px', class_style)
                            #if font_match:
                            #    font_size = int(font_match.group(1))
                            #    if font_size < 10:
                            #        elements_to_remove.append(element)
                            #        break

                            # Check for tiny font in class definition
                            font_match = re.search(r'font-size\s*:\s*(\d+)px', class_style)
                            if font_match:
                                font_size = int(font_match.group(1))
                                if font_size < 10:
                                    # ONLY replace inline text elements!
                                    if element.name in SAFE_TO_REPLACE_TAGS:
                                        element.replace_with(' ')
                                        break     
                           
            # Detect pre-header by multiple hiding techniques
            # Pre-header typically combines: small font + opacity + max-height:0
            hiding_score = 0
            if 'font-size:1px' in style or 'font-size: 1px' in style:
                hiding_score += 1
            if 'max-height:0' in style or 'max-height: 0' in style:
                hiding_score += 1
            if 'max-width:0' in style or 'max-width: 0' in style:
                hiding_score += 1
            if 'overflow:hidden' in style or 'overflow: hidden' in style:
                hiding_score += 1
            if 'mso-hide:all' in style:  # Outlook-specific hiding
                hiding_score += 2
            if 'line-height:1px' in style or 'line-height: 1px' in style:
                hiding_score += 1
            
            # If multiple hiding techniques detected (typical pre-header)
            if hiding_score >= 2:
                elements_to_remove.append(element)
                continue
        
        # Also remove font tags with size="0" or very small
        for font_tag in soup.find_all('font', size=True):
            size = font_tag.get('size', '')
            if size in ['0', '1', '-1', '-2', '-3']:
                elements_to_remove.append(font_tag)
        
        # Remove all hidden elements
        for element in elements_to_remove:
            element.decompose()
        
        return str(soup)
    
    def html_to_text(self, html: str) -> str:
        """Convert HTML to plain text using BeautifulSoup."""
        try:
            soup = BeautifulSoup(html, 'html.parser')
            
            # Remove script and style elements
            for element in soup(['script', 'style', 'head']):
                element.decompose()
            
            # Get clean text
            text = soup.get_text(separator=' ', strip=True)
            
            # Clean whitespace
            text = re.sub(r'\s+', ' ', text).strip()
            
            return text
        except:
            # Fallback to html2text if available
            if HAS_HTML2TEXT and self.html_converter:
                try:
                    return self.html_converter.handle(html)
                except:
                    pass
            # Last resort: return HTML as-is
            return html

    def load_email(self, email_path: str) -> email.message.Message:
        """
        Load an email from an EML file.
        
        Args:
            email_path: Path to the EML file
            
        Returns:
            Parsed email message object
            
        Raises:
            FileNotFoundError: If the email file doesn't exist
            ValueError: If the file cannot be parsed as an email
        """
        path = Path(email_path)
        if not path.exists():
            raise FileNotFoundError(f"Email file not found: {email_path}")
        
        try:
            with open(path, 'rb') as f:
                msg = BytesParser(policy=policy.default).parse(f)
            return msg
        except Exception as e:
            raise ValueError(f"Failed to parse email file: {str(e)}")
    
    def extract_text_content(self, msg: email.message.Message) -> str:
        """
        Extract text content from an email message.
        
        Handles both plain text and HTML emails, converting HTML to plain text.
        Optionally extracts text from PDF attachments if extract_pdf_text=True.
        
        IMPORTANT: If clean_html=True (default), this extracts only VISIBLE content
        by removing hidden elements before conversion. This ensures content features
        reflect what users actually see, not hidden spam keywords.
        
        For multipart/alternative emails with both text/plain and text/html:
        - If clean_html=True: Prefer HTML (can remove obfuscation) and skip text/plain
        - If clean_html=False: Use both parts (backward compatibility)
        
        Args:
            msg: Email message object
            
        Returns:
            Combined text content from the email body (visible content only if clean_html=True)
            and optionally from PDF attachments if extract_pdf_text=True
        """
        text_content = []
        pdf_content = []
        
        # ============================================================================
        # NEW: Check if this is multipart/alternative with both text/plain and text/html
        # ============================================================================
        has_plain = False
        has_html = False
        is_alternative = False
        
        if msg.is_multipart():
            # Check if it's multipart/alternative
            content_type = msg.get_content_type()
            if content_type == 'multipart/alternative':
                is_alternative = True
                
                # First pass: detect which parts exist
                for part in msg.walk():
                    part_type = part.get_content_type()
                    if part_type == 'text/plain':
                        has_plain = True
                    elif part_type == 'text/html':
                        has_html = True
        # ============================================================================
        
        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition", ""))
                
                # Handle PDF attachments if extraction is enabled
                if content_type == "application/pdf" and self.extract_pdf_text:
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            pdf_text = self._extract_pdf_text(payload)
                            if pdf_text:
                                pdf_content.append(pdf_text)
                    except:
                        pass
                    continue  # Skip to next part
                
                # Skip other attachments
                if "attachment" in content_disposition:
                    continue
                
                if content_type == "text/plain":
                    # ====================================================================
                    # NEW: Skip text/plain if:
                    # 1. This is multipart/alternative
                    # 2. HTML part is also present
                    # 3. clean_html is enabled (we'll use cleaned HTML instead)
                    # ====================================================================
                    if is_alternative and has_html and self.clean_html:
                        continue  # Skip obfuscated plain text, use cleaned HTML instead
                    # ====================================================================
                    
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            charset = part.get_content_charset() or 'utf-8'
                            decoded_text = payload.decode(charset, errors='ignore')
                            
                            # CRITICAL FIX: Check if "text/plain" actually contains HTML
                            # Some emails mislabel HTML as text/plain
                            if re.search(r'<[a-zA-Z][^>]*>', decoded_text):
                                # It's actually HTML, clean and convert it!
                                if self.clean_html:
                                    decoded_text = self.clean_html_for_visible_content(decoded_text)
                                decoded_text = self.html_to_text(decoded_text)
                            
                            text_content.append(decoded_text)
                    except:
                        pass
                
                elif content_type == "text/html":
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            charset = part.get_content_charset() or 'utf-8'
                            html_text = payload.decode(charset, errors='ignore')
                            
                            # Clean HTML to extract only visible content
                            if self.clean_html:
                                html_text = self.clean_html_for_visible_content(html_text)
                            
                            # Convert HTML to plain text
                            plain_text = self.html_to_text(html_text)
                            text_content.append(plain_text)
                    except:
                        pass
        else:
            # Non-multipart message
            content_type = msg.get_content_type()
            try:
                payload = msg.get_payload(decode=True)
                if payload:
                    charset = msg.get_content_charset() or 'utf-8'
                    if content_type == "text/html":
                        html_text = payload.decode(charset, errors='ignore')
                        
                        # Clean HTML to extract only visible content
                        if self.clean_html:
                            html_text = self.clean_html_for_visible_content(html_text)
                        
                        text_content.append(self.html_to_text(html_text))
                    else:
                        text_content.append(payload.decode(charset, errors='ignore'))
            except:
                pass
        
        # Also include subject line in content analysis
        subject = msg.get('Subject', '')
        if subject:
            text_content.insert(0, subject)
        
        # Combine email body text and PDF text (if enabled)
        combined_text = ' '.join(text_content)
        
        if pdf_content and self.extract_pdf_text:
            # Add clear separator for PDF content
            combined_text += '\n\n--- PDF Attachment Content ---\n'
            combined_text += '\n'.join(pdf_content)
        
        return combined_text
    
    def _extract_pdf_text(self, pdf_bytes: bytes) -> str:
        """
        Extract text from PDF bytes.
        
        This method attempts to extract readable text from a PDF attachment.
        It's useful for detecting phishing content hidden in PDFs.
        
        Args:
            pdf_bytes: Raw PDF file bytes
            
        Returns:
            Extracted text string, or empty string if extraction fails
        """
        try:
            import io
            from PyPDF2 import PdfReader
            
            pdf_file = io.BytesIO(pdf_bytes)
            reader = PdfReader(pdf_file)
            
            text_parts = []
            for page in reader.pages:
                page_text = page.extract_text()
                if page_text:
                    text_parts.append(page_text)
            
            return '\n'.join(text_parts)
        except ImportError:
            # PyPDF2 not installed - log but don't fail
            # In production, you might want to log this warning
            return ''
        except Exception as e:
            # PDF extraction failed - return empty string
            # In production, you might want to log this error
            return ''
    
    def _count_pattern_matches(self, text: str, patterns: List) -> Tuple[int, List[str]]:
        """
        Count matches for a list of regex patterns in the text.
        
        Args:
            text: Text to search
            patterns: List of COMPILED regex patterns (re.Pattern objects)
            
        Returns:
            Tuple of (total_match_count, list_of_matched_terms)
        """
        text_lower = text.lower()
        matched_terms = []
        total_matches = 0
        
        for pattern in patterns:
            # pattern is already compiled - just use it directly!
            matches = pattern.findall(text_lower)  # ← No re.IGNORECASE needed (already compiled with it)
            if matches:
                total_matches += len(matches)
                matched_terms.extend(matches)
        
        # Remove duplicates while preserving order
        unique_matches = []
        seen = set()
        for term in matched_terms:
            # Handle tuple matches (from groups)
            term_str = term if isinstance(term, str) else ' '.join(filter(None, term))
            if term_str not in seen:
                unique_matches.append(term_str)
                seen.add(term_str)
        
        return total_matches, unique_matches
    
    def extract_urgency_features(self, text: str) -> Dict:
        """Extract urgency-related features from email content."""
        count, matched = self._count_pattern_matches(text, self.urgency_patterns)  # ← COMPILED patterns
        return {
            'urgency_term_count': count,
            'urgency_terms_found': matched,
            'has_urgency_indicators': count > 0,
            'urgency_density': count / max(len(text.split()), 1)
        }

    def extract_financial_features(self, text: str) -> Dict:
        """Extract financial/cryptocurrency-related features."""
        count, matched = self._count_pattern_matches(text, self.financial_patterns)  # ← COMPILED patterns
        return {
            'financial_term_count': count,
            'financial_terms_found': matched,
            'has_financial_indicators': count > 0,
            'financial_density': count / max(len(text.split()), 1)
        }

    def extract_recovery_features(self, text: str) -> Dict:
        """Extract account recovery/security-related features."""
        count, matched = self._count_pattern_matches(text, self.recovery_patterns)  # ← COMPILED patterns
        return {
            'recovery_term_count': count,
            'recovery_terms_found': matched,
            'has_recovery_indicators': count > 0,
            'recovery_density': count / max(len(text.split()), 1)
        }
    
    def extract_legal_features(self, text: str) -> Dict:
        """
        Extract legal threat-related features from email content.
        
        Args:
            text: Email text content
            
        Returns:
            Dictionary with legal feature metrics
        """
        count, matched = self._count_pattern_matches(text, self.legal_patterns)
        
        return {
            'legal_term_count': count,
            'legal_terms_found': matched,
            'has_legal_indicators': count > 0,
            'legal_density': count / max(len(text.split()), 1)
        }
    
    def extract_romance_features(self, text: str) -> Dict:
        """
        Extract romance scam-related features from email content.
        
        Args:
            text: Email text content
            
        Returns:
            Dictionary with romance feature metrics
        """
        count, matched = self._count_pattern_matches(text, self.romance_patterns)
        
        return {
            'romance_term_count': count,
            'romance_terms_found': matched,
            'has_romance_indicators': count > 0,
            'romance_density': count / max(len(text.split()), 1)
        }
    
    def extract_all_features(self, email_path: str) -> Dict:
        """
        Extract all content-based features from an email file.
        
        This is the main method for complete feature extraction.
        
        Args:
            email_path: Path to the EML file
            
        Returns:
            Dictionary containing all extracted features
        """
        # Load email
        msg = self.load_email(email_path)
        
        # Extract text content (visible only if clean_html=True)
        text_content = self.extract_text_content(msg)
        
        # Extract all feature categories
        features = {
            'email_path': str(email_path),
            'subject': msg.get('Subject', ''),
            'from': msg.get('From', ''),
            'text_length': len(text_content),
            'word_count': len(text_content.split()),
            'extraction_mode': 'visible_content_only' if self.clean_html else 'all_content',
        }
        
        # Add category-specific features
        features['urgency'] = self.extract_urgency_features(text_content)
        features['financial'] = self.extract_financial_features(text_content)
        features['recovery'] = self.extract_recovery_features(text_content)
        features['legal'] = self.extract_legal_features(text_content)
        features['romance'] = self.extract_romance_features(text_content)
        
        # Calculate combined risk score (simple weighted sum)
        risk_score = (
            features['urgency']['urgency_term_count'] * 2 +
            features['financial']['financial_term_count'] * 3 +
            features['recovery']['recovery_term_count'] * 3 +
            features['legal']['legal_term_count'] * 2.5 +
            features['romance']['romance_term_count'] * 2
        )
        
        features['combined_risk_score'] = risk_score
        features['has_phishing_indicators'] = risk_score > 0
        
        return features
    
    def extract_features_batch(self, email_paths: List[str]) -> List[Dict]:
        """
        Extract features from multiple email files.
        
        Args:
            email_paths: List of paths to EML files
            
        Returns:
            List of feature dictionaries
        """
        results = []
        
        for email_path in email_paths:
            try:
                features = self.extract_all_features(email_path)
                features['extraction_status'] = 'success'
                results.append(features)
            except Exception as e:
                results.append({
                    'email_path': str(email_path),
                    'extraction_status': 'failed',
                    'error': str(e)
                })
        
        return results
    
    def get_feature_summary(self, features: Dict) -> str:
        """
        Generate a human-readable summary of extracted features.
        
        Args:
            features: Feature dictionary from extract_all_features()
            
        Returns:
            Formatted string summary
        """
        summary_lines = [
            f"Email Analysis Summary",
            f"=" * 50,
            f"Subject: {features.get('subject', 'N/A')}",
            f"From: {features.get('from', 'N/A')}",
            f"Word Count: {features.get('word_count', 0)}",
            f"Extraction Mode: {features.get('extraction_mode', 'N/A')}",
            f"\nRisk Assessment:",
            f"  Combined Risk Score: {features.get('combined_risk_score', 0):.2f}",
            f"  Has Phishing Indicators: {features.get('has_phishing_indicators', False)}",
            f"\nFeature Categories:",
        ]
        
        categories = ['urgency', 'financial', 'recovery', 'legal', 'romance']
        for cat in categories:
            if cat in features:
                cat_data = features[cat]
                summary_lines.append(f"\n{cat.upper()}:")
                summary_lines.append(f"  Terms Found: {cat_data.get(f'{cat}_term_count', 0)}")
                if cat_data.get(f'{cat}_terms_found'):
                    terms = cat_data[f'{cat}_terms_found'][:5]  # Show first 5
                    summary_lines.append(f"  Examples: {', '.join(terms)}")
        
        return '\n'.join(summary_lines)


# Convenience function for quick analysis
def analyze_email(email_path: str, clean_html: bool = True) -> Dict:
    """
    Quick analysis function to extract all features from a single email.
    
    Args:
        email_path: Path to the EML file
        clean_html: If True (default), extracts only visible content
        
    Returns:
        Dictionary containing all extracted features
    """
    extractor = EmailContentFeatureExtractor(clean_html=clean_html)
    return extractor.extract_all_features(email_path)


if __name__ == "__main__":
    # Example usage
    print("Email Content Feature Extractor Module")
    print("=" * 50)
    print("\nEnhanced with HTML cleaning for visible content only.")
    print("\nThis module can be imported and used as follows:")
    print("""
    from email_content_features import EmailContentFeatureExtractor, analyze_email
    
    # Method 1: Quick analysis (extracts only visible content)
    features = analyze_email('path/to/email.eml')
    
    # Method 2: Using the class
    extractor = EmailContentFeatureExtractor(clean_html=True)  # Default
    features = extractor.extract_all_features('path/to/email.eml')
    summary = extractor.get_feature_summary(features)
    print(summary)
    
    # Method 3: Backward compatibility (include hidden content)
    extractor = EmailContentFeatureExtractor(clean_html=False)
    features = extractor.extract_all_features('path/to/email.eml')
    """)
