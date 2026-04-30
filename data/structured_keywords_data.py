"""
Structured Keyword Data for CTA Detection
==========================================

Defines verb and noun dictionaries for flexible CTA pattern matching.
Handles grammar variations (log in, login, log-in) via normalization.

Author: Email Security Analysis System
Version: 2.0.0
Date: 2025-01-08
"""

# =============================================================================
# CTA VERBS - Action words commonly used in phishing
# =============================================================================

CTA_VERBS = {
    # Authentication verbs (HIGH threat)
    'log': {
        'cta_keyword_strength': 'HIGH',
        'category': 'AUTHENTICATION',
        'variants': ['log', 'login', 'logon', 'logging', 'logged', 'loging'],
        'description': 'Login/logon actions - sign in to account'
    },
    'sign': {
        'cta_keyword_strength': 'HIGH',
        'category': 'AUTHENTICATION',
        'variants': ['sign', 'signin', 'signon', 'signing', 'signed'],
        'description': 'Sign in/on actions'
    },
    'authenticate': {
        'cta_keyword_strength': 'HIGH',
        'category': 'AUTHENTICATION',
        'variants': ['authenticate', 'authenticating', 'authenticated', 'authenticates'],
        'description': 'Authentication requests'
    },
    
    # Verification verbs (HIGH threat)
    'verify': {
        'cta_keyword_strength': 'HIGH',
        'category': 'VERIFICATION',
        'variants': ['verify', 'verifying', 'verified', 'verifies'],
        'description': 'Verification requests - common in phishing'
    },
    'confirm': {
        'cta_keyword_strength': 'HIGH',
        'category': 'VERIFICATION',
        'variants': ['confirm', 'confirming', 'confirmed', 'confirms'],
        'description': 'Confirmation requests'
    },
    'validate': {
        'cta_keyword_strength': 'HIGH',
        'category': 'VERIFICATION',
        'variants': ['validate', 'validating', 'validated', 'validates'],
        'description': 'Validation requests'
    },
    
    # Action verbs (HIGH-MEDIUM threat)
    'click': {
        'cta_keyword_strength': 'HIGH',
        'category': 'ACTION',
        'variants': ['click', 'clicking', 'clicked', 'clicks'],
        'description': 'Click actions - strong CTA signal'
    },
    'tap': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACTION',
        'variants': ['tap', 'tapping', 'tapped', 'taps'],
        'description': 'Tap actions (mobile)'
    },
    'press': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACTION',
        'variants': ['press', 'pressing', 'pressed', 'presses'],
        'description': 'Press actions'
    },
    'select': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACTION',
        'variants': ['select', 'selecting', 'selected', 'selects'],
        'description': 'Select actions'
    },
    
    # Access verbs (MEDIUM threat)
    'access': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACCESS',
        'variants': ['access', 'accessing', 'accessed', 'accesses'],
        'description': 'Access requests - flexible verb'
    },
    'open': {
        'cta_keyword_strength': 'LOW',
        'category': 'ACCESS',
        'variants': ['open', 'opening', 'opened', 'opens'],
        'description': 'Open actions - lower threat'
    },
    'visit': {
        'cta_keyword_strength': 'LOW',
        'category': 'ACCESS',
        'variants': ['visit', 'visiting', 'visited', 'visits'],
        'description': 'Visit actions'
    },
    'view': {
        'cta_keyword_strength': 'LOW',
        'category': 'ACCESS',
        'variants': ['view', 'viewing', 'viewed', 'views'],
        'description': 'View actions'
    },
    'see': {
        'cta_keyword_strength': 'LOW',
        'category': 'ACCESS',
        'variants': ['see', 'seeing', 'saw', 'seen'],
        'description': 'See actions'
    },
    'read': {
        'cta_keyword_strength': 'LOW',
        'category': 'ACCESS',
        'variants': ['read', 'reading', 'reads'],
        'description': 'Read actions'
    },
    
    # Account management verbs (HIGH threat)
    'update': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACCOUNT_MANAGEMENT',
        'variants': ['update', 'updating', 'updated', 'updates'],
        'description': 'Update requests'
    },
    'reset': {
        'cta_keyword_strength': 'HIGH',
        'category': 'ACCOUNT_MANAGEMENT',
        'variants': ['reset', 'resetting', 'resets'],
        'description': 'Reset requests - especially password'
    },
    'restore': {
        'cta_keyword_strength': 'HIGH',
        'category': 'ACCOUNT_MANAGEMENT',
        'variants': ['restore', 'restoring', 'restored', 'restores'],
        'description': 'Restore access requests'
    },
    'activate': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACCOUNT_MANAGEMENT',
        'variants': ['activate', 'activating', 'activated', 'activates'],
        'description': 'Account activation'
    },
    'reactivate': {
        'cta_keyword_strength': 'HIGH',
        'category': 'ACCOUNT_MANAGEMENT',
        'variants': ['reactivate', 'reactivating', 'reactivated', 'reactivates'],
        'description': 'Reactivation - suggests suspended account'
    },
    'unlock': {
        'cta_keyword_strength': 'HIGH',
        'category': 'ACCOUNT_MANAGEMENT',
        'variants': ['unlock', 'unlocking', 'unlocked', 'unlocks'],
        'description': 'Unlock account - common phishing theme'
    },
    'secure': {
        'cta_keyword_strength': 'HIGH',
        'category': 'SECURITY',
        'variants': ['secure', 'securing', 'secured', 'secures'],
        'description': 'Secure account requests'
    },
    'protect': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'SECURITY',
        'variants': ['protect', 'protecting', 'protected', 'protects'],
        'description': 'Protection requests'
    },
    'enable': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACCOUNT_MANAGEMENT',
        'variants': ['enable', 'enabling', 'enabled', 'enables'],
        'description': 'Enable features'
    },
    'disable': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACCOUNT_MANAGEMENT',
        'variants': ['disable', 'disabling', 'disabled', 'disables'],
        'description': 'Disable features'
    },
    
    # Submission verbs (LOW-MEDIUM threat - legitimate uses)
    'complete': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'SUBMISSION',
        'variants': ['complete', 'completing', 'completed', 'completes'],
        'description': 'Complete forms/processes'
    },
    'submit': {
        'cta_keyword_strength': 'LOW',
        'category': 'SUBMISSION',
        'variants': ['submit', 'submitting', 'submitted', 'submits'],
        'description': 'Submit forms - often legitimate'
    },
    'fill': {
        'cta_keyword_strength': 'LOW',
        'category': 'SUBMISSION',
        'variants': ['fill', 'filling', 'filled', 'fills'],
        'description': 'Fill out forms'
    },
    'enter': {
        'cta_keyword_strength': 'LOW',
        'category': 'SUBMISSION',
        'variants': ['enter', 'entering', 'entered', 'enters'],
        'description': 'Enter information'
    },
    'provide': {
        'cta_keyword_strength': 'LOW',
        'category': 'SUBMISSION',
        'variants': ['provide', 'providing', 'provided', 'provides'],
        'description': 'Provide information'
    },
    
    # Download verbs (MEDIUM threat)
    'download': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'DOWNLOAD',
        'variants': ['download', 'downloading', 'downloaded', 'downloads'],
        'description': 'Download requests'
    },
    'install': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'DOWNLOAD',
        'variants': ['install', 'installing', 'installed', 'installs'],
        'description': 'Install software'
    },
    
    # Review verbs (LOW threat)
    'review': {
        'cta_keyword_strength': 'LOW',
        'category': 'REVIEW',
        'variants': ['review', 'reviewing', 'reviewed', 'reviews'],
        'description': 'Review information'
    },
    'check': {
        'cta_keyword_strength': 'LOW',
        'category': 'REVIEW',
        'variants': ['check', 'checking', 'checked', 'checks'],
        'description': 'Check information'
    },
    'proceed': {
        'cta_keyword_strength': 'HIGH',
        'category': 'ACTION',
        'variants': ['proceed', 'proceeding', 'proceeded', 'proceeds'],
        'description': 'Proceed with action'
    },
    'take': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACTION',
        'variants': ['take', 'taking', 'took', 'taken', 'takes'],
        'description': 'Take action/spot/place'
    },
}

# =============================================================================
# CTA NOUNS - Target objects in phishing CTAs
# =============================================================================

CTA_NOUNS = {
    # Account-related (HIGH threat)
    'account': {
        'cta_keyword_strength': 'HIGH',
        'category': 'ACCOUNT',
        'variants': ['account', 'accounts'],
        'description': 'User account'
    },
    'profile': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACCOUNT',
        'variants': ['profile', 'profiles'],
        'description': 'User profile'
    },
    
    # Authentication (HIGH threat)
    'credentials': {
        'cta_keyword_strength': 'HIGH',
        'category': 'AUTHENTICATION',
        'variants': ['credentials', 'credential'],
        'description': 'Login credentials'
    },
    'password': {
        'cta_keyword_strength': 'HIGH',
        'category': 'AUTHENTICATION',
        'variants': ['password', 'passwords', 'passwd', 'pwd', 'passcode'],
        'description': 'Password'
    },
    'username': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'AUTHENTICATION',
        'variants': ['username', 'usernames', 'user'],
        'description': 'Username'
    },
    'login': {
        'cta_keyword_strength': 'HIGH',
        'category': 'AUTHENTICATION',
        'variants': ['login', 'logins', 'logon'],
        'description': 'Login page/process'
    },
    
    # Information (HIGH threat)
    'information': {
        'cta_keyword_strength': 'HIGH',
        'category': 'INFORMATION',
        'variants': ['information', 'info'],
        'description': 'Personal information'
    },
    'details': {
        'cta_keyword_strength': 'HIGH',
        'category': 'INFORMATION',
        'variants': ['details', 'detail'],
        'description': 'Account/personal details'
    },
    'data': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'INFORMATION',
        'variants': ['data'],
        'description': 'User data'
    },
    'records': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'INFORMATION',
        'variants': ['records', 'record'],
        'description': 'Records'
    },
    
    # Identity (HIGH threat)
    'identity': {
        'cta_keyword_strength': 'HIGH',
        'category': 'IDENTITY',
        'variants': ['identity', 'identities'],
        'description': 'User identity'
    },
    
    # Access (HIGH threat)
    'access': {
        'cta_keyword_strength': 'HIGH',
        'category': 'ACCESS',
        'variants': ['access'],
        'description': 'Account access'
    },
    'portal': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACCESS',
        'variants': ['portal', 'portals'],
        'description': 'Web portal'
    },
    'page': {
        'cta_keyword_strength': 'LOW',
        'category': 'ACCESS',
        'variants': ['page', 'pages'],
        'description': 'Web page'
    },
    'link': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACCESS',
        'variants': ['link', 'links'],
        'description': 'Hyperlink'
    },
    'here': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'LOCATION',
        'variants': ['here'],
        'description': 'Click here location'
    },
    'button': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'ACCESS',
        'variants': ['button', 'buttons'],
        'description': 'Button element'
    },
    
    # Security (HIGH threat)
    'security': {
        'cta_keyword_strength': 'HIGH',
        'category': 'SECURITY',
        'variants': ['security'],
        'description': 'Security settings'
    },
    'protection': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'SECURITY',
        'variants': ['protection'],
        'description': 'Account protection'
    },
    'verification': {
        'cta_keyword_strength': 'HIGH',
        'category': 'VERIFICATION',
        'variants': ['verification', 'verifications'],
        'description': 'Verification process'
    },
    'validation': {
        'cta_keyword_strength': 'HIGH',
        'category': 'VERIFICATION',
        'variants': ['validation', 'validations'],
        'description': 'Validation process'
    },
    'confirmation': {
        'cta_keyword_strength': 'HIGH',
        'category': 'VERIFICATION',
        'variants': ['confirmation', 'confirmations'],
        'description': 'Confirmation process'
    },
    
    # Documents (LOW threat - context dependent)
    'form': {
        'cta_keyword_strength': 'LOW',
        'category': 'DOCUMENT',
        'variants': ['form', 'forms'],
        'description': 'Form to fill out'
    },
    'document': {
        'cta_keyword_strength': 'LOW',
        'category': 'DOCUMENT',
        'variants': ['document', 'documents', 'doc', 'docs'],
        'description': 'Document'
    },
    'file': {
        'cta_keyword_strength': 'LOW',
        'category': 'DOCUMENT',
        'variants': ['file', 'files'],
        'description': 'File'
    },
    'attachment': {
        'cta_keyword_strength': 'LOW',
        'category': 'DOCUMENT',
        'variants': ['attachment', 'attachments'],
        'description': 'Email attachment'
    },
    'statement': {
        'cta_keyword_strength': 'LOW',
        'category': 'DOCUMENT',
        'variants': ['statement', 'statements'],
        'description': 'Account statement'
    },
    
    # Financial (MEDIUM-HIGH threat)
    'payment': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'FINANCIAL',
        'variants': ['payment', 'payments'],
        'description': 'Payment information'
    },
    'billing': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'FINANCIAL',
        'variants': ['billing'],
        'description': 'Billing information'
    },
    'invoice': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'FINANCIAL',
        'variants': ['invoice', 'invoices'],
        'description': 'Invoice'
    },
    'card': {
        'cta_keyword_strength': 'HIGH',
        'category': 'FINANCIAL',
        'variants': ['card', 'cards'],
        'description': 'Credit/debit card'
    },
    
    # Settings (MEDIUM threat)
    'settings': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'SETTINGS',
        'variants': ['settings', 'setting'],
        'description': 'Account settings'
    },
    'preferences': {
        'cta_keyword_strength': 'LOW',
        'category': 'SETTINGS',
        'variants': ['preferences', 'preference'],
        'description': 'User preferences'
    },
    'options': {
        'cta_keyword_strength': 'LOW',
        'category': 'SETTINGS',
        'variants': ['options', 'option'],
        'description': 'Options'
    },
    'authentication': {
        'cta_keyword_strength': 'HIGH',
        'category': 'VERIFICATION',
        'variants': ['authentication', 'authentications'],
        'description': 'Authentication process'
    },
    'delivery': {
        'cta_keyword_strength': 'MEDIUM',
        'category': 'SHIPPING',
        'variants': ['delivery', 'deliveries'],
        'description': 'Package/mail delivery'
    },
}

# =============================================================================
# HIGH-RISK COMBINATIONS - Boost confidence significantly
# =============================================================================

HIGH_RISK_COMBINATIONS = {
    # Authentication (CRITICAL)
    ('log', 'account'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Log into account'},
    ('log', 'login'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Login page'},
    ('sign', 'account'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Sign into account'},
    ('sign', 'login'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Sign in page'},
    
    # Verification (CRITICAL)
    ('verify', 'account'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Verify account - very common phishing'},
    ('verify', 'identity'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Verify identity'},
    ('verify', 'information'): {'boost': 35, 'threat': 'HIGH', 'description': 'Verify information'},
    ('verify', 'details'): {'boost': 35, 'threat': 'HIGH', 'description': 'Verify details'},
    ('confirm', 'account'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Confirm account'},
    ('confirm', 'identity'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Confirm identity'},
    ('confirm', 'information'): {'boost': 35, 'threat': 'HIGH', 'description': 'Confirm information'},
    ('confirm', 'details'): {'boost': 35, 'threat': 'HIGH', 'description': 'Confirm details'},
    ('validate', 'account'): {'boost': 35, 'threat': 'HIGH', 'description': 'Validate account'},
    ('validate', 'information'): {'boost': 30, 'threat': 'HIGH', 'description': 'Validate information'},
    
    # Password/Access management (CRITICAL)
    ('reset', 'password'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Reset password - common phishing'},
    ('update', 'password'): {'boost': 35, 'threat': 'HIGH', 'description': 'Update password'},
    ('restore', 'access'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Restore access'},
    ('unlock', 'account'): {'boost': 40, 'threat': 'CRITICAL', 'description': 'Unlock account'},
    ('secure', 'account'): {'boost': 35, 'threat': 'HIGH', 'description': 'Secure your account'},
    ('reactivate', 'account'): {'boost': 35, 'threat': 'HIGH', 'description': 'Reactivate account'},
    ('enable', 'account'): {'boost': 30, 'threat': 'HIGH', 'description': 'Enable account'},
    
    # Click actions (HIGH)
    ('click', 'here'): {'boost': 30, 'threat': 'HIGH', 'description': 'Click here'},
    ('click', 'link'): {'boost': 30, 'threat': 'HIGH', 'description': 'Click link'},
    ('click', 'button'): {'boost': 25, 'threat': 'MEDIUM', 'description': 'Click button'},
    ('tap', 'here'): {'boost': 25, 'threat': 'MEDIUM', 'description': 'Tap here'},
    
    # Access actions (HIGH-MEDIUM)
    ('access', 'account'): {'boost': 30, 'threat': 'HIGH', 'description': 'Access account'},
    ('access', 'portal'): {'boost': 25, 'threat': 'MEDIUM', 'description': 'Access portal'},
    ('access', 'information'): {'boost': 25, 'threat': 'MEDIUM', 'description': 'Access information'},
    
    # Update actions (HIGH)
    ('update', 'account'): {'boost': 30, 'threat': 'HIGH', 'description': 'Update account'},
    ('update', 'information'): {'boost': 30, 'threat': 'HIGH', 'description': 'Update information'},
    ('update', 'details'): {'boost': 30, 'threat': 'HIGH', 'description': 'Update details'},
    ('update', 'payment'): {'boost': 30, 'threat': 'HIGH', 'description': 'Update payment info'},
    ('update', 'card'): {'boost': 30, 'threat': 'HIGH', 'description': 'Update card info'},
    
    # Download (MEDIUM)
    ('download', 'file'): {'boost': 20, 'threat': 'MEDIUM', 'description': 'Download file'},
    ('download', 'document'): {'boost': 20, 'threat': 'MEDIUM', 'description': 'Download document'},
}

# =============================================================================
# LOW-RISK COMBINATIONS - Reduce false positives
# =============================================================================

LOW_RISK_COMBINATIONS = {
    # Form submissions (legitimate)
    ('complete', 'form'): {'penalty': -10, 'threat': 'LOW', 'description': 'Complete form - often legitimate'},
    ('submit', 'form'): {'penalty': -10, 'threat': 'LOW', 'description': 'Submit form - often legitimate'},
    ('fill', 'form'): {'penalty': -10, 'threat': 'LOW', 'description': 'Fill form'},
    
    # Document actions (legitimate)
    ('view', 'document'): {'penalty': -5, 'threat': 'LOW', 'description': 'View document'},
    ('view', 'statement'): {'penalty': -5, 'threat': 'LOW', 'description': 'View statement'},
    ('view', 'invoice'): {'penalty': -5, 'threat': 'LOW', 'description': 'View invoice'},
    ('download', 'statement'): {'penalty': -5, 'threat': 'LOW', 'description': 'Download statement'},
    ('open', 'attachment'): {'penalty': -5, 'threat': 'LOW', 'description': 'Open attachment'},
    ('read', 'document'): {'penalty': -5, 'threat': 'LOW', 'description': 'Read document'},
    
    # Review actions (legitimate)
    ('review', 'information'): {'penalty': -5, 'threat': 'LOW', 'description': 'Review information'},
    ('check', 'details'): {'penalty': -5, 'threat': 'LOW', 'description': 'Check details'},
    ('check', 'settings'): {'penalty': -5, 'threat': 'LOW', 'description': 'Check settings'},
}
