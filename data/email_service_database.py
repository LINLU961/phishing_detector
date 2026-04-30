"""
Email Service Provider Database
================================

Centralized database for all email service providers including:
- ESPs (Email Service Providers for marketing/transactional email)
- Hosted email providers (Gmail, Outlook, etc.)
- Free email providers
- Disposable/Temporary email providers

This is the single source of truth for ESP-related detection across all modules.
Replaces:
  - ESP_DOMAINS in email_header_extractor_v3_enhanced.py
  - ESP_INFRASTRUCTURE in sender_verification.py
  - FREE_EMAIL_DOMAINS in weights_config.py
  - EMAIL_HOSTS in sender_verification.py
  - DISPOSABLE_EMAIL_DOMAINS in email_header_extractor_v3_enhanced.py

Author: Email Security Analysis System
Date: 2025-11-26
"""

from typing import Dict, List, Optional, Set


class EmailServiceDatabase:
    """
    Centralized database for all email service providers.
    
    Each service has:
    - domains: Primary domains for the service
    - infrastructure: Infrastructure domains used for sending
    - name: Human-readable name
    - type: Service type (marketing_esp, transactional_esp, hosted, free)
    - features: Additional metadata
    """
    
    # ========================================================================
    # MARKETING ESPs (Email Service Providers)
    # ========================================================================
    
    MARKETING_ESP = {
        'mailchimp': {
            'domains': ['mailchimp.com'],
            'infrastructure': ['mailchimp.com', 'mcsv.net', 'list-manage.com'],
            'name': 'Mailchimp',
            'type': 'marketing_esp'
        },
        'activecampaign': {
            'domains': ['activecampaign.com', 'activehosted.com'],
            'infrastructure': [
                'activecampaign.com', 'activehosted.com',
                'acemsa1.com', 'acemsa4.com', 'acemsb4.com',
                'acemsb1.com', 'acemsb2.com', 'acemsb3.com',
                'acemlnc.com', 'acemlna.com'
            ],
            'name': 'ActiveCampaign',
            'type': 'marketing_esp'
        },
        'constantcontact': {
            'domains': ['constantcontact.com'],
            'infrastructure': ['constantcontact.com', 'ctctcdn.com'],
            'name': 'Constant Contact',
            'type': 'marketing_esp'
        },
        'sendinblue': {
            'domains': ['sendinblue.com', 'brevo.com'],
            'infrastructure': ['sendinblue.com', 'sibautomation.com'],
            'name': 'Brevo (Sendinblue)',
            'type': 'marketing_esp'
        },
        'campaignmonitor': {
            'domains': ['campaignmonitor.com'],
            'infrastructure': ['campaignmonitor.com', 'createsend.com'],
            'name': 'Campaign Monitor',
            'type': 'marketing_esp'
        },
    }
    
    # ========================================================================
    # TRANSACTIONAL ESPs
    # ========================================================================
    
    TRANSACTIONAL_ESP = {
        'sendgrid': {
            'domains': ['sendgrid.net', 'sendgrid.com'],
            'infrastructure': ['sendgrid.net', 'sendgrid.com'],
            'name': 'SendGrid',
            'type': 'transactional_esp'
        },
        'mailgun': {
            'domains': ['mailgun.org', 'mailgun.net'],
            'infrastructure': ['mailgun.org', 'mailgun.net'],
            'name': 'Mailgun',
            'type': 'transactional_esp'
        },
        'amazonses': {
            'domains': ['amazonses.com'],
            'infrastructure': ['amazonses.com', 'amazonaws.com'],
            'name': 'Amazon SES',
            'type': 'transactional_esp'
        },
        'postmark': {
            'domains': ['postmarkapp.com'],
            'infrastructure': ['postmarkapp.com', 'pstmrk.it'],
            'name': 'Postmark',
            'type': 'transactional_esp'
        },
        'sparkpost': {
            'domains': ['sparkpost.com'],
            'infrastructure': ['sparkpost.com', 'spmailtechnol.com'],
            'name': 'SparkPost',
            'type': 'transactional_esp'
        },
    }
    
    # ========================================================================
    # JOB BOARD ESPs (Specialized)
    # ========================================================================
    
    JOB_BOARD_ESP = {
        'jobs2web': {
            'domains': ['jobs2web.com'],
            'infrastructure': [
                'jobs2web.com',
                'cloudmail.ondemand.com',
                'ondemand.com',  # Base domain
                'dc052.sf.priv',
                'pc52j2wmail01'
            ],
            'name': 'Jobs2Web',
            'type': 'job_board_esp'
        },
    }
    
    # ========================================================================
    # HOSTED EMAIL PROVIDERS (Business & Free)
    # ========================================================================
    
    HOSTED_EMAIL = {
        'google_workspace': {
            'domains': ['gmail.com', 'google.com', 'googlemail.com'],
            'infrastructure': ['google.com', 'googlemail.com', 'gmail.com'],
            'name': 'Google Workspace / Gmail',
            'type': 'hosted',
            'free_tier': True
        },
        'microsoft_365': {
            'domains': ['outlook.com', 'hotmail.com', 'live.com', 'office365.com'],
            'infrastructure': [
                'outlook.com', 'hotmail.com', 'live.com',
                'office365.com', 'protection.outlook.com',
                'prod.outlook.com', 'microsoft.com'
            ],
            'name': 'Microsoft 365 / Outlook',
            'type': 'hosted',
            'free_tier': True
        },
        'yahoo': {
            'domains': ['yahoo.com', 'ymail.com'],
            'infrastructure': ['yahoo.com', 'yahoodns.net'],
            'name': 'Yahoo Mail',
            'type': 'hosted',
            'free_tier': True
        },
        'protonmail': {
            'domains': ['protonmail.com', 'protonmail.ch', 'proton.me'],
            'infrastructure': ['protonmail.com', 'protonmail.ch', 'proton.me'],
            'name': 'ProtonMail',
            'type': 'hosted',
            'free_tier': True
        },
        'zoho': {
            'domains': ['zoho.com', 'zohomail.com'],
            'infrastructure': ['zoho.com', 'zohomail.com'],
            'name': 'Zoho Mail',
            'type': 'hosted',
            'free_tier': True
        },
        'aol': {
            'domains': ['aol.com'],
            'infrastructure': ['aol.com'],
            'name': 'AOL Mail',
            'type': 'hosted',
            'free_tier': True
        },
        'icloud': {
            'domains': ['icloud.com', 'me.com', 'mac.com'],
            'infrastructure': ['icloud.com', 'me.com', 'mac.com'],
            'name': 'iCloud Mail',
            'type': 'hosted',
            'free_tier': True
        },
        'mail_ru': {
            'domains': ['mail.ru'],
            'infrastructure': ['mail.ru'],
            'name': 'Mail.ru',
            'type': 'hosted',
            'free_tier': True
        },
    }
    
    # ========================================================================
    # DISPOSABLE/TEMPORARY EMAIL PROVIDERS
    # ========================================================================
    
    DISPOSABLE_EMAIL = {
        'guerrillamail': {
            'domains': [
                'guerrillamail.com', 'guerrillamail.net', 'guerrillamail.org',
                'guerrillamail.biz', 'guerrillamail.de'
            ],
            'name': 'Guerrilla Mail',
            'type': 'disposable',
            'risk': 'high'
        },
        '10minutemail': {
            'domains': ['10minutemail.com', '10minutemail.net'],
            'name': '10 Minute Mail',
            'type': 'disposable',
            'risk': 'high'
        },
        'tempmail': {
            'domains': ['tempmail.com', 'temp-mail.org', 'temp-mail.io'],
            'name': 'Temp Mail',
            'type': 'disposable',
            'risk': 'high'
        },
        'mailinator': {
            'domains': ['mailinator.com', 'mailinator.net'],
            'name': 'Mailinator',
            'type': 'disposable',
            'risk': 'high'
        },
        'trashmail': {
            'domains': ['trashmail.com', 'trashmail.net'],
            'name': 'TrashMail',
            'type': 'disposable',
            'risk': 'high'
        },
        'throwaway': {
            'domains': ['throwaway.email', 'throwawaymail.com'],
            'name': 'Throwaway Email',
            'type': 'disposable',
            'risk': 'high'
        },
        'getnada': {
            'domains': ['getnada.com'],
            'name': 'GetNada',
            'type': 'disposable',
            'risk': 'high'
        },
        'maildrop': {
            'domains': ['maildrop.cc'],
            'name': 'MailDrop',
            'type': 'disposable',
            'risk': 'high'
        },
        'sharklasers': {
            'domains': ['sharklasers.com'],
            'name': 'Shark Lasers',
            'type': 'disposable',
            'risk': 'high'
        },
        'dispostable': {
            'domains': ['dispostable.com'],
            'name': 'Dispostable',
            'type': 'disposable',
            'risk': 'high'
        },
        'fakeinbox': {
            'domains': ['fakeinbox.com'],
            'name': 'FakeInbox',
            'type': 'disposable',
            'risk': 'high'
        },
        'yopmail': {
            'domains': ['yopmail.com', 'yopmail.fr', 'yopmail.net'],
            'name': 'YOPmail',
            'type': 'disposable',
            'risk': 'high'
        },
        'mintemail': {
            'domains': ['mintemail.com'],
            'name': 'MintEmail',
            'type': 'disposable',
            'risk': 'high'
        },
        'emailondeck': {
            'domains': ['emailondeck.com'],
            'name': 'Email On Deck',
            'type': 'disposable',
            'risk': 'high'
        },
        'spamgourmet': {
            'domains': ['spamgourmet.com'],
            'name': 'Spam Gourmet',
            'type': 'disposable',
            'risk': 'high'
        },
        'mytrashmail': {
            'domains': ['mytrashmail.com'],
            'name': 'MyTrashMail',
            'type': 'disposable',
            'risk': 'high'
        },
        'jetable': {
            'domains': ['jetable.org'],
            'name': 'Jetable',
            'type': 'disposable',
            'risk': 'high'
        },
    }
    
    # ========================================================================
    # INFRASTRUCTURE SERVICES (CDN, Tracking, Social Media)
    # ========================================================================

    INFRASTRUCTURE_SERVICES = {
        'cloudflare_cdn': {
            'domains': ['cloudflare.com'],
            'infrastructure': [
                'cloudflare.com',
                'cloudflare.net',
                'cloudflaressl.com',
                'cf-ipfs.com'
            ],
            'name': 'Cloudflare CDN',
            'type': 'cdn',
            'legitimate_in_emails': True
        },
        
        'aws_cdn': {
            'domains': ['amazonaws.com'],
            'infrastructure': [
                'cloudfront.net',
                'amazonaws.com',
                's3.amazonaws.com',
                'awsstatic.com'
            ],
            'name': 'Amazon CloudFront',
            'type': 'cdn',
            'legitimate_in_emails': True
        },
        
        'akamai_cdn': {
            'domains': ['akamai.com'],
            'infrastructure': [
                'akamai.net',
                'akamaitechnologies.com',
                'akamaihd.net'
            ],
            'name': 'Akamai CDN',
            'type': 'cdn',
            'legitimate_in_emails': True
        },
        
        'fastly_cdn': {
            'domains': ['fastly.com'],
            'infrastructure': [
                'fastly.net',
                'fastlylb.net'
            ],
            'name': 'Fastly CDN',
            'type': 'cdn',
            'legitimate_in_emails': True
        },
        
        'google_infrastructure': {
            'domains': ['google.com'],
            'infrastructure': [
                'googleusercontent.com',
                'googleapis.com',
                'gstatic.com',
                'ggpht.com'
            ],
            'name': 'Google Infrastructure',
            'type': 'infrastructure',
            'legitimate_in_emails': True
        },
        
        'google_analytics': {
            'domains': ['google.com'],
            'infrastructure': [
                'google-analytics.com',
                'googletagmanager.com',
                'doubleclick.net',
                'googleadservices.com'
            ],
            'name': 'Google Analytics/Tracking',
            'type': 'tracking',
            'legitimate_in_emails': True
        },
        
        'facebook_cdn': {
            'domains': ['facebook.com'],
            'infrastructure': [
                'fbcdn.net',
                'facebook.net',
                'fbsbx.com'
            ],
            'name': 'Facebook CDN',
            'type': 'cdn',
            'legitimate_in_emails': True
        },
        
        'twitter_cdn': {
            'domains': ['twitter.com', 'x.com'],
            'infrastructure': [
                'twimg.com',
                't.co'  # Also a URL shortener
            ],
            'name': 'Twitter/X CDN',
            'type': 'cdn',
            'legitimate_in_emails': True
        },
        
        'youtube_cdn': {
            'domains': ['youtube.com'],
            'infrastructure': [
                'ytimg.com',
                'googlevideo.com',
                'youtube-nocookie.com'
            ],
            'name': 'YouTube CDN',
            'type': 'cdn',
            'legitimate_in_emails': True
        },
    }

    # ========================================================================
    # URL SHORTENERS
    # ========================================================================

    URL_SHORTENERS = {
        'bitly': {
            'domains': ['bit.ly', 'bitly.com'],
            'infrastructure': ['bit.ly', 'j.mp'],
            'name': 'Bitly',
            'type': 'url_shortener',
            'legitimate_in_emails': True,
            'risk': 'medium'  # Can be used maliciously
        },
        
        'tinyurl': {
            'domains': ['tinyurl.com'],
            'infrastructure': ['tinyurl.com'],
            'name': 'TinyURL',
            'type': 'url_shortener',
            'legitimate_in_emails': True,
            'risk': 'medium'
        },
        
        'google_shortener': {
            'domains': ['goo.gl', 'g.co'],
            'infrastructure': ['goo.gl', 'g.co'],
            'name': 'Google URL Shortener',
            'type': 'url_shortener',
            'legitimate_in_emails': True,
            'risk': 'low'  # Google-operated
        },
        
        'twitter_shortener': {
            'domains': ['t.co'],
            'infrastructure': ['t.co'],
            'name': 'Twitter URL Shortener',
            'type': 'url_shortener',
            'legitimate_in_emails': True,
            'risk': 'low'  # Twitter-operated
        },
        
        'owly': {
            'domains': ['ow.ly'],
            'infrastructure': ['ow.ly'],
            'name': 'Ow.ly (Hootsuite)',
            'type': 'url_shortener',
            'legitimate_in_emails': True,
            'risk': 'low'
        },
        
        'buffer': {
            'domains': ['buff.ly'],
            'infrastructure': ['buff.ly'],
            'name': 'Buff.ly (Buffer)',
            'type': 'url_shortener',
            'legitimate_in_emails': True,
            'risk': 'low'
        },
    }

    # ========================================================================
    # UTILITY METHODS
    # ========================================================================
    
    @classmethod
    def get_all_services(cls) -> Dict:
        """Get all services combined."""
        return {
            **cls.MARKETING_ESP,
            **cls.TRANSACTIONAL_ESP,
            **cls.JOB_BOARD_ESP,
            **cls.HOSTED_EMAIL
        }
    
    @classmethod
    def is_esp_domain(cls, domain: str) -> bool:
        """
        Check if domain is a known ESP primary domain.
        
        Args:
            domain: Domain to check (e.g., 'mailchimp.com')
            
        Returns:
            True if domain is ESP primary domain
        """
        domain_lower = domain.lower()
        for service_data in cls.get_all_services().values():
            if domain_lower in [d.lower() for d in service_data['domains']]:
                return True
        return False
    
    @classmethod
    def is_esp_infrastructure(cls, domain: str) -> bool:
        """
        Check if domain is ESP infrastructure (sending servers).
        
        Args:
            domain: Domain to check (e.g., 'mcsv.net')
            
        Returns:
            True if domain is ESP infrastructure
        """
        domain_lower = domain.lower()
        for service_data in cls.get_all_services().values():
            if domain_lower in [d.lower() for d in service_data['infrastructure']]:
                return True
        return False
    
    @classmethod
    def get_esp_name(cls, domain: str) -> Optional[str]:
        """
        Get ESP name for a domain.
        
        Args:
            domain: Domain to check
            
        Returns:
            ESP name if found, None otherwise
        """
        domain_lower = domain.lower()
        for service_data in cls.get_all_services().values():
            all_domains = service_data['domains'] + service_data['infrastructure']
            if domain_lower in [d.lower() for d in all_domains]:
                return service_data['name']
        return None
    
    @classmethod
    def is_free_email(cls, domain: str) -> bool:
        """
        Check if domain is free email provider.
        
        Args:
            domain: Domain to check
            
        Returns:
            True if domain is free email provider
        """
        domain_lower = domain.lower()
        for service_data in cls.HOSTED_EMAIL.values():
            if service_data.get('free_tier'):
                if domain_lower in [d.lower() for d in service_data['domains']]:
                    return True
        return False
    
    @classmethod
    def get_service_type(cls, domain: str) -> Optional[str]:
        """
        Get service type for a domain.
        
        Args:
            domain: Domain to check
            
        Returns:
            Service type (marketing_esp, transactional_esp, hosted) or None
        """
        domain_lower = domain.lower()
        for service_data in cls.get_all_services().values():
            all_domains = service_data['domains'] + service_data['infrastructure']
            if domain_lower in [d.lower() for d in all_domains]:
                return service_data['type']
        return None
    
    @classmethod
    def get_all_esp_domains(cls) -> Set[str]:
        """Get all ESP domains (for backward compatibility)."""
        domains = set()
        for service_data in cls.get_all_services().values():
            domains.update(service_data['domains'])
            domains.update(service_data['infrastructure'])
        return domains
    
    @classmethod
    def get_all_free_email_domains(cls) -> Set[str]:
        """Get all free email domains (for backward compatibility)."""
        domains = set()
        for service_data in cls.HOSTED_EMAIL.values():
            if service_data.get('free_tier'):
                domains.update(service_data['domains'])
        return domains
    
    @classmethod
    def get_all_disposable_domains(cls) -> Set[str]:
        """Get all disposable/temporary email domains."""
        domains = set()
        for service_data in cls.DISPOSABLE_EMAIL.values():
            domains.update(service_data['domains'])
        return domains
    
    @classmethod
    def is_disposable_email(cls, domain: str) -> bool:
        """Check if domain is a disposable/temporary email provider."""
        for service_data in cls.DISPOSABLE_EMAIL.values():
            if domain in service_data['domains']:
                return True
        return False

    @classmethod
    def is_infrastructure_domain(cls, domain: str) -> bool:
        """
        Check if domain is legitimate infrastructure (CDN/tracking).
        
        Args:
            domain: Domain to check
            
        Returns:
            True if domain is legitimate infrastructure
        """
        domain_lower = domain.lower()
        
        # Check infrastructure services
        for service_data in cls.INFRASTRUCTURE_SERVICES.values():
            if domain_lower in [d.lower() for d in service_data['infrastructure']]:
                return True
        
        return False


    @classmethod
    def is_url_shortener(cls, domain: str) -> bool:
        """
        Check if domain is a URL shortener.
        
        Args:
            domain: Domain to check
            
        Returns:
            True if domain is URL shortener
        """
        domain_lower = domain.lower()
        
        for shortener_data in cls.URL_SHORTENERS.values():
            if domain_lower in [d.lower() for d in shortener_data['infrastructure']]:
                return True
        
        return False


    @classmethod
    def get_service_info(cls, domain: str) -> Optional[Dict]:
        """
        Get service information for a domain.
        
        Args:
            domain: Domain to look up
            
        Returns:
            Service info dict or None
        """
        domain_lower = domain.lower()
        
        # Check all service types
        all_services = {
            **cls.MARKETING_ESP,
            **cls.TRANSACTIONAL_ESP,
            **cls.HOSTED_EMAIL,
            **cls.FREE_EMAIL,
            **cls.DISPOSABLE_EMAIL,
            **cls.INFRASTRUCTURE_SERVICES,
            **cls.URL_SHORTENERS
        }
        
        for service_id, service_data in all_services.items():
            all_domains = service_data.get('domains', []) + service_data.get('infrastructure', [])
            if domain_lower in [d.lower() for d in all_domains]:
                return {
                    'service_id': service_id,
                    'name': service_data.get('name'),
                    'type': service_data.get('type'),
                    'legitimate_in_emails': service_data.get('legitimate_in_emails', True)
                }
        
        return None


# Convenience functions for easy import
def is_esp(domain: str) -> bool:
    """Check if domain is ESP."""
    return EmailServiceDatabase.is_esp_domain(domain) or \
           EmailServiceDatabase.is_esp_infrastructure(domain)

def is_free_email(domain: str) -> bool:
    """Check if domain is free email."""
    return EmailServiceDatabase.is_free_email(domain)

def is_disposable_email(domain: str) -> bool:
    """Check if domain is disposable/temporary email."""
    return EmailServiceDatabase.is_disposable_email(domain)

def get_service_name(domain: str) -> Optional[str]:
    """Get service name for domain."""
    return EmailServiceDatabase.get_esp_name(domain)
