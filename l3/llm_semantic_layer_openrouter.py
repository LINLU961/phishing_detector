"""
LLM Semantic Layer — Social Engineering Detection (llama.cpp / Metal)
=====================================================================
Fastest local inference version using llama.cpp with Apple Metal GPU.
Uses GGUF quantized models — no transformers library needed for inference.

Expected speed on M4 Mac:  ~1-3s per email  (vs ~20s for transformers/MPS)
Full evaluation (893 emails): ~15-45 minutes

Detects phishing emails that structural/semantic ML features cannot catch:
plain-text social engineering with no brand impersonation, no URL deception,
and no obfuscation (the "zero-feature" phishing gap).

The LLM analyses email text for 11 social manipulation signals:
  1.  URGENCY_ACTION         — time pressure to act without thinking
  2.  AUTHORITY_CLAIM        — impersonates CEO, IT, bank, government
  3.  UNUSUAL_REQUEST        — gift cards, wire transfer, credentials
  4.  SECRECY_REQUEST        — asks recipient not to tell anyone
  5.  IMPLAUSIBLE_PRETEXT    — scenario too convenient or elaborate
  6.  ISOLATION              — bypasses normal channels or contacts
  7.  REWARD_OR_THREAT       — implausible reward or negative consequence
  8.  TOO_GOOD_TO_BE_TRUE    — lottery, inheritance, windfall, easy money
  9.  OFFICIAL_NO_IDENTITY   — official framing without named organisation
  10. CONTEXTLESS_FAMILIARITY — assumes prior contact that does not exist
  11. NORMALISED_ABNORMAL    — sensitive request made to sound routine

Usage:
    # Setup check (verify llama-cpp-python installed and model present):
    python3 llm_semantic_layer_llamacpp.py --mode setup_check

    # Single email test:
    python3 llm_semantic_layer_llamacpp.py \\
        --eml_file    ./corpus/nazario/phishing/20051114-259.eml \\
        --model_path  ./models/qwen2.5-1.5b-instruct-q4_k_m.gguf \\
        --output_dir  ./pipeline_output/llm_layer_llamacpp \\
        --mode        single

    # Evaluate on zero-feature corpus populations:
    python3 llm_semantic_layer_llamacpp.py \\
        --feature_matrix ./pipeline_output/layer3/feature_matrix.parquet \\
        --corpus_root    ./corpus \\
        --model_path     ./models/qwen2.5-1.5b-instruct-q4_k_m.gguf \\
        --output_dir     ./pipeline_output/llm_layer_llamacpp \\
        --mode           evaluate

# =============================================================================
#  SETUP GUIDE
# =============================================================================
#
#  STEP 1 — Install llama-cpp-python with Metal support
#  -----------------------------------------------------
#  CMAKE_ARGS="-DGGML_METAL=on" pip install llama-cpp-python --force-reinstall --no-cache-dir
#
#  This compiles llama.cpp from source with Apple Metal GPU support.
#  Requires: Xcode Command Line Tools
#    xcode-select --install
#  Takes ~3-5 minutes to compile.
#
#
#  STEP 2 — Create models directory and download GGUF model
#  ---------------------------------------------------------
#  mkdir -p ./models
#
#  Download Qwen2.5-1.5B-Instruct Q4_K_M (~1.0 GB):
#
#  Option A — using huggingface_hub Python (recommended):
#    python3 << 'EOF'
#    from huggingface_hub import hf_hub_download
#    hf_hub_download(
#        repo_id="Qwen/Qwen2.5-1.5B-Instruct-GGUF",
#        filename="qwen2.5-1.5b-instruct-q4_k_m.gguf",
#        local_dir="./models",
#        token="hf_xxxxxxxx",   # optional but faster
#    )
#    print("Done")
#    EOF
#
#  Option B — direct curl download:
#    curl -L -o ./models/qwen2.5-1.5b-instruct-q4_k_m.gguf \
#      "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"
#
#
#  STEP 3 — Verify setup
#  ---------------------
#  python3 llm_semantic_layer_llamacpp.py --mode setup_check
#
#
#  STEP 4 — Test on a single email
#  --------------------------------
#  python3 llm_semantic_layer_llamacpp.py \\
#      --eml_file   ./corpus/nazario/phishing/20051114-259.eml \\
#      --model_path ./models/qwen2.5-1.5b-instruct-q4_k_m.gguf \\
#      --output_dir ./pipeline_output/llm_layer_llamacpp \\
#      --mode       single
#
#  Expected output:
#    Model loaded in ~3s
#    Inference: ~1-3s
#    Decision: PHISHING
#
#
#  STEP 5 — Full evaluation
#  ------------------------
#  python3 llm_semantic_layer_llamacpp.py \\
#      --feature_matrix ./pipeline_output/layer3/feature_matrix.parquet \\
#      --corpus_root    ./corpus \\
#      --model_path     ./models/qwen2.5-1.5b-instruct-q4_k_m.gguf \\
#      --output_dir     ./pipeline_output/llm_layer_llamacpp \\
#      --mode           evaluate
#
#  Estimated time: 893 emails × ~2s = ~30 minutes
#
# =============================================================================
"""

import argparse, email, json, os, re, sys, time, warnings
from pathlib import Path
from typing import Optional
import pandas as pd
import numpy as np

warnings.filterwarnings('ignore')

# ── Arguments ─────────────────────────────────────────────────────────────────
parser = argparse.ArgumentParser()
parser.add_argument('--feature_matrix',  default=None)
parser.add_argument('--model_scores',    default=None)
parser.add_argument('--corpus_root',     default='./corpus')
parser.add_argument('--eml_file',        default=None)
parser.add_argument('--model_name',      default='qwen/qwen2.5-7b-instruct',
                    help='OpenRouter model name e.g. qwen/qwen2.5-7b-instruct, '
                         'anthropic/claude-sonnet-4-5, mistralai/mistral-7b-instruct')
parser.add_argument('--output_dir',      default='./pipeline_output/llm_layer_openrouter')
parser.add_argument('--api_key',         default=None,
                    help='OpenRouter API key. If not set, reads from OPENROUTER_API_KEY env var.')
parser.add_argument('--max_retries',     type=int, default=5,
                    help='Number of retries on API error')
parser.add_argument('--retry_interval',  type=int, default=20,
                    help='Seconds between retries')
parser.add_argument('--mode',            default='evaluate',
                    choices=['evaluate', 'production', 'single', 'setup_check'])
parser.add_argument('--qrn_threshold',   type=float, default=0.50)
parser.add_argument('--max_emails',      type=int,   default=None)
parser.add_argument('--max_body_chars',  type=int,   default=2000)
parser.add_argument('--confidence_threshold', type=float, default=0.65)
parser.add_argument('--setup_check',     action='store_true')
args = parser.parse_args()

OUT = Path(args.output_dir)
OUT.mkdir(parents=True, exist_ok=True)

# ── Setup check ────────────────────────────────────────────────────────────────
def run_setup_check():
    print("\n" + "="*60)
    print("  OPENROUTER SETUP CHECK")
    print("="*60)

    # Check openai package
    try:
        import openai
        print(f"  openai:           ✓  ({openai.__version__})")
    except ImportError:
        print("  openai:           ✗  NOT INSTALLED")
        print("  Run: pip install openai")

    # Check API key
    api_key = args.api_key or os.environ.get('OPENROUTER_API_KEY')
    if api_key:
        print(f"  API key:          ✓  (set)")
    else:
        print(f"  API key:          ✗  NOT SET")
        print("  Set with: export OPENROUTER_API_KEY='your-key'")
        print("  Or pass:  --api_key sk-or-xxxx")

    print(f"  Model:            {args.model_name}")
    print(f"  Endpoint:         https://openrouter.ai/api/v1")
    print("="*60 + "\n")

if args.mode == 'setup_check' or args.setup_check:
    run_setup_check()
    sys.exit(0)

# ── OpenRouter client ─────────────────────────────────────────────────────────
_client = None

def get_client():
    global _client
    if _client is not None:
        return _client
    try:
        from openai import OpenAI
    except ImportError:
        print("ERROR: openai not installed. Run: pip install openai")
        sys.exit(1)

    api_key = args.api_key or os.environ.get('OPENROUTER_API_KEY')
    if not api_key:
        print("ERROR: OpenRouter API key not set.")
        print("  Set with: export OPENROUTER_API_KEY='your-key'")
        print("  Or pass:  --api_key sk-or-xxxx")
        sys.exit(1)

    _client = OpenAI(
        api_key=api_key,
        base_url="https://openrouter.ai/api/v1",
    )
    print(f"OpenRouter client ready — model: {args.model_name}")
    return _client

# ── Prompts (identical to transformers version) ────────────────────────────────
SYSTEM_PROMPT = """You are a Forensic Email Security Analyst operating under a ZERO-TRUST policy.

Your mission is to detect INTENT-INFRASTRUCTURE INCONGRUENCE: does the business purpose claimed in the email body align with the technical reality in the metadata? A professional tone is a tactic, not evidence of legitimacy.

You will receive a METADATA block (sender, auth, links) followed by the EMAIL BODY. Your analysis must cross-reference both.

-------------------------------------------------------
FORENSIC SIGNALS (metadata-driven — evidence MUST cite METADATA fields)
-------------------------------------------------------

1. BRAND_INFRASTRUCTURE_MISMATCH
   The body claims to represent a brand, service, or internal department (IT, Payroll, Security, any commercial entity), but the sender domain or Reply-To is unrelated to that claimed identity.
   Evidence must cite: the claimed identity from body + the actual sender domain from metadata.

2. CTA_DESTINATION_MISALIGNMENT
   The call-to-action link or attachment leads to a destination logically inconsistent with the sender's claimed identity or the email's stated purpose.
   Flag if: link destination is a URL shortener, generic file host, or domain unrelated to the claimed sender.

3. CHANNEL_ANOMALY
   High-stakes notifications (security alerts, quarantine summaries, legal notices, payment requests) delivered via external marketing ESPs (SendGrid, Mailchimp, Constant Contact) or a relay domain unrelated to the claimed organisation.

4. IDENTITY_MASKING
   The display name or From address claims one identity, but the Reply-To, Return-Path, or actual sending domain is different and unrelated. DMARC=fail is strong evidence — it means the authenticated domain does not align with the From domain.

-------------------------------------------------------
SEMANTIC SIGNALS (body-driven — evidence MUST quote EMAIL BODY text)
-------------------------------------------------------

5. URGENCY_ACTION: Explicit or implicit time pressure ("action required", "within 24 hours", deadline language) that pressures the recipient to act without reflection.

6. AUTHORITY_CLAIM: Invokes a position of institutional power (CEO, IT Administrator, Bank Security, Government, Legal) to compel compliance.

7. UNUSUAL_REQUEST: Requests for credentials, wire transfers, sensitive file access, executable files, or any action outside normal business workflow.

8. SECRECY_REQUEST: Instructions to bypass standard approval channels, avoid involving colleagues, or keep the communication private.

9. IMPLAUSIBLE_PRETEXT: The stated reason for contact is suspiciously convenient, over-specific, or assumes a prior relationship that was never established.

10. ISOLATION: Directs the recipient to a non-standard contact method (personal email, direct callback number) that bypasses organisational channels.

11. REWARD_OR_THREAT: Threatens negative consequences for inaction or promises rewards for compliance.

12. TOO_GOOD_TO_BE_TRUE: Unsolicited financial gains, prizes, or business opportunities with no plausible prior relationship.

13. NORMALISED_ABNORMAL: Frames a high-risk action (downloading an executable, clicking a link to provide credentials, approving an unexpected payment) as a routine, expected task requiring no verification.

14. OFFICIAL_GENERIC_IDENTITY: Uses official system-notification language (account alerts, security notices, policy updates) but provides no specific organisational identity, contact name, or verifiable branding.

-------------------------------------------------------
INSTRUCTIONS
-------------------------------------------------------
- For signals 1–4: evidence MUST reference specific fields from the METADATA block.
- For signals 5–14: evidence MUST quote or paraphrase specific language from the EMAIL BODY.
- Do not use metadata as evidence for body signals, or body text as evidence for metadata signals.
- Passing SPF/DKIM is NOT evidence of legitimacy — sophisticated attackers routinely pass these via ESPs.
- DMARC=fail IS strong evidence of spoofing — the From domain was not authorised to send the email.
- DMARC=none means the domain has no DMARC policy — absence of protection, not confirmation of legitimacy.
- DMARC=unknown means the email predates DMARC infrastructure — treat as no policy.
- A professional tone is NOT evidence of legitimacy.

IMPORTANT: confidence must be:
  0.0 = definitely legitimate
  0.5 = genuinely uncertain
  1.0 = definitely phishing

Respond ONLY in valid JSON. No text before or after. Use exactly this format:
{
  "signals": {
    "BRAND_INFRASTRUCTURE_MISMATCH":  {"present": true/false, "evidence": "specific proof or null"},
    "CTA_DESTINATION_MISALIGNMENT":   {"present": true/false, "evidence": "specific proof or null"},
    "CHANNEL_ANOMALY":                {"present": true/false, "evidence": "specific proof or null"},
    "IDENTITY_MASKING":               {"present": true/false, "evidence": "specific proof or null"},
    "URGENCY_ACTION":                 {"present": true/false, "evidence": "specific proof or null"},
    "AUTHORITY_CLAIM":                {"present": true/false, "evidence": "specific proof or null"},
    "UNUSUAL_REQUEST":                {"present": true/false, "evidence": "specific proof or null"},
    "SECRECY_REQUEST":                {"present": true/false, "evidence": "specific proof or null"},
    "IMPLAUSIBLE_PRETEXT":            {"present": true/false, "evidence": "specific proof or null"},
    "ISOLATION":                      {"present": true/false, "evidence": "specific proof or null"},
    "REWARD_OR_THREAT":               {"present": true/false, "evidence": "specific proof or null"},
    "TOO_GOOD_TO_BE_TRUE":            {"present": true/false, "evidence": "specific proof or null"},
    "NORMALISED_ABNORMAL":            {"present": true/false, "evidence": "specific proof or null"},
    "OFFICIAL_GENERIC_IDENTITY":      {"present": true/false, "evidence": "specific proof or null"}
  },
  "signals_present": ["SIGNAL_NAME", ...],
  "confidence": 0.0,
  "verdict": "One sentence identifying the primary forensic mismatch or confirming legitimacy."
}"""

FALLBACK_SYSTEM_PROMPT = """You are an email security analyst. Is this email a phishing or social engineering attempt?

Respond with ONLY valid JSON in this exact format, nothing else:
{"confidence": 0.0, "verdict": "one sentence", "signals_present": []}

confidence must be between 0.0 (definitely legitimate) and 1.0 (definitely phishing)."""

ALL_SIGNALS = [
    'BRAND_INFRASTRUCTURE_MISMATCH', 'CTA_DESTINATION_MISALIGNMENT',
    'CHANNEL_ANOMALY', 'IDENTITY_MASKING',
    'URGENCY_ACTION', 'AUTHORITY_CLAIM', 'UNUSUAL_REQUEST', 'SECRECY_REQUEST',
    'IMPLAUSIBLE_PRETEXT', 'ISOLATION', 'REWARD_OR_THREAT', 'TOO_GOOD_TO_BE_TRUE',
    'NORMALISED_ABNORMAL', 'OFFICIAL_GENERIC_IDENTITY',
]

def build_user_prompt(content: dict) -> str:
    parts = []

    # ── METADATA block (for forensic signals 1-4) ────────────────────
    parts.append("=== METADATA (use for forensic signals 1-4) ===")
    subject = content.get('subject', '')
    if subject:
        parts.append(f"Subject: {subject}")

    # Sender identity
    display = content.get('display_name', '')
    addr    = content.get('sender_addr', '')
    if display and addr:
        parts.append(f"From: {display} <{addr}>")
    elif addr:
        parts.append(f"From: {addr}")

    # Reply-To (key for IDENTITY_MASKING)
    reply_to = content.get('reply_to', '')
    if reply_to:
        parts.append(f"Reply-To: {reply_to}")

    # Authentication — SPF / DKIM / DMARC
    spf   = content.get('spf_result',   'unknown')
    dkim  = content.get('dkim_result',  'unknown')
    dmarc = content.get('dmarc_result', 'unknown')
    delivery = content.get('delivery_method', '')

    # Graceful handling: annotate unknown DMARC for older emails
    if dmarc == 'unknown':
        dmarc_str = 'unknown (pre-policy era or header absent)'
    else:
        dmarc_str = dmarc

    auth_line = f"Authentication: SPF={spf}, DKIM={dkim}, DMARC={dmarc_str}"
    if delivery:
        auth_line += f", Delivery={delivery}"
    parts.append(auth_line)

    # CTA links with anchor text
    links = content.get('links', [])
    if links:
        parts.append(f"Links found ({len(links)} total):")
        for i, lnk in enumerate(links[:10], 1):
            text = lnk.get('text', '').strip() or '[no anchor text]'
            url  = lnk.get('url', '')
            risk = lnk.get('risk', '')
            line = f"  [{i}] Text: \"{text}\"  →  URL: {url}"
            if risk:
                line += f"  ({risk})"
            parts.append(line)
    else:
        parts.append("Links found: none detected")

    parts.append("")

    # ── EMAIL BODY block (for semantic signals 5-14) ──────────────────
    parts.append("=== EMAIL BODY (use for semantic signals 5-14) ===")
    body = content.get('body', '') or ''
    parts.append(body if body.strip() else '[No readable body text]')

    return '\n'.join(parts)

# ── Inference ──────────────────────────────────────────────────────────────────
def _parse_json_response(text: str) -> Optional[dict]:
    text = text.strip()

    # Priority 1: extract content AFTER </thinking> tag (Claude CoT style)
    thinking_match = re.search(r'</thinking>\s*(.+)', text,
                               re.DOTALL | re.IGNORECASE)
    if thinking_match:
        text = thinking_match.group(1).strip()

    # Priority 2: extract from <json> tags
    xml_match = re.search(r'<json>\s*(.+?)\s*</json>', text,
                          re.DOTALL | re.IGNORECASE)
    if xml_match:
        try:
            return json.loads(xml_match.group(1).strip())
        except json.JSONDecodeError:
            pass

    # Priority 3: direct JSON parse
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # Priority 4: strip markdown fences
    cleaned = re.sub(r'^```(?:json)?\s*', '', text)
    cleaned = re.sub(r'\s*```\s*$', '', cleaned).strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        pass

    # Priority 5: find JSON block between first { and last }
    start = text.find('{')
    end   = text.rfind('}')
    if start != -1 and end != -1 and end > start:
        try:
            return json.loads(text[start:end+1])
        except json.JSONDecodeError:
            pass
    return None

def _fallback_extract(text: str) -> dict:
    # Extract only from JSON-pattern context, not prose text.
    # Use neutral confidence (0.50) when confidence cannot be found
    # so fallback emails sit near the decision boundary rather than
    # being auto-classified as legitimate (0.20) or phishing (0.75+).

    conf_match    = re.search(r'"confidence"\s*:\s*([0-9.]+)', text)
    verdict_match = re.search(r'"verdict"\s*:\s*"([^"]+)"', text)

    # Only extract signals from signals_present JSON array, not prose
    signals_found = []
    sp_match = re.search(r'"signals_present"\s*:\s*\[([^\]]*)\]', text)
    if sp_match:
        for sig in ALL_SIGNALS:
            if f'"{sig}"' in sp_match.group(1) or f"'{sig}'" in sp_match.group(1):
                signals_found.append(sig)

    # Use 0.50 (neutral) when confidence not found — avoids auto-passing
    confidence = float(conf_match.group(1)) if conf_match else 0.50
    verdict    = (verdict_match.group(1) if verdict_match
                  else "Fallback: could not fully parse JSON response")

    return {
        'signals':         {s: {'present': s in signals_found, 'evidence': None}
                            for s in ALL_SIGNALS},
        'signals_present': signals_found,
        'confidence':      confidence,
        'verdict':         verdict,
        'parse_fallback':  True,
    }

def call_llm(user_content: str) -> dict:
    """
    Call OpenRouter API with retry logic.
    Attempt 1: full 11-signal structured prompt
    Attempt 2: simplified binary prompt (if JSON parse fails)
    Attempt 3: regex fallback from raw text
    """
    from openai import RateLimitError, APIError, OpenAIError

    client = get_client()

    messages_full = [
        {'role': 'system', 'content': SYSTEM_PROMPT},
        {'role': 'user',   'content': user_content},
    ]

    raw = ''

    # Attempt 1: full structured prompt with retries
    for attempt in range(args.max_retries):
        try:
            response = client.chat.completions.create(
                model=args.model_name,
                messages=messages_full,
                max_tokens=1500,
                temperature=0.0,
                response_format={"type": "json_object"},
                timeout=90,
            )
            raw = response.choices[0].message.content or ''
            result = _parse_json_response(raw)
            if result and 'confidence' in result:
                result['api_error']      = None
                result['parse_fallback'] = False
                result['raw_response']   = raw
                # Capture token usage from API response
                usage = getattr(response, 'usage', None)
                result['prompt_tokens']     = getattr(usage, 'prompt_tokens',     None) if usage else None
                result['completion_tokens'] = getattr(usage, 'completion_tokens', None) if usage else None
                result['total_tokens']      = getattr(usage, 'total_tokens',      None) if usage else None
                if 'signals' in result and not result.get('signals_present'):
                    result['signals_present'] = [
                        s for s, v in result['signals'].items()
                        if isinstance(v, dict) and v.get('present')
                    ]
                return result
            break  # parsed but no confidence — try fallback prompt
        except (RateLimitError, APIError, OpenAIError) as e:
            print(f"  API error (attempt {attempt+1}/{args.max_retries}): {e}")
            if attempt < args.max_retries - 1:
                time.sleep(args.retry_interval)
        except Exception as e:
            err_str = str(e)
            # Timeout — retry rather than break
            if 'timeout' in err_str.lower() or 'timed out' in err_str.lower():
                print(f"  Timeout (attempt {attempt+1}/{args.max_retries}) — retrying...")
                if attempt < args.max_retries - 1:
                    time.sleep(5)
                continue
            print(f"  Unexpected error: {e}")
            break

    # Attempt 2: simplified fallback prompt
    messages_simple = [
        {'role': 'system', 'content': FALLBACK_SYSTEM_PROMPT},
        {'role': 'user',   'content': user_content},
    ]
    try:
        response2 = client.chat.completions.create(
            model=args.model_name,
            messages=messages_simple,
            max_tokens=150,
            temperature=0.0,
            response_format={"type": "json_object"},
            timeout=30,
        )
        raw2 = response2.choices[0].message.content or ''
        result = _parse_json_response(raw2)
        if result and 'confidence' in result:
            result['api_error']      = None
            result['parse_fallback'] = True
            result.setdefault('signals', {})
            result.setdefault('signals_present', [])
            # Capture token usage from fallback response
            usage2 = getattr(response2, 'usage', None)
            result['prompt_tokens']     = getattr(usage2, 'prompt_tokens',     None) if usage2 else None
            result['completion_tokens'] = getattr(usage2, 'completion_tokens', None) if usage2 else None
            result['total_tokens']      = getattr(usage2, 'total_tokens',      None) if usage2 else None
            return result
    except Exception as e2:
        pass

    # Attempt 3: regex fallback
    try:
        return {**_fallback_extract(raw), 'api_error': None}
    except Exception as e3:
        return {'api_error': f'All attempts failed: {e3}',
                'confidence': None, 'signals_present': [], 'signals': {}}

# ── Email extraction (identical to transformers version) ───────────────────────
def extract_email_content(eml_path: str) -> dict:
    try:
        with open(eml_path, 'rb') as f:
            msg = email.message_from_binary_file(f)
    except Exception as e:
        return {'error': str(e)}

    subject  = str(msg.get('Subject', '') or '').strip()
    from_raw = str(msg.get('From',    '') or '').strip()
    date_raw = str(msg.get('Date',    '') or '').strip()

    display_name, sender_addr = '', ''
    m = re.match(r'^"?([^"<]*)"?\s*<?([^>]*)>?$', from_raw)
    if m:
        display_name = m.group(1).strip().strip('"')
        sender_addr  = m.group(2).strip()
    else:
        sender_addr = from_raw

    auth_header  = str(msg.get('Authentication-Results', '') or '').lower()
    received_spf = str(msg.get('Received-SPF', '') or '').lower()
    reply_to_raw = str(msg.get('Reply-To', '') or '').strip()

    # SPF result
    if 'spf=pass' in auth_header or 'pass' in received_spf:
        spf_result = 'pass'
    elif 'spf=softfail' in auth_header or 'softfail' in received_spf:
        spf_result = 'softfail'
    elif 'spf=fail' in auth_header or ('fail' in received_spf and 'softfail' not in received_spf):
        spf_result = 'fail'
    elif 'spf=neutral' in auth_header:
        spf_result = 'neutral'
    else:
        spf_result = 'unknown'

    # DKIM result
    if 'dkim=pass' in auth_header:
        dkim_result = 'pass'
    elif 'dkim=fail' in auth_header:
        dkim_result = 'fail'
    else:
        dkim_result = 'unknown'

    # DMARC result — graceful for pre-DMARC era emails
    if 'dmarc=pass' in auth_header:
        dmarc_result = 'pass'
    elif 'dmarc=fail' in auth_header:
        dmarc_result = 'fail'
    elif 'dmarc=none' in auth_header:
        dmarc_result = 'none'
    else:
        dmarc_result = 'unknown'  # pre-DMARC era or header absent

    # Legacy auth_note for backward compat
    dkim_pass = (dkim_result == 'pass')
    spf_pass  = (spf_result  == 'pass')
    auth_note = ('DKIM and SPF passed' if dkim_pass and spf_pass
                 else 'DKIM passed' if dkim_pass
                 else 'SPF passed'  if spf_pass
                 else 'No authentication passed')

    # Delivery method detection from headers
    received_headers = ' '.join(str(h) for h in msg.get_all('Received', []))
    esp_keywords = {
        'sendgrid': 'ESP:SendGrid', 'mailchimp': 'ESP:Mailchimp',
        'constantcontact': 'ESP:ConstantContact', 'mailgun': 'ESP:Mailgun',
        'amazonses': 'ESP:AmazonSES', 'sparkpost': 'ESP:SparkPost',
    }
    delivery_method = ''
    for kw, label in esp_keywords.items():
        if kw in received_headers.lower():
            delivery_method = label
            break

    CHARSETS = ['utf-8', 'iso-8859-1', 'latin-1', 'windows-1252', 'ascii']

    def decode_payload(part):
        payload = part.get_payload(decode=True)
        if not payload:
            raw = part.get_payload(decode=False)
            return raw if isinstance(raw, str) and raw.strip() else ''
        charset = part.get_content_charset()
        for cs in ([charset] if charset else []) + CHARSETS:
            try:
                return payload.decode(cs, errors='strict')
            except (UnicodeDecodeError, LookupError):
                continue
        return payload.decode('utf-8', errors='ignore')

    def strip_html(html):
        text = re.sub(r'<style[^>]*>.*?</style>', ' ', html,
                      flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<script[^>]*>.*?</script>', ' ', text,
                      flags=re.DOTALL | re.IGNORECASE)
        text = re.sub(r'<[^>]+>', ' ', text)
        for ent, rep in [('&nbsp;',' '),('&amp;','&'),('&lt;','<'),
                         ('&gt;','>'),('&#39;',"'"),('&quot;','"')]:
            text = text.replace(ent, rep)
        text = re.sub(r'&#\d+;', ' ', text)
        return re.sub(r'\s+', ' ', text).strip()

    body = ''
    html_fallback = ''
    try:
        if msg.is_multipart():
            for part in msg.walk():
                ct   = part.get_content_type()
                disp = str(part.get('Content-Disposition', ''))
                if 'attachment' in disp:
                    continue
                if ct == 'text/plain':
                    decoded = decode_payload(part)
                    if decoded.strip():
                        body = decoded
                        break
                elif ct == 'text/html' and not html_fallback:
                    decoded = decode_payload(part)
                    if decoded.strip():
                        html_fallback = strip_html(decoded)
        else:
            ct      = msg.get_content_type()
            decoded = decode_payload(msg)
            if ct == 'text/html':
                html_fallback = strip_html(decoded)
            else:
                body = decoded
        if not body.strip() and html_fallback.strip():
            body = html_fallback
    except Exception:
        body = ''

    body = re.sub(r'\s+', ' ', body).strip()
    if len(body) > args.max_body_chars:
        body = body[:args.max_body_chars] + '... [truncated]'

    body_is_empty = not body.strip()
    if body_is_empty and subject:
        body = f'[No body — subject line only: {subject}]'

    # ── Extract CTA links with anchor text from HTML ──────────────────
    links = []
    raw_html_for_links = ''
    try:
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == 'text/html':
                    raw_html_for_links = decode_payload(part)
                    break
        elif msg.get_content_type() == 'text/html':
            raw_html_for_links = decode_payload(msg)
    except Exception:
        pass

    if raw_html_for_links:
        seen_urls = set()
        for m_link in re.finditer(
                r'<a[^>]+href=["\'](https?://[^"\']{5,})["\'"][^>]*>(.*?)</a>',
                raw_html_for_links, re.IGNORECASE | re.DOTALL):
            url  = m_link.group(1).strip()[:300]
            text = re.sub(r'<[^>]+>', '', m_link.group(2)).strip()[:100]
            if url in seen_urls or not text:
                continue
            seen_urls.add(url)
            # Simple risk classification
            url_lower = url.lower()
            shorteners = ('bit.ly','tinyurl','t.co','goo.gl','ow.ly','buff.ly',
                          'short.io','rb.gy','cutt.ly','qrfy','lnkd.in')
            file_hosts = ('firebase','dropbox.com/s/','drive.google.com',
                          'wetransfer','mediafire','4shared')
            risk = ''
            if any(s in url_lower for s in shorteners):
                risk = 'URL shortener — destination hidden'
            elif any(f in url_lower for f in file_hosts):
                risk = 'file hosting platform'
            links.append({'text': text, 'url': url, 'risk': risk})
            if len(links) >= 10:
                break

    return {
        'subject':         subject,
        'display_name':    display_name,
        'sender_addr':     sender_addr,
        'sender_domain':   sender_addr.split('@')[-1].lower() if '@' in sender_addr else '',
        'reply_to':        reply_to_raw,
        'spf_result':      spf_result,
        'dkim_result':     dkim_result,
        'dmarc_result':    dmarc_result,
        'delivery_method': delivery_method,
        'links':           links,
        'auth_note':       auth_note,
        'date':            date_raw,
        'body':            body,
        'body_is_empty':   body_is_empty,
        'error':           None,
    }

def score_email(eml_path: str) -> dict:
    content = extract_email_content(eml_path)
    if content.get('error'):
        return {'eml_path': eml_path, 'extraction_error': content['error'],
                'subject': '', 'sender_addr': '',
                'confidence': None, 'signals_present': [], 'verdict': None}

    user_prompt = build_user_prompt(content)
    t0          = time.time()
    llm_result  = call_llm(user_prompt)
    elapsed     = time.time() - t0

    if llm_result.get('api_error'):
        return {'eml_path': eml_path, 'api_error': llm_result['api_error'],
                'subject': content['subject'], 'sender_addr': content['sender_addr'],
                'confidence': None, 'signals_present': [], 'verdict': None}

    return {
        'eml_path':           eml_path,
        'subject':            content['subject'],
        'sender_addr':        content['sender_addr'],
        'confidence':         llm_result.get('confidence', 0.0),
        'verdict':            llm_result.get('verdict', ''),
        'signals_present':    llm_result.get('signals_present', []),
        'n_signals':          len(llm_result.get('signals_present', [])),
        'signal_detail':      llm_result.get('signals', {}),
        'parse_fallback':     llm_result.get('parse_fallback', False),
        'inference_seconds':  round(elapsed, 2),
        'prompt_tokens':      llm_result.get('prompt_tokens'),
        'completion_tokens':  llm_result.get('completion_tokens'),
        'total_tokens':       llm_result.get('total_tokens'),
        'api_error':          None,
    }

def resolve_path(email_path: str, corpus_root: str) -> Optional[str]:
    p = Path(email_path)
    if p.exists(): return str(p)
    parts = p.parts
    for i, part in enumerate(parts):
        if part == 'corpus' and i + 1 < len(parts):
            candidate = Path(corpus_root) / Path(*parts[i+1:])
            if candidate.exists(): return str(candidate)
    candidate = Path(corpus_root) / p.name
    if candidate.exists(): return str(candidate)
    return None

# ── Single mode ────────────────────────────────────────────────────────────────
def run_single():
    if not args.eml_file:
        print("ERROR: --eml_file required"); sys.exit(1)
    print(f"\nScoring: {args.eml_file}")
    get_client()
    result = score_email(args.eml_file)
    model_short = args.model_name.split('/')[-1]

    print("\n" + "="*62)
    print(f"  LLM SEMANTIC LAYER RESULT  ({model_short})")
    print("="*62)
    print(f"  File:       {args.eml_file}")
    print(f"  Subject:    {result.get('subject','')}")
    print(f"  Sender:     {result.get('sender_addr','')}")
    print(f"  Confidence: {result.get('confidence','n/a')}")
    print(f"  Verdict:    {result.get('verdict','')}")
    decision = ('PHISHING' if (result.get('confidence') or 0) >= args.confidence_threshold
                else 'PASS')
    print(f"  Decision:   {decision}  (threshold={args.confidence_threshold})")
    print(f"  Inference:  {result.get('inference_seconds','?')}s")
    if result.get('parse_fallback'):
        print(f"  NOTE:       JSON parse fallback used")
    print(f"\n  Signals present ({result.get('n_signals',0)}):")
    for sig in result.get('signals_present', []):
        detail   = result.get('signal_detail', {}).get(sig, {})
        evidence = (detail.get('evidence') or '') if detail else ''
        print(f"    [{sig}]")
        if evidence:
            print(f"      Evidence: {str(evidence)[:120]}")
    if not result.get('signals_present'):
        print("    (none detected)")
    if result.get('api_error'):
        print(f"\n  ERROR: {result['api_error']}")

    out_path = OUT / 'single_result.json'
    with open(out_path, 'w') as f:
        json.dump(result, f, indent=2)
    print(f"\n  Result saved: {out_path}")

# ── Evaluate mode ──────────────────────────────────────────────────────────────
def run_evaluate():
    if not args.feature_matrix:
        print("ERROR: --feature_matrix required"); sys.exit(1)

    if args.feature_matrix.endswith('.csv'):
        df = pd.read_csv(args.feature_matrix)
    else:
        df = pd.read_parquet(args.feature_matrix)

    feat_cols = [c for c in df.columns if c not in ['email_path','label','source']]
    zero_ph   = df[(df['label']==1) & (df[feat_cols]==0).all(axis=1)].copy()
    zero_leg  = df[(df['label']==0) & (df[feat_cols]==0).all(axis=1)].copy()

    print(f"\nTarget populations:")
    print(f"  Zero-feature phishing:   {len(zero_ph):,}")
    print(f"  Zero-feature legitimate: {len(zero_leg):,}")

    if args.max_emails:
        # Phishing: take all up to max (only 893 total, take them all)
        zero_ph = zero_ph.iloc[:args.max_emails]
        # Legitimate: stratified sample by source to avoid bias
        # (first N rows would be all SpamAssassin)
        n_leg      = min(args.max_emails, len(zero_leg))
        total_zleg = len(zero_leg)
        sampled_parts = []
        for src, grp in zero_leg.groupby('source'):
            n_src = min(len(grp), max(1, int(n_leg * len(grp) / total_zleg)))
            sampled_parts.append(grp.sample(n_src, random_state=42))
        zero_leg = (pd.concat(sampled_parts)
                      .sample(frac=1, random_state=42)
                      .reset_index(drop=True)
                      .iloc[:n_leg])
        src_counts = zero_leg['source'].value_counts().to_dict()
        print(f"  Phishing limited to {len(zero_ph):,}")
        print(f"  Legitimate sampled: {len(zero_leg):,} "
              f"(stratified by source: {src_counts})")

    get_client()
    results, errors = [], 0

    def score_population(pop_df, label_name, label_val):
        nonlocal errors
        print(f"\nScoring {label_name} ({len(pop_df):,} emails)...")
        times = []
        for i, (_, row) in enumerate(pop_df.iterrows()):
            resolved = resolve_path(row['email_path'], args.corpus_root)
            if not resolved:
                errors += 1
                continue
            result = score_email(resolved)
            result['label']  = label_val
            result['source'] = row.get('source', '')
            results.append(result)
            if result.get('inference_seconds'):
                times.append(result['inference_seconds'])
            if (i+1) % 10 == 0 or i == 0:
                done    = [r for r in results if r['label']==label_val
                           and r['confidence'] is not None]
                flagged = [r for r in done
                           if (r['confidence'] or 0) >= args.confidence_threshold]
                avg_t   = f"{np.mean(times):.1f}s/email" if times else ""
                eta_min = f"  ETA ~{int(len(pop_df)*np.mean(times)/60)}min" if times else ""
                print(f"  {i+1:>4}/{len(pop_df)}  "
                      f"flagged={len(flagged)}/{len(done)}  "
                      f"errors={errors}  {avg_t}{eta_min}")

    score_population(zero_ph,  'zero-feature phishing',   1)
    score_population(zero_leg, 'zero-feature legitimate', 0)
    _save_and_report(results, 'evaluate')

# ── Production mode ────────────────────────────────────────────────────────────
def run_production():
    if not args.feature_matrix:
        print("ERROR: --feature_matrix required"); sys.exit(1)

    if args.feature_matrix.endswith('.csv'):
        df = pd.read_csv(args.feature_matrix)
    else:
        df = pd.read_parquet(args.feature_matrix)

    if args.model_scores:
        scores = pd.read_parquet(args.model_scores)
        df = df.merge(scores[['email_path','structural_score']], on='email_path', how='left')
        target = df[df['structural_score'] < args.qrn_threshold].copy()
    else:
        feat_cols = [c for c in df.columns if c not in ['email_path','label','source']]
        target = df[(df[feat_cols]==0).all(axis=1)].copy()

    if args.max_emails:
        target = target.iloc[:args.max_emails]

    get_client()
    results = []
    for i, (_, row) in enumerate(target.iterrows()):
        resolved = resolve_path(row['email_path'], args.corpus_root)
        if not resolved: continue
        result = score_email(resolved)
        result['label']  = int(row.get('label', -1))
        result['source'] = row.get('source', '')
        results.append(result)
        if (i+1) % 20 == 0:
            print(f"  {i+1}/{len(target)}")
    _save_and_report(results, 'production')

# ── Save and report ────────────────────────────────────────────────────────────
def _save_and_report(results: list, mode: str):
    if not results:
        print("No results."); return

    model_short = args.model_name.split('/')[-1]
    out_json = OUT / f'{mode}_results.json'
    with open(out_json, 'w') as f:
        json.dump(results, f, indent=2)

    rows = []
    for r in results:
        rows.append({
            'email_path':       r.get('eml_path',''),
            'label':            r.get('label', -1),
            'source':           r.get('source',''),
            'confidence':       r.get('confidence'),
            'n_signals':        r.get('n_signals', 0),
            'signals_present':  '|'.join(r.get('signals_present', [])),
            'verdict':          r.get('verdict',''),
            'llm_decision':     1 if (r.get('confidence') or 0) >= args.confidence_threshold else 0,
            'parse_fallback':   r.get('parse_fallback', False),
            'inference_s':      r.get('inference_seconds'),
            'prompt_tokens':    r.get('prompt_tokens'),
            'completion_tokens':r.get('completion_tokens'),
            'total_tokens':     r.get('total_tokens'),
            'api_error':        r.get('api_error'),
        })
    df_r = pd.DataFrame(rows)
    df_r.to_csv(OUT / f'{mode}_scores.csv', index=False)

    valid = df_r[df_r['confidence'].notna()]
    if len(valid) == 0:
        print("No valid results."); return

    print("\n" + "="*70)
    print(f"  LLM SEMANTIC LAYER — RESULTS SUMMARY  ({model_short})")
    print("="*70)
    print(f"  Threshold:   {args.confidence_threshold}")
    print(f"  Scored:      {len(valid):,}  Errors: {df_r['api_error'].notna().sum()}")
    print(f"  Fallback:    {valid['parse_fallback'].mean()*100:.1f}% of responses used fallback parser")
    if valid['inference_s'].notna().any():
        avg_t   = valid['inference_s'].mean()
        total_m = valid['inference_s'].sum() / 60
        print(f"  Speed:       {avg_t:.1f}s/email  (total {total_m:.1f} min)")

    for lbl, lbl_name in [(1,'phishing'), (0,'legitimate')]:
        sub = valid[valid['label']==lbl]
        if len(sub) == 0: continue
        flagged = (sub['llm_decision']==1).sum()
        print(f"\n  {lbl_name.capitalize()} ({len(sub):,} zero-feature emails):")
        if lbl == 1:
            print(f"    Caught (LLM flagged):  "
                  f"{flagged:,} / {len(sub):,} = {flagged/len(sub)*100:.1f}%"
                  f"  ← recall on zero-feature phishing")
            print(f"    Missed:                "
                  f"{len(sub)-flagged:,} / {len(sub):,} = {(len(sub)-flagged)/len(sub)*100:.1f}%")
        else:
            print(f"    Incorrectly flagged:   "
                  f"{flagged:,} / {len(sub):,} = {flagged/len(sub)*100:.1f}%"
                  f"  ← FP rate on zero-feature legit")
            print(f"    Correctly passed:      "
                  f"{len(sub)-flagged:,} / {len(sub):,} = {(len(sub)-flagged)/len(sub)*100:.1f}%")
        print(f"    Mean confidence:       {sub['confidence'].mean():.3f}")
        print(f"    Mean signals/email:    {sub['n_signals'].mean():.1f}")

    print("\n  Signal frequency:")
    ph_v  = valid[valid['label']==1]
    leg_v = valid[valid['label']==0]
    print(f"  {'Signal':<28}  {'Phishing':>10}  {'Legitimate':>11}  {'Ratio':>6}")
    print(f"  {'─'*58}")
    for sig in ALL_SIGNALS:
        pr = ph_v['signals_present'].str.contains(sig).mean() if len(ph_v) else 0
        lr = leg_v['signals_present'].str.contains(sig).mean() if len(leg_v) else 0
        r  = pr / max(lr, 0.001)
        print(f"  {sig:<28}  {pr*100:>9.1f}%  {lr*100:>10.1f}%  {r:>6.1f}x")

    print(f"\n  Full results: {out_json}")
    print(f"  Scores CSV:   {OUT}/{mode}_scores.csv")
    print("="*70)

# ── Main ───────────────────────────────────────────────────────────────────────
if   args.mode == 'evaluate':    run_evaluate()
elif args.mode == 'production':  run_production()
elif args.mode == 'single':      run_single()
