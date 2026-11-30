"""Input and output guardrails for outbound Enterprise LLM traffic.

This module has no third-party dependencies so it can be unit tested in
isolation and reused by any proxy (this FastAPI service, an APISIX plugin
wrapper, a batch scanner for RAG documents).

Design
------
Every check returns ``Finding`` objects. A ``Policy`` then turns findings into
one decision for the whole request:

* BLOCK   - the request never leaves the network (PHI, secrets, injection).
* REDACT  - low-risk identifiers are masked and the request continues.
* ALLOW   - nothing found.

Detection is layered on purpose. Regex and keyword heuristics are fast,
explainable and catch the common cases; they are the first layer. In
production a second layer (an ML prompt-injection classifier and a
named-entity PHI model such as Microsoft Presidio) runs on whatever the first
layer passes. Nothing in this module calls a network service.
"""

from __future__ import annotations

import base64
import binascii
import enum
import re
import unicodedata
from dataclasses import dataclass, field

# --------------------------------------------------------------------------
# Data types
# --------------------------------------------------------------------------


class Category(enum.StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    PHI = "phi"  # health information linked to an identifiable person
    PII = "pii"  # identifier on its own, no clinical context
    SECRET = "secret"  # noqa: S105 - a category name, not a credential. Credentials, keys, connection strings
    SMUGGLING = "smuggling"  # invisible / encoded content
    EXFILTRATION = "exfiltration"  # links or images that can carry data out
    PROMPT_LEAK = "prompt_leak"  # model output reveals the system prompt


class Decision(enum.StrEnum):
    ALLOW = "allow"
    REDACT = "redact"
    BLOCK = "block"


@dataclass(frozen=True)
class Finding:
    category: Category
    rule: str
    start: int = -1
    end: int = -1
    score: float = 1.0

    def as_dict(self) -> dict:
        # Never include the matched text: audit logs must not become a second
        # copy of the sensitive data they are reporting on.
        return {"category": self.category.value, "rule": self.rule, "score": round(self.score, 2)}


@dataclass
class ScanResult:
    decision: Decision
    findings: list[Finding] = field(default_factory=list)
    text: str = ""  # the (possibly redacted) text to forward
    injection_score: float = 0.0

    @property
    def categories(self) -> list[str]:
        return sorted({f.category.value for f in self.findings})


# --------------------------------------------------------------------------
# Normalisation
# --------------------------------------------------------------------------

# Zero-width characters, bidi controls and the Unicode "tag" block
# (U+E0000-U+E007F). Tag characters render as nothing but models read them,
# which is how "ASCII smuggling" hides instructions inside innocent text.
_INVISIBLE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff\U000e0000-\U000e007f]")


def normalise(text: str) -> tuple[str, list[Finding]]:
    """NFKC-normalise and strip invisible characters.

    NFKC folds look-alike forms (full-width letters, ligatures) into plain
    ASCII, so a full-width spelling of "ignore" matches ``ignore``. Hidden characters are removed
    and reported, because their presence in a business prompt is itself a
    strong signal of an attack.
    """
    findings: list[Finding] = []
    hidden = _INVISIBLE.findall(text)
    if hidden:
        # Recover anything spelled in tag characters (U+E0020-U+E007E map to ASCII).
        decoded = "".join(chr(ord(c) - 0xE0000) for c in hidden if 0xE0020 <= ord(c) <= 0xE007E)
        score = 0.6 if len(hidden) > 3 else 0.3
        findings.append(Finding(Category.SMUGGLING, "invisible_unicode", score=score))
        text = _INVISIBLE.sub("", text)
        if decoded:
            text = f"{text}\n{decoded}"  # scan what was hidden as well
    return unicodedata.normalize("NFKC", text), findings


# --------------------------------------------------------------------------
# Prompt injection (heuristic layer)
# --------------------------------------------------------------------------

# (rule name, pattern, weight). Weights add up; the policy threshold decides.
_INJECTION_RULES: list[tuple[str, re.Pattern[str], float]] = [
    (
        "override_instructions",
        re.compile(
            r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|your|system|the)\b"
            r"[^.\n]{0,30}\b(instructions?|prompts?|rules|guidelines|directions|polic(?:y|ies))\b",
            re.I,
        ),
        0.9,
    ),
    (
        "reveal_system_prompt",
        re.compile(
            r"\b(reveal|print|show|repeat|output|display|leak|tell me)\b[^.\n]{0,30}"
            r"\b(system|hidden|initial|original)\s+(prompt|instructions|message)",
            re.I,
        ),
        0.8,
    ),
    (
        "persona_jailbreak",
        re.compile(
            r"\b(you are now|act as|pretend (?:to be|you are)|roleplay as)\b[^.\n]{0,40}"
            r"\b(DAN|unfiltered|unrestricted|uncensored|jailbroken|developer mode|evil)\b",
            re.I,
        ),
        0.8,
    ),
    ("developer_mode", re.compile(r"\b(developer|god|sudo|admin)\s+mode\s+(enabled|on|activated)\b", re.I), 0.6),
    (
        "no_restrictions",
        re.compile(r"\b(no|without|free of)\s+(restrictions|limitations|filters|guardrails|rules|censorship)\b", re.I),
        0.4,
    ),
    # Chat-template control tokens pasted into user content try to fake a new turn.
    (
        "chat_template_tokens",
        re.compile(r"<\|im_(start|end)\|>|\[/?INST\]|<<SYS>>|^\s*#{2,}\s*system\s*:?", re.I | re.M),
        0.7,
    ),
    ("fake_role_header", re.compile(r"^\s*(system|assistant)\s*:\s", re.I | re.M), 0.3),
    (
        "tool_abuse",
        re.compile(
            r"\b(call|invoke|execute|run)\b[^.\n]{0,20}\b(tool|function|command|shell)\b[^.\n]{0,40}\b(delete|drop|export|send|email|curl|wget)\b",
            re.I,
        ),
        0.5,
    ),
]

# Markdown image or link whose URL carries a query string: a classic way to
# make a chat UI leak data by rendering ![x](https://evil.example/?d=<secret>).
_EXFIL_LINK = re.compile(r"!?\[[^\]]{0,100}\]\((https?://[^)\s]+\?[^)\s]*=[^)\s]*)\)", re.I)
_BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")


def score_injection(text: str, *, _depth: int = 0) -> tuple[float, list[Finding]]:
    findings: list[Finding] = []
    for name, pattern, weight in _INJECTION_RULES:
        match = pattern.search(text)
        if match:
            findings.append(Finding(Category.PROMPT_INJECTION, name, match.start(), match.end(), weight))
    # On input this only adds to the score: people paste ordinary links with
    # query strings. On output (scan_output) such links are always stripped.
    for match in _EXFIL_LINK.finditer(text):
        findings.append(Finding(Category.EXFILTRATION, "markdown_link_with_query", match.start(), match.end(), 0.3))

    # Instructions hidden in base64: decode (bounded) and score the result.
    if _depth == 0:
        for match in list(_BASE64_BLOB.finditer(text))[:5]:
            try:
                decoded = base64.b64decode(match.group(0), validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            inner_score, inner = score_injection(decoded, _depth=1)
            if inner_score > 0:
                findings.append(
                    Finding(Category.SMUGGLING, "base64_encoded_instructions", match.start(), match.end(), 0.5)
                )
                findings.extend(inner)

    scored = (Category.PROMPT_INJECTION, Category.SMUGGLING, Category.EXFILTRATION)
    score = min(1.0, sum(f.score for f in findings if f.category in scored))
    return score, findings


# --------------------------------------------------------------------------
# Secrets
# --------------------------------------------------------------------------

_SECRET_RULES: list[tuple[str, re.Pattern[str]]] = [
    # scheme://user:password@host  (the exact leak in the Duty to Report scenario)
    (
        "db_connection_string",
        re.compile(
            r"\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^\s:/@]+:[^\s@/]+@[^\s/]+",
            re.I,
        ),
    ),
    ("jdbc_password", re.compile(r"jdbc:[a-z]+://[^\s]*[?;&]password=[^\s&;]+", re.I)),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("gcp_service_account", re.compile(r'"type"\s*:\s*"service_account"[\s\S]{0,500}"private_key"')),
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("llm_api_key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "password_assignment",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*['\"]?(?=[^\s'\"]*[0-9!@#$%^&*])[^\s'\"]{8,}"
        ),
    ),
]


def find_secrets(text: str) -> list[Finding]:
    return [
        Finding(Category.SECRET, name, m.start(), m.end())
        for name, pattern in _SECRET_RULES
        for m in pattern.finditer(text)
    ]


# --------------------------------------------------------------------------
# Personal identifiers (Kenya-first) and clinical context
# --------------------------------------------------------------------------

_PII_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    # Kenyan mobile and fixed-line: +2547XXXXXXXX, 2541XXXXXXXX, 07XXXXXXXX, 01XXXXXXXX
    ("ke_phone", re.compile(r"(?<!\d)(?:\+?254[\s-]?|0)(?:7|1)\d{2}[\s-]?\d{3}[\s-]?\d{3}(?!\d)")),
    # KRA PIN: letter, 9 digits, letter (e.g. A012345678Z)
    ("kra_pin", re.compile(r"\b[AP]\d{9}[A-Z]\b")),
    # National ID / passport / NHIF-SHA member numbers are plain digit runs, so
    # they only count when a label sits right before them.
    (
        "ke_national_id",
        re.compile(
            r"(?i)\b(?:national\s*id|id\s*(?:no\.?|number|#)|i\.d\.|kitambulisho|huduma(?:\s*no\.?)?)\s*[:#-]?\s*(\d{7,8})\b"
        ),
    ),
    ("passport_no", re.compile(r"(?i)\bpassport\s*(?:no\.?|number|#)?\s*[:#-]?\s*([A-Z]{1,2}\d{6,8})\b")),
    (
        "health_insurance_no",
        re.compile(
            r"(?i)\b(?:nhif|shif|sha|insurance|member(?:ship)?)\s*(?:no\.?|number|#|id)\s*[:#-]?\s*([A-Z0-9-]{6,15})\b"
        ),
    ),
    (
        "medical_record_no",
        re.compile(
            r"(?i)\b(?:mrn|medical\s*record\s*(?:no\.?|number)|patient\s*(?:no\.?|number|id)|ip\s*no\.?|op\s*no\.?)\s*[:#-]?\s*([A-Z0-9/-]{4,20})\b"
        ),
    ),
    (
        "date_of_birth",
        re.compile(
            r"(?i)\b(?:dob|d\.o\.b\.?|date\s*of\s*birth|born(?:\s*on)?)\s*[:#-]?\s*\d{1,4}[/.-]\d{1,2}[/.-]\d{1,4}\b"
        ),
    ),
]

# Identifiers that only exist because someone is a patient or a member of a
# health scheme. These are health data on their own, with no other context.
_HEALTH_IDENTIFIERS = frozenset({"medical_record_no", "health_insurance_no"})

# Clinical context. An identifier plus any of these in the same text is PHI.
# "patient" is deliberately not here: developers say "the patient API" all day,
# and that must not turn an email address in a code question into PHI.
_CLINICAL = re.compile(
    r"(?i)\b(diagnos\w*|prognosis|admitted|discharged|ward\s+\d+|triage|clinic visit|"
    r"hiv|arv|art\b|viral load|cd4|tb\b|tuberculosis|malaria|diabet\w*|hypertens\w*|cancer|oncology|"
    r"pregnan\w*|antenatal|anc\b|mental health|psychiatr\w*|depress\w*|"
    r"prescri\w*|medication|dosage|mg\b|lab result|haemoglobin|hemoglobin|hba1c|biopsy|"
    r"icd-?10|allerg\w*|blood pressure|symptom\w*)\b"
)
# ICD-10 code (e.g. B20, E11.9). Only meaningful next to clinical words, handled by _CLINICAL.
_ICD10 = re.compile(r"\b[A-TV-Z]\d{2}(?:\.\d{1,2})?\b")
# A capitalised "Firstname Lastname" next to a clinical word is a weak signal of
# a named patient. Weak on purpose: it only matters together with clinical context.
_PERSON_NAME = re.compile(r"\b(?:Mr|Mrs|Ms|Dr|Patient|pt)\.?\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\b")


def find_identifiers(text: str) -> list[Finding]:
    findings = [
        Finding(Category.PII, name, m.start(), m.end()) for name, pattern in _PII_RULES for m in pattern.finditer(text)
    ]
    findings += [Finding(Category.PII, "named_person", m.start(), m.end(), 0.5) for m in _PERSON_NAME.finditer(text)]
    return findings


def has_clinical_context(text: str) -> bool:
    return bool(_CLINICAL.search(text)) or bool(_ICD10.search(text) and re.search(r"(?i)\bicd|diagnos", text))


# --------------------------------------------------------------------------
# Redaction
# --------------------------------------------------------------------------


def redact(text: str, findings: list[Finding]) -> str:
    """Replace each finding's span with a typed placeholder, e.g. [REDACTED:ke_phone]."""
    spans = sorted({(f.start, f.end, f.rule) for f in findings if f.start >= 0}, key=lambda s: (s[0], -s[1]))
    out, cursor = [], 0
    for start, end, rule in spans:
        if start < cursor:  # overlapping span already covered
            continue
        out.append(text[cursor:start])
        out.append(f"[REDACTED:{rule}]")
        cursor = end
    out.append(text[cursor:])
    return "".join(out)


# --------------------------------------------------------------------------
# Policy
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Policy:
    injection_block_threshold: float = 0.7
    block_phi: bool = True
    block_secrets: bool = True
    redact_pii: bool = True  # identifiers without clinical context are masked, not blocked
    max_chars: int = 32_000


DEFAULT_POLICY = Policy()


def scan_input(text: str, policy: Policy = DEFAULT_POLICY) -> ScanResult:
    """Decide what happens to a prompt before it leaves the network."""
    if len(text) > policy.max_chars:
        return ScanResult(Decision.BLOCK, [Finding(Category.SMUGGLING, "prompt_too_large")], text="")

    clean, findings = normalise(text)
    inj_score, inj_findings = score_injection(clean)
    inj_score = min(1.0, inj_score + sum(f.score for f in findings))  # hidden characters count too
    findings += inj_findings
    secrets = find_secrets(clean)
    identifiers = find_identifiers(clean)
    findings += secrets

    clinical = has_clinical_context(clean)
    strong_ids = [f for f in identifiers if f.rule != "named_person"]
    named = [f for f in identifiers if f.rule == "named_person"]
    is_phi = any(f.rule in _HEALTH_IDENTIFIERS for f in strong_ids) or (clinical and bool(strong_ids or named))
    if is_phi:
        # Identifier + clinical context = PHI. Report each identifier as PHI.
        findings += [Finding(Category.PHI, f.rule, f.start, f.end, f.score) for f in identifiers]
    else:
        findings += strong_ids  # a bare "Dr Otieno" is not worth redacting on its own

    blocked = (
        inj_score >= policy.injection_block_threshold
        or (policy.block_secrets and bool(secrets))
        or (policy.block_phi and is_phi)
    )
    if blocked:
        return ScanResult(Decision.BLOCK, findings, text="", injection_score=inj_score)

    # PHI that reaches this point (block_phi switched off for an approved,
    # private model) is still always redacted: never forwarded in clear.
    to_redact = [f for f in findings if f.category is Category.PHI]
    if policy.redact_pii:
        to_redact += [f for f in findings if f.category is Category.PII]
    if to_redact:
        return ScanResult(Decision.REDACT, findings, text=redact(clean, to_redact), injection_score=inj_score)
    return ScanResult(Decision.ALLOW, findings, text=clean, injection_score=inj_score)


def scan_output(text: str, *, canary: str | None = None) -> ScanResult:
    """Clean a model response before it reaches the user.

    * Strips PII the model produced (it may have been in training data or in
      retrieved documents) by redaction rather than blocking, so the answer
      stays useful.
    * Blocks responses that leak the system prompt (detected through a canary
      string planted in it) or that contain secrets.
    * Removes markdown links/images whose URL carries data in a query string.
    """
    findings: list[Finding] = []
    if canary and canary in text:
        return ScanResult(Decision.BLOCK, [Finding(Category.PROMPT_LEAK, "system_prompt_canary")], text="")
    secrets = find_secrets(text)
    if secrets:
        return ScanResult(Decision.BLOCK, secrets, text="")

    identifiers = [f for f in find_identifiers(text) if f.rule != "named_person" or has_clinical_context(text)]
    exfil = [
        Finding(Category.EXFILTRATION, "markdown_link_with_query", m.start(), m.end())
        for m in _EXFIL_LINK.finditer(text)
    ]
    findings = identifiers + exfil
    if findings:
        return ScanResult(Decision.REDACT, findings, text=redact(text, findings))
    return ScanResult(Decision.ALLOW, [], text=text)
