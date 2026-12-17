"""Language patterns (English / Azerbaijani / Russian) used by document and email analyzers."""
from __future__ import annotations

import re

from .risk_engine import Indicator, make_indicator

URGENCY = [
    r"\burgent(ly)?\b", r"\bimmediately\b", r"\bright away\b", r"\basap\b", r"\bwithin (24|48) hours\b",
    r"\bact now\b", r"\bfinal (notice|warning)\b", r"\blast warning\b", r"\bexpires? (today|soon|in)\b",
    r"\baccount (will be |has been )?(suspended|closed|locked|blocked|limited|disabled|deactivated)\b",
    r"\btəcili\b", r"\bdərhal\b", r"\bson xəbərdarlıq\b", r"hesab\w* (bloklan|dayandırıl|məhdudlaşdırıl)\w*",
    r"\bсрочно\b", r"\bнемедленно\b",
]
CREDENTIALS = [
    r"\b(verify|confirm|update|validate|reset|re-?enter) (your )?(account|password|identity|credentials|login|billing|payment)\b",
    r"\b(enter|provide|send|submit|share) (us )?(your )?(password|pin|otp|cvv|card number|social security( number)?|ssn|one[- ]time (code|password))\b",
    r"\b(şifrənizi|parolunuzu|kart məlumatlarınızı|kartınızın nömrəsini)\b", r"\b(введите|подтвердите) (ваш )?(пароль|данные карты)\b",
]
PAYMENT = [
    r"\bwire transfer\b", r"\bbank transfer\b", r"\bgift cards?\b", r"\bbitcoin\b", r"\bcrypto(currency)?\b",
    r"\bwestern union\b", r"\bpayment (is )?(due|overdue|pending)\b", r"\boutstanding balance\b", r"\bpay now\b",
    r"\bupdate (your )?(payment|billing)\b", r"\b(ödənişi|köçürməni|borcunuzu) (həyata keçirin|edin|ödəyin)\b",
]
GREETING = [r"\bdear (customer|user|client|member|account holder)\b", r"\bvalued customer\b", r"\bhörmətli (müştəri|istifadəçi)\b"]
DANGEROUS_ATTACHMENT = re.compile(
    r"\b[\w\-. ]+\.(exe|scr|js|jse|vbs|vbe|bat|cmd|com|pif|lnk|iso|img|jar|msi|hta|docm|xlsm|pptm|html?|zip|rar|7z)\b", re.I)

_CATEGORIES = [
    ("Urgency language", URGENCY, 8, "The text pressures the reader to act quickly, a common social-engineering tactic.",
     "Pause and verify the request independently before acting."),
    ("Credential or sensitive-data request", CREDENTIALS, 14,
     "The text asks the reader to verify, confirm or provide credentials or sensitive data.",
     "Never enter passwords or card data via links in unsolicited content; go to the official website directly."),
    ("Financial or payment language", PAYMENT, 8,
     "The text contains payment-related wording often used in invoice or payment fraud.",
     "Confirm payment requests by phone using a number you already trust."),
    ("Generic greeting", GREETING, 4, "Impersonal greetings are common in mass phishing campaigns.", ""),
]


def find_matches(text: str, patterns: list[str], limit: int = 5) -> list[str]:
    found: list[str] = []
    for pat in patterns:
        for m in re.finditer(pat, text, re.I):
            s = m.group(0).strip().lower()
            if s not in found:
                found.append(s)
            if len(found) >= limit:
                return found
    return found


def text_indicators(text: str, scale: float = 1.0) -> list[Indicator]:
    """Return language-pattern indicators for a block of text."""
    out: list[Indicator] = []
    if not text:
        return out
    text = text[:300_000]
    for name, pats, weight, desc, action in _CATEGORIES:
        hits = find_matches(text, pats)
        if hits:
            out.append(make_indicator(name, desc, max(1, round(weight * scale)),
                                      evidence="Matched: " + "; ".join(hits), action=action, category="content"))
    return out
