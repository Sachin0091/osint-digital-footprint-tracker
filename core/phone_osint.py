"""Phone number OSINT built on Google's libphonenumber (via the `phonenumbers`
package): validity, formatting, region, carrier, and line type. There is no
free API that maps a phone number to its owner's identity or name — any
service claiming to do that for free is either fake or scraping/purchasing
leaked data. This module sticks to what's genuinely available for free.
"""

from dataclasses import dataclass

import phonenumbers
from phonenumbers import carrier, geocoder, number_type


@dataclass
class PhoneReport:
    raw_input: str
    valid: bool = False
    possible: bool = False
    e164: str = ""
    international: str = ""
    country_code: int | None = None
    region: str = ""
    carrier_name: str = ""
    line_type: str = ""
    error: str = ""


_LINE_TYPES = {
    0: "Fixed line",
    1: "Mobile",
    2: "Fixed line or mobile",
    3: "Toll free",
    4: "Premium rate",
    5: "Shared cost",
    6: "VOIP",
    7: "Personal number",
    8: "Pager",
    9: "UAN",
    10: "Voicemail",
    -1: "Unknown",
}


def check_phone(raw: str, default_region: str = "US") -> PhoneReport:
    report = PhoneReport(raw_input=raw)
    try:
        parsed = phonenumbers.parse(raw, default_region)
    except phonenumbers.NumberParseException as exc:
        report.error = str(exc)
        return report

    report.valid = phonenumbers.is_valid_number(parsed)
    report.possible = phonenumbers.is_possible_number(parsed)
    report.e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    report.international = phonenumbers.format_number(
        parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL
    )
    report.country_code = parsed.country_code
    report.region = geocoder.description_for_number(parsed, "en") or ""
    report.carrier_name = carrier.name_for_number(parsed, "en") or "Unknown / not carrier-mapped"
    report.line_type = _LINE_TYPES.get(number_type(parsed), "Unknown")
    return report
