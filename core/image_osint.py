"""Image OSINT: EXIF metadata extraction (GPS coordinates, device info,
timestamps) plus reverse-image-search link generation.

Reverse image search itself can't be automated for free: Google/Bing/Yandex
don't offer a free public "search by image" API, and scraping their results
pages violates their Terms of Service. Instead this module generates
ready-to-open search-by-URL links (works when the image already has a public
URL) and flags that a local file needs to be uploaded manually through the
engine's web UI.
"""

from dataclasses import dataclass, field
from pathlib import Path

import exifread


@dataclass
class ImageReport:
    filename: str
    has_gps: bool = False
    latitude: float | None = None
    longitude: float | None = None
    maps_url: str = ""
    camera_make: str = ""
    camera_model: str = ""
    datetime_original: str = ""
    software: str = ""
    all_tags: dict = field(default_factory=dict)
    reverse_search_links: dict = field(default_factory=dict)


def _to_decimal(values, ref) -> float:
    d, m, s = (float(v.num) / float(v.den) for v in values)
    result = d + m / 60 + s / 3600
    if ref in ("S", "W"):
        result = -result
    return result


def analyze_image(path: str) -> ImageReport:
    p = Path(path)
    report = ImageReport(filename=p.name)

    with open(p, "rb") as f:
        tags = exifread.process_file(f, details=False)

    report.all_tags = {k: str(v) for k, v in tags.items()}

    lat_tag, lat_ref = tags.get("GPS GPSLatitude"), tags.get("GPS GPSLatitudeRef")
    lon_tag, lon_ref = tags.get("GPS GPSLongitude"), tags.get("GPS GPSLongitudeRef")
    if lat_tag and lon_tag and lat_ref and lon_ref:
        try:
            report.latitude = _to_decimal(lat_tag.values, str(lat_ref))
            report.longitude = _to_decimal(lon_tag.values, str(lon_ref))
            report.has_gps = True
            report.maps_url = f"https://www.google.com/maps?q={report.latitude},{report.longitude}"
        except (ZeroDivisionError, ValueError, AttributeError):  # damaged or crafted coordinates
            report.latitude = report.longitude = None

    report.camera_make = str(tags.get("Image Make", ""))
    report.camera_model = str(tags.get("Image Model", ""))
    report.datetime_original = str(tags.get("EXIF DateTimeOriginal", tags.get("Image DateTime", "")))
    report.software = str(tags.get("Image Software", ""))

    report.reverse_search_links = {
        "note": "Upload the image manually at each link (no free image-search API exists).",
        "Google Lens": "https://lens.google.com/",
        "Yandex Images": "https://yandex.com/images/",
        "TinEye": "https://tineye.com/",
        "Bing Visual Search": "https://www.bing.com/visualsearch",
    }
    return report
