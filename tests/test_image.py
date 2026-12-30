from types import SimpleNamespace

import core.image_osint as image_osint


def test_damaged_gps_values_do_not_crash(tmp_path, monkeypatch):
    class Tag(str):
        values = [SimpleNamespace(num=0, den=0)] * 3

    names = ("GPS GPSLatitude", "GPS GPSLatitudeRef", "GPS GPSLongitude", "GPS GPSLongitudeRef")
    monkeypatch.setattr(image_osint.exifread, "process_file", lambda *a, **k: {n: Tag("N") for n in names})
    photo = tmp_path / "photo.jpg"
    photo.write_bytes(b"")
    report = image_osint.analyze_image(str(photo))
    assert not report.has_gps and report.latitude is None
