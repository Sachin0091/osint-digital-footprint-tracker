from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app, base_url="http://localhost:8000")


def test_bad_username_is_a_400():
    r = client.get("/api/profile", params={"username": "evil.com/#"})
    assert r.status_code == 400 and "Username" in r.json()["detail"]


def test_foreign_host_header_is_rejected():
    assert client.get("/api/history", headers={"host": "evil.example"}).status_code == 400


def test_pdf_export(monkeypatch):
    r = client.get("/api/profile/export", params={"fmt": "pdf", "phone": "+12025550143"})
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
