"""FastAPI backend for the OSINT Digital Footprint Tracker web UI.

Runs entirely on localhost. Every module call goes straight to the same
core/ functions used by the CLI — this is a thin HTTP wrapper, not a
separate implementation.
"""

import shutil
import tempfile
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from core.aggregator import build_profile_async, profile_to_dict
from core.correlation import build_correlation_graph, graph_to_dict
from core.email_osint import check_email_async
from core.image_osint import analyze_image
from core.phone_osint import check_phone
from core.report import save_json, save_pdf
from core.store import (
    diff_latest_two,
    email_report_to_dict,
    list_scans,
    save_scan,
    username_report_to_dict,
)
from core.username import check_username_async

WEB_DIR = Path(__file__).resolve().parent.parent / "web"

app = FastAPI(title="OSINT Digital Footprint Tracker")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8000", "http://127.0.0.1:8000"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/username/{name}")
async def api_username(name: str, permutations: bool = False):
    report = await check_username_async(name, check_permutations=permutations)
    data = username_report_to_dict(report)
    save_scan("username", name, data, hit_count=len(report.found))
    return data


@app.get("/api/email/{address}")
async def api_email(address: str):
    report = await check_email_async(address)
    data = email_report_to_dict(report)
    hit_count = sum(1 for p in report.providers if p.exists) + len(report.breaches)
    save_scan("email", address, data, hit_count=hit_count)
    return data


@app.get("/api/phone/{number}")
async def api_phone(number: str, region: str = "US"):
    report = check_phone(number, region)
    if report.error:
        raise HTTPException(400, report.error)
    return report.__dict__


@app.post("/api/image")
async def api_image(file: UploadFile = File(...)):
    suffix = Path(file.filename).suffix
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        shutil.copyfileobj(file.file, tmp)
        tmp_path = tmp.name
    try:
        report = analyze_image(tmp_path)
    finally:
        Path(tmp_path).unlink(missing_ok=True)
    data = report.__dict__.copy()
    data.pop("all_tags", None)  # keep the response small; full tags available via CLI
    return data


@app.get("/api/profile")
async def api_profile(username: str = None, email: str = None, phone: str = None, region: str = "US"):
    if not any([username, email, phone]):
        raise HTTPException(400, "Provide at least one of username/email/phone")
    profile = await build_profile_async(username=username, email=email, phone=phone, default_region=region)
    return profile_to_dict(profile)


@app.get("/api/profile/graph")
async def api_profile_graph(username: str = None, email: str = None, phone: str = None, region: str = "US"):
    if not any([username, email, phone]):
        raise HTTPException(400, "Provide at least one of username/email/phone")
    profile = await build_profile_async(username=username, email=email, phone=phone, default_region=region)
    return graph_to_dict(build_correlation_graph(profile))


@app.get("/api/profile/export")
async def api_profile_export(
    fmt: str, username: str = None, email: str = None, phone: str = None, region: str = "US"
):
    if fmt not in ("json", "pdf"):
        raise HTTPException(400, "fmt must be 'json' or 'pdf'")
    profile = await build_profile_async(username=username, email=email, phone=phone, default_region=region)
    with tempfile.NamedTemporaryFile(suffix=f".{fmt}", delete=False) as tmp:
        out_path = tmp.name
    if fmt == "json":
        save_json(profile, out_path)
        media_type = "application/json"
    else:
        save_pdf(profile, out_path)
        media_type = "application/pdf"
    return FileResponse(out_path, media_type=media_type, filename=f"osint_report.{fmt}")


@app.get("/api/history")
async def api_history(limit: int = 50):
    return list_scans(limit=limit)


@app.get("/api/history/diff")
async def api_history_diff(target_type: str, target: str):
    diff = diff_latest_two(target_type, target)
    if diff is None:
        raise HTTPException(404, "Need at least two scans of this target to diff")
    return diff


app.mount("/", StaticFiles(directory=WEB_DIR, html=True), name="web")
