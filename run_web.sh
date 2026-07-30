#!/bin/bash
cd "$(dirname "$0")"
exec .venv/bin/uvicorn api.main:app --reload --port 8010
