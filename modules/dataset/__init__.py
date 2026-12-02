"""Labelled training/evaluation set: daily snapshots of live phishing and legitimate pages.

Phishing pages die within hours, so every candidate is captured the day it is seen:
HTML, final URL, HTTP status, a browser screenshot and the domain's registration date.
Snapshots live under ``data/dataset/`` (``index.db`` plus ``html/`` and ``shots/``) and are
re-scored offline by ``scripts/benchmark.py`` and later weight fitting.
"""
