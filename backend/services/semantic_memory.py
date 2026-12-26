"""
Semantic behavioral memory with the local all-MiniLM-L6-v2 model.

* The model is loaded ONCE per process (class-level cache), CPU only,
  local_files_only=True (no download).
* Summaries are deterministic templates over daily AGGREGATES. They hold
  no user IDs, names, e-mail addresses, recipient domains, URLs, file names,
  e-mail bodies or file contents. Counts are put into fixed qualitative
  bands, so the text describes the behaviour pattern rather than exact
  numbers, which MiniLM handles poorly.
* Embeddings are L2-normalised 384-d vectors (cosine = dot product).
* Retrieval is always filtered by source dataset, by an activity date
  strictly before the evaluated day, and by scope/permission (see the
  repository / match_behavioral_memory). Similarity is reported on its own
  and is never mixed into classification or anomaly scores.
"""

from __future__ import annotations

import json
import threading
from datetime import date

import numpy as np

from backend.core.config import (
    EMBEDDING_MODEL_VERSION, FEATURE_EXTRACTION_VERSION, MINILM_DIR, SOURCE_DATASET_R42, SUMMARY_TEMPLATE_VERSION,
)
from backend.core.access import AccessContext
from backend.database.repositories import AuraRepository, _ts, effective_feedback_cutoff

DAY_NAMES = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]


def band(n, cuts=(0, 2, 5, 20), words=("no", "one", "a few", "several", "many")) -> str:
    """Map a count onto a fixed qualitative band (deterministic)."""
    if n is None:
        return "unknown"
    n = int(n)
    if n <= cuts[0]:
        return words[0]
    if n == 1:
        return words[1]
    if n <= cuts[2]:
        return words[2]
    if n <= cuts[3]:
        return words[3]
    return words[4]


def part(n) -> str:
    """Band for 'N of them' / 'N after hours' phrases ('none' instead of 'no')."""
    return band(n, words=("none", "one", "a few", "several", "many"))


def web_band(n) -> str:
    if n is None:
        return "unknown"
    n = int(n)
    return ("no" if n == 0 else "light" if n <= 20 else "moderate" if n <= 60 else "heavy" if n <= 150
            else "very heavy")


def _ev(row, key):
    v = row.get(key)
    if isinstance(v, str):
        v = json.loads(v)
    return v


EXT_GROUPS = {".doc": "document", ".docx": "document", ".pdf": "document", ".txt": "text",
              ".xls": "spreadsheet", ".xlsx": "spreadsheet", ".jpg": "image", ".png": "image",
              ".zip": "archive", ".exe": "executable"}


def cap(text: str) -> str:
    """Upper-case the first letter only (str.capitalize would lower-case 'USB')."""
    return text[:1].upper() + text[1:]


def qty(n, singular: str, plural: str | None = None) -> str:
    """'one logon', 'a few logons', 'no logons' (deterministic band + correct number)."""
    plural = plural or singular + "s"
    w = band(n)
    return f"{w} {singular if w == 'one' else plural}"


def build_summary(row: dict) -> str:
    """Deterministic, PII-minimised daily behaviour summary (template v1.2).

    Routine absences of rare activity (no USB, no file copies, no special web
    categories, no unseen domains) are omitted so they do not dominate the
    embedding; a stream that was NOT ingested is always stated explicitly
    ("... activity not available"), so missing data is never mistaken for zero.
    """
    comp = row.get("data_completeness") or {}
    d = date.fromisoformat(str(row["activity_date"])[:10])
    parts = [f"{'Weekend' if d.weekday() >= 5 else 'Weekday'} activity."]

    if comp.get("logon"):
        lc, ah = row.get("logon_count") or 0, row.get("after_hours_logon") or 0
        if lc == 0:
            parts.append("No logons.")
        else:
            parts.append(f"{cap(qty(lc, 'logon'))}"
                         + (f", {part(ah)} outside working hours." if ah else ", all during working hours."))
            pcs = row.get("distinct_pcs") or 0
            if pcs > 1:
                parts.append(f"Used {band(pcs)} different computers.")
    else:
        parts.append("Logon activity not available.")

    if comp.get("device"):
        uc, uah = row.get("usb_connect") or 0, row.get("usb_connect_after_hours") or 0
        if uc:
            parts.append(f"{cap(qty(uc, 'removable USB device connection'))}"
                         + (f", {part(uah)} after hours." if uah else ", during working hours."))
    else:
        parts.append("Device activity not available.")

    fe = _ev(row, "file_evidence") if comp.get("file") else None
    if fe is not None:
        n = fe.get("removable_media_file_copies", 0)
        if n:
            kinds = sorted({EXT_GROUPS.get(e, "other") for e in (fe.get("extension_counts") or {})})
            fah = fe.get("after_hours_file_copies", 0)
            parts.append(f"{cap(qty(n, 'file'))} copied to removable media ({', '.join(kinds)})"
                         + (f", {part(fah)} after hours." if fah else "."))
    else:
        parts.append("File activity not available.")

    if comp.get("http"):
        hv = row.get("http_visits") or 0
        if hv == 0:
            parts.append("No web browsing.")
        else:
            hah = row.get("http_after_hours") or 0
            parts.append(f"{cap(web_band(hv))} web browsing"
                         + (f", {qty(hah, 'visit')} after hours." if hah else ", all during working hours."))
            cats = [(row.get("http_job_sites") or 0, "job-search site visit"),
                    (row.get("http_cloud_storage") or 0, "cloud-storage site visit"),
                    (row.get("http_leak_sites") or 0, "leak-related site visit")]
            hits = [qty(c, name) for c, name in cats if c > 0]
            if hits:
                parts.append("Includes " + ", ".join(hits) + ".")
    else:
        parts.append("Web activity not available.")

    ee = _ev(row, "email_evidence") if comp.get("email") else None
    if ee is not None:
        n = ee.get("emails_sent", 0)
        if n == 0:
            parts.append("No emails sent.")
        else:
            bits = [qty(n, "email") + " sent"]
            ext = ee.get("external_recipient_count", 0)
            bits.append(qty(ext, "external recipient") if ext else "internal recipients only")
            if ee.get("attachment_count", 0):
                bits.append(qty(ee["attachment_count"], "attachment"))
            if ee.get("after_hours_email_count", 0):
                bits.append(f"{part(ee['after_hours_email_count'])} after hours")
            parts.append(cap(", ".join(bits)) + ".")
            nd = ee.get("new_external_domain_count", 0)
            if nd:
                parts.append(f"Emailed {qty(nd, 'previously unseen external domain')}.")
    else:
        parts.append("Email activity not available.")
    return " ".join(parts)


class SemanticMemory:
    _model = None
    _lock = threading.Lock()
    load_seconds: float | None = None

    def __init__(self, repo: AuraRepository | None = None, source_dataset: str = SOURCE_DATASET_R42):
        self.repo = repo
        self.source_dataset = source_dataset

    @classmethod
    def model(cls):
        if cls._model is None:
            with cls._lock:
                if cls._model is None:
                    import time
                    from sentence_transformers import SentenceTransformer
                    t0 = time.perf_counter()
                    cls._model = SentenceTransformer(str(MINILM_DIR), device="cpu", local_files_only=True)
                    cls.load_seconds = time.perf_counter() - t0
        return cls._model

    def embed(self, texts: list[str], batch_size: int = 64) -> np.ndarray:
        emb = self.model().encode(texts, batch_size=batch_size, normalize_embeddings=True,
                                  convert_to_numpy=True, show_progress_bar=False)
        return emb.astype(np.float32)

    def build_memory_rows(self, daily_rows: list[dict]) -> list[dict]:
        summaries = [build_summary(r) for r in daily_rows]
        emb = self.embed(summaries)
        out = []
        for r, s, e in zip(daily_rows, summaries, emb):
            refs = r.get("supporting_event_refs")
            if isinstance(refs, str):
                refs = json.loads(refs)
            out.append({
                "employee_id": r["employee_id"], "activity_date": str(r["activity_date"])[:10], "summary": s,
                "embedding": e.tolist(),
                "evidence_refs": {"daily_activity_date": str(r["activity_date"])[:10],
                                  "feature_extraction_version": r.get("feature_extraction_version"),
                                  "event_counts": {k: v.get("n") for k, v in (refs or {}).items() if isinstance(v, dict)}},
                "feature_extraction_version": r.get("feature_extraction_version") or FEATURE_EXTRACTION_VERSION,
                "embedding_model_version": EMBEDDING_MODEL_VERSION,
                "summary_template_version": SUMMARY_TEMPLATE_VERSION,
            })
        return out

    def store(self, daily_rows: list[dict]) -> int:
        rows = self.build_memory_rows(daily_rows)
        return self.repo.upsert_memories(rows)

    def find_similar(self, query_row_or_text, *, before_date, scope: str = "same_employee",
                     employee_id: str | None = None, k: int = 5, access: AccessContext | None = None,
                     feedback_cutoff=None, feature_extraction_version: str = FEATURE_EXTRACTION_VERSION) -> list[dict]:
        """Similar earlier activity (semantic similarity only, never a threat score).

        * Records on or after `before_date` are excluded (DB-side and again here).
        * Reviewed outcomes are attached only if the feedback was recorded
          before the cutoff, which is never later than the start (UTC) of the
          evaluated day. See effective_feedback_cutoff().
        * Only records with the same embedding model, summary template and
          feature extraction version are compared.
        * `access` is the end user the backend is acting for. The secret key
          bypasses RLS, so the user's permissions are checked here before the
          RPC runs (the RPC checks again for JWT callers)."""
        access = access or AccessContext.service()
        access.require_scope(scope, self.source_dataset)
        text = query_row_or_text if isinstance(query_row_or_text, str) else build_summary(query_row_or_text)
        q = self.embed([text])[0]
        res = self.repo.match_memories(
            q.tolist(), source_dataset=self.source_dataset, before_date=before_date,
            embedding_model_version=EMBEDDING_MODEL_VERSION, summary_template_version=SUMMARY_TEMPLATE_VERSION,
            feature_extraction_version=feature_extraction_version, scope=scope, employee_id=employee_id, k=k,
            feedback_cutoff=feedback_cutoff)
        bd = str(before_date)[:10]
        cutoff = effective_feedback_cutoff(before_date, feedback_cutoff)
        out = []
        for r in res:
            if str(r["activity_date"])[:10] >= bd:      # defence in depth: never current/future records
                continue
            if r.get("reviewed_at") and _ts(r["reviewed_at"]) >= cutoff:   # never later feedback
                r["review_outcome"], r["reviewed_at"] = None, None
                if scope == "reviewed_incidents":
                    continue
            r["similarity"] = round(float(r["similarity"]), 4)
            r.pop("embedding", None)
            out.append(r)
        return out
