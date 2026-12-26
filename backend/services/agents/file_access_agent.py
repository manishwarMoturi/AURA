"""File Access Analysis Agent (FR-19): files copied to removable media, after-hours
copies and file-extension CLASSES vs the employee's own history. File names, paths,
contents and sensitivity are not observed and are never claimed."""

from backend.services.agents.base import BaseAgent

EXTENSION_CLASS = {
    "document": (".doc", ".docx", ".pdf", ".txt", ".rtf", ".odt"),
    "spreadsheet": (".xls", ".xlsx", ".csv", ".ods"),
    "presentation": (".ppt", ".pptx", ".odp"),
    "image": (".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff"),
    "archive": (".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"),
    "executable": (".exe", ".dll", ".bat", ".msi", ".ps1", ".sh", ".com"),
}


def extension_class(ext: str) -> str:
    e = (ext or "").lower()
    e = e if e.startswith(".") else "." + e
    return next((c for c, exts in EXTENSION_CLASS.items() if e in exts), "other")


class FileAccessAgent(BaseAgent):
    name = "file_access"
    title = "Removable-media file activity"
    primary_stream = "file"
    ueba_metrics = ("removable_media_file_copies",)
    caveat = ("Copying files to removable media can be part of normal work; file contents and sensitivity are not "
              "observed.")

    def extra_facts(self, ctx):
        ev = ctx.analysis.get("file_evidence") or {}
        out = []
        if ev.get("after_hours_file_copies") is not None:
            out.append({"key": "file_access.evidence.after_hours_file_copies", "kind": "evidence_count",
                        "metric": "after_hours_file_copies", "value": float(ev["after_hours_file_copies"]),
                        "unit": "count", "direction": "not_compared"})
        classes = {}
        for ext, n in (ev.get("extension_counts") or {}).items():
            c = extension_class(ext)
            classes[c] = classes.get(c, 0) + int(n)
        for c in sorted(classes):
            out.append({"key": f"file_access.class.{c}", "kind": "extension_class", "metric": f"files_{c}",
                        "value": float(classes[c]), "unit": "count", "direction": "not_compared"})
        return out
