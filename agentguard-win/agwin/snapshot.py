"""Pre-agent snapshot of the project + simple restore (ag undo) + diffing."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
from pathlib import Path

from .monitor import IGNORE_DIRS


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _walk_files(root: Path):
    root = Path(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in IGNORE_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            try:
                if p.is_symlink():
                    continue
            except OSError:
                continue
            rel = p.relative_to(root).as_posix()
            yield rel, p


def take_snapshot(project: Path | str, dest: Path | str) -> dict:
    """Copy the project to dest/files and write dest/manifest.json."""
    project = Path(project)
    dest = Path(dest)
    files_dir = dest / "files"
    if files_dir.exists():
        shutil.rmtree(files_dir)
    files_dir.mkdir(parents=True, exist_ok=True)
    manifest_files: dict[str, dict] = {}
    for rel, src in _walk_files(project):
        try:
            st = src.stat()
            target = files_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, target)
            digest = _sha256(src)
        except OSError:
            continue
        manifest_files[rel] = {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "sha256": digest}
    manifest = {"project": str(project.resolve()), "files": manifest_files}
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return manifest


def load_manifest(dest: Path | str) -> dict | None:
    p = Path(dest) / "manifest.json"
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def diff_from_snapshot(project: Path | str, dest: Path | str) -> dict:
    """Compare current project against the snapshot manifest by content hash."""
    project = Path(project)
    manifest = load_manifest(dest)
    if manifest is None:
        return {"added": [], "modified": [], "deleted": [], "available": False}
    before = manifest.get("files", {})
    cur: dict[str, tuple[int, str]] = {}
    for rel, p in _walk_files(project):
        try:
            st = p.stat()
            cur[rel] = (st.st_size, _sha256(p))
        except OSError:
            continue
    added, modified, deleted = [], [], []
    for rel, meta in before.items():
        if rel not in cur:
            deleted.append(rel)
        elif cur[rel][1] != meta.get("sha256"):
            modified.append(rel)
    for rel in cur:
        if rel not in before:
            added.append(rel)
    return {"added": sorted(added), "modified": sorted(modified),
            "deleted": sorted(deleted), "available": True}


def restore_files(project: Path | str, dest: Path | str, rels: list[str]) -> dict:
    """Restore (or delete) only the given project-relative paths from a snapshot."""
    project = Path(project)
    dest = Path(dest)
    manifest = load_manifest(dest)
    if manifest is None:
        raise FileNotFoundError("snapshot manifest not found: %s" % dest)
    files = manifest.get("files", {})
    restored = removed = 0
    for raw in rels:
        rel = str(raw).replace("\\", "/").lstrip("/")
        parts = Path(rel).parts
        if not rel or ".." in parts or ":" in rel:
            raise ValueError("unsafe relative path: %s" % raw)
        if rel in files:
            src = Path(dest) / "files" / rel
            if src.exists():
                target = project / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, target)
                restored += 1
        else:
            target = project / rel
            try:
                if target.is_file():
                    target.unlink()
                    removed += 1
            except OSError:
                pass
    return {"restored": restored, "removed": removed}


def restore_snapshot(project: Path | str, dest: Path | str) -> dict:
    """Make the project look exactly like the snapshot (ignored dirs untouched)."""
    project = Path(project)
    dest = Path(dest)
    manifest = load_manifest(dest)
    if manifest is None:
        raise FileNotFoundError("snapshot manifest not found: %s" % dest)
    files_dir = dest / "files"
    files = manifest.get("files", {})
    restored = 0
    for rel, meta in files.items():
        src = files_dir / rel
        if not src.exists():
            continue
        target = project / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
        restored += 1
    removed = 0
    for rel, p in list(_walk_files(project)):
        if rel not in files:
            try:
                p.unlink()
                removed += 1
            except OSError:
                pass
    return {"restored": restored, "removed": removed}
