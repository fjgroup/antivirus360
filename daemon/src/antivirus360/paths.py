from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

_SITE_RE = re.compile(r"^site\d+$")
_LAYERS = ("shadow", "fst")


def resolve_within(path: str | Path, root: str | Path) -> Path:
    """Resuelve ``path`` y exige que quede dentro de ``root`` sin symlinks.

    Comprueba primero los componentes de la ruta sin resolver enlaces para
    detectar symlinks que apunten a otro lugar dentro del mismo ``root``, y
    después exige que el destino real tampoco escape de ``root``. La escritura
    atómica final vuelve a abrir el directorio padre con ``O_NOFOLLOW`` para
    cerrar la ventana TOCTOU entre esta validación y el rename.
    """
    base = Path(root).resolve(strict=False)
    raw = Path(os.path.abspath(str(path)))
    base_abs = Path(os.path.abspath(str(root)))
    if not raw.is_relative_to(base_abs):
        # Si base difiere por symlink del sistema (p. ej. /var -> /private/var),
        # permitimos el caso resuelto solo cuando la cola relativa no contiene symlinks.
        candidate = Path(path).resolve(strict=False)
        try:
            rel_resolved = candidate.relative_to(base)
        except ValueError as exc:
            raise ValueError(f"{path} queda fuera de {root}") from exc
        if raw.is_symlink():
            raise ValueError(f"componente symlink no permitido: {raw}")
        current = base
        for part in rel_resolved.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError(f"componente symlink no permitido: {current}")
            if not current.exists():
                break
        return candidate

    raw_rel = raw.relative_to(base_abs)
    current = base_abs
    for part in raw_rel.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"componente symlink no permitido: {current}")
        if not current.exists():
            break

    candidate = Path(path).resolve(strict=False)
    try:
        relative = candidate.relative_to(base)
    except ValueError as exc:
        raise ValueError(f"{path} queda fuera de {root}") from exc
    current = base
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"componente symlink no permitido: {current}")
        if not current.exists():
            break
    return candidate


@dataclass(frozen=True)
class ResolvedSitePath:
    """A path resolved across ApisCP's BoxFS layout.

    physical: the real path on disk (usually inside shadow/ or fst/).
    view: the matching path in the unified fst/ view.
    logical: path as the customer sees it (relative to the fst root).
    site: site identifier such as ``site12`` (empty when outside a site).
    layer: ``shadow``, ``fst`` or ``other``.
    """

    physical: Path
    view: Path
    logical: str
    site: str
    layer: str

    @property
    def is_site_path(self) -> bool:
        return bool(self.site)


def site_webroots(virtual_root: str | Path = "/home/virtual") -> list[tuple[str, Path]]:
    """Devuelve (siteN, webroot) por sitio, prefiriendo fst sobre shadow."""
    base = Path(virtual_root)
    out: list[tuple[str, Path]] = []
    for site_dir in sorted(base.glob("site*")):
        if not _SITE_RE.match(site_dir.name) or site_dir.is_symlink() or not site_dir.is_dir():
            continue
        for layer in ("fst", "shadow"):
            layer_dir = site_dir / layer
            if layer_dir.is_symlink():
                continue
            www = layer_dir / "var" / "www"
            if not www.is_symlink() and www.is_dir():
                out.append((site_dir.name, www))
                break
    return out


class SitePathResolver:
    def __init__(self, virtual_root: str | Path = "/home/virtual") -> None:
        self.virtual_root = Path(virtual_root).resolve(strict=False)

    def resolve(self, path: str | Path) -> ResolvedSitePath:
        raw = Path(path)
        resolved = raw.resolve(strict=False)
        try:
            relative = resolved.relative_to(self.virtual_root)
        except ValueError:
            return ResolvedSitePath(resolved, resolved, _posix(resolved), "", "other")

        parts = relative.parts
        if len(parts) >= 2 and _SITE_RE.match(parts[0]) and parts[1] in _LAYERS:
            site, layer = parts[0], parts[1]
            tail = Path(*parts[2:]) if len(parts) > 2 else Path()
            view = self.virtual_root / site / "fst" / tail
            logical = "/" + tail.as_posix() if tail.parts else "/"
            return ResolvedSitePath(resolved, view, logical, site, layer)

        return ResolvedSitePath(resolved, resolved, _posix(resolved), "", "other")

    def shadow_to_view(self, path: str | Path) -> Path:
        return self.resolve(path).view

    def view_to_shadow(self, path: str | Path) -> Path:
        resolved = Path(path).resolve(strict=False)
        info = self.resolve(resolved)
        if info.layer != "fst":
            return resolved
        try:
            relative = resolved.relative_to(self.virtual_root / info.site / "fst")
        except ValueError:
            return resolved
        return self.virtual_root / info.site / "shadow" / relative

    @staticmethod
    def is_within(path: str | Path, root: str | Path) -> bool:
        """True when path is canonically inside root (symlink-safe)."""
        candidate = Path(path).resolve(strict=False)
        base = Path(root).resolve(strict=False)
        try:
            candidate.relative_to(base)
        except ValueError:
            return False
        return True


def _posix(path: Path) -> str:
    return path.as_posix()
