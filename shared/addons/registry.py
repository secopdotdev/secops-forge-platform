"""Addon discovery — filename convention (`*_addon.py` under ADDON_ROOTS) plus the legacy package scan.
A module with no ADDON is skipped silently (not every module in an addon package is itself an addon
— e.g. shared helper modules that live alongside addon modules in the same directory).
"""
from __future__ import annotations

import importlib
import importlib.util
import logging
import pkgutil
import sys
from pathlib import Path
from types import ModuleType

from .spec import AddonSpec

LOG = logging.getLogger(__name__)

# shared/addons/registry.py -> repo root. Works in the shipped dist trees too: they are a
# source-tree copy plus a .pth, never pip-installed (installer/package.ps1), which is why
# discovery is a filename scan and not importlib.metadata entry points.
REPO_ROOT = Path(__file__).resolve().parents[2]
ADDON_ROOTS: tuple[str, ...] = (
    "investigations", "kpi-reporting", "incident-response", "utilities", "shared/hunt/addons",
)
_SYNTHETIC_PREFIX = "forge_addon_files"


class DuplicateAddonIdError(ValueError):
    """Two addon modules declare the same AddonSpec.id."""


def _dedupe(addons: list[tuple[AddonSpec, str]]) -> tuple[AddonSpec, ...]:
    by_id: dict[str, str] = {}
    for addon, origin in addons:
        if addon.id in by_id:
            raise DuplicateAddonIdError(
                f"addon id {addon.id!r} declared by both {by_id[addon.id]} and {origin}")
        by_id[addon.id] = origin
    return tuple(a for a, _ in addons)


def load_addon_module(path: Path, root: Path = REPO_ROOT) -> ModuleType:
    """Import one *_addon.py. Package dirs import by dotted name (so existing
    `from investigations.x_addon import ...` identities are preserved); hyphenated,
    non-package dirs import under a synthetic, collision-free module name."""
    path = path.resolve()
    rel_dir = path.parent.relative_to(root.resolve())
    if (path.parent / "__init__.py").exists() and all(p.isidentifier() for p in rel_dir.parts):
        return importlib.import_module(".".join((*rel_dir.parts, path.stem)))
    name = ".".join((_SYNTHETIC_PREFIX, *(p.replace("-", "_") for p in rel_dir.parts), path.stem))
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot build import spec for {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def discover_addon_tree(
    root: Path = REPO_ROOT, dirs: tuple[str, ...] = ADDON_ROOTS, *, strict: bool = False,
) -> tuple[AddonSpec, ...]:
    found: list[tuple[AddonSpec, str]] = []
    for d in dirs:
        for path in sorted((root / d).glob("*_addon.py")):
            try:
                module = load_addon_module(path, root)
            except Exception as exc:
                if strict:
                    raise
                LOG.warning("discover_addon_tree: skipping %s — import failed: %s", path, exc)
                continue
            addon = getattr(module, "ADDON", None)
            if isinstance(addon, AddonSpec):
                found.append((addon, str(path.relative_to(root))))
            elif strict:
                raise ImportError(f"{path} has no module-level ADDON = AddonSpec(...)")
    return _dedupe(found)


def discover_addons(*package_names: str) -> tuple[AddonSpec, ...]:
    found: list[tuple[AddonSpec, str]] = []
    for package_name in package_names:
        try:
            package = importlib.import_module(package_name)
        except Exception as exc:
            LOG.warning("discover_addons: skipping package %r — import failed: %s", package_name, exc)
            continue
        if not hasattr(package, "__path__"):
            continue
        for _finder, name, _is_pkg in pkgutil.iter_modules(package.__path__, prefix=f"{package_name}."):
            try:
                module = importlib.import_module(name)
            except Exception as exc:
                LOG.warning("discover_addons: skipping module %r — import failed: %s", name, exc)
                continue
            addon = getattr(module, "ADDON", None)
            if isinstance(addon, AddonSpec):
                found.append((addon, name))
    return _dedupe(found)
