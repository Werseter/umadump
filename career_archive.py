from __future__ import annotations

import gzip
import hashlib
import json
import re
from collections.abc import Buffer
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from threading import Event
from typing import Any, TYPE_CHECKING

from career_log import CareerLogManager, CareerLogObservation, career_command_menu
from logger import logger
from update_check import CURRENT_VERSION

if TYPE_CHECKING:
    from extractors.career import CareerDataExtractionData

type CareerArchiveIdentity = dict[str, int | str]

CAREER_ARCHIVE_OUTPUT_FOLDER = Path("career_data")
SEALED_CAREER_FORMAT = "umadump-career-jsonl"
SEALED_CAREER_FORMAT_VERSION = 1
_TURN_SNAPSHOT_FILE_RE = re.compile(r"turn_(?P<turn>\d+)(?:_(?P<revision>\d+))?\.json$")
_SEALED_FINAL_RECORDS = (("log", "log.json"), ("events", "events.json"), ("veteran", "veteran.json"))


@dataclass(frozen=True)
class CareerArchiveSnapshot:
    """One immutable career observation, ordered within its turn."""

    key: str
    turn: int
    identity: CareerArchiveIdentity
    payload: dict[str, Any]
    log_observation: CareerLogObservation | None = None
    finalized_veteran: dict[str, Any] | None = None


def _write_json_file(name: str, output_path: Path, payload: Any) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pretty_json = json.dumps(payload, indent=2, ensure_ascii=False)
    output_path.write_text(pretty_json, encoding="utf-8")
    logger.info("%s: wrote JSON to %s", name, output_path)


def career_archive_identity(data: CareerDataExtractionData) -> CareerArchiveIdentity:
    """Extract the persistent run identity without decoding a turn payload."""

    chara = data.career.fields.character.contents.fields
    identity: CareerArchiveIdentity = {
        "single_mode_chara_id": int(chara.id.value),
        "card_id": int(chara.cardId.value),
        "scenario_id": int(chara.scenarioId.value),
        "route_id": int(chara.routeId.value),
        "start_time": data.start_time,
    }
    if not identity["start_time"]:
        identity["fallback_career_pointer_address"] = f"0x{data.career_ptr.address:X}"
    return identity


def _career_archive_key(identity: CareerArchiveIdentity, *, fallback_address: int) -> str:
    """Build a readable path-safe directory name from a persistent identity."""

    start_time = str(identity["start_time"])
    safe_start_time = re.sub(r"[^A-Za-z0-9]+", "_", start_time).strip("_")
    if not safe_start_time:
        safe_start_time = f"unknown_start_{fallback_address:X}"
        logger.warning("Career start_time is unavailable; using archive fallback %s", safe_start_time)
    canonical_json = json.dumps(identity, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    buffer: Buffer = canonical_json.encode("utf-8")
    identity_hash = hashlib.sha256(buffer).hexdigest()[:10]
    return (f"{safe_start_time}--smc-{identity['single_mode_chara_id']}--card-{identity['card_id']}"
            f"--scenario-{identity['scenario_id']}--{identity_hash}")


def career_archive_descriptor(data: CareerDataExtractionData) -> tuple[str, CareerArchiveIdentity]:
    identity = career_archive_identity(data)
    return _career_archive_key(identity, fallback_address=data.career_ptr.address), identity


def _career_payload_hash(payload: Any) -> str:
    """Hash JSON values and key order independently of whitespace formatting."""

    canonical_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    buffer: Buffer = canonical_json.encode("utf-8")
    return hashlib.sha256(buffer).hexdigest()


def _career_payload_matches(output_path: Path, expected_hash: str) -> bool:
    try:
        payload = json.loads(output_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return _career_payload_hash(payload) == expected_hash


def _career_manifest(identity: CareerArchiveIdentity) -> dict[str, Any]:
    """Describe the archive without duplicating API response fields."""

    return {
        "archive_type": "umadump-career",
        "created_utc": datetime.now(UTC).isoformat(),
        "dumper_version": CURRENT_VERSION,
        "identity": identity,
        "snapshot_phase": "career_observation",
        "snapshot_file_pattern": "turns/turn_{turn:03d}_{revision:03d}.json",
        "payload_format": "single_mode_load_response.data",
        "log_file": "log.json",
        "event_timeline_file": "events.json",
        "finalized_veteran_file": "veteran.json",
    }


def load_career_manifest(career_folder: Path, expected_identity: CareerArchiveIdentity) -> dict[str, Any]:
    """Load an archive manifest and reject identity collisions without migration."""

    manifest_path = career_folder / "manifest.json"
    if not manifest_path.exists():
        raise RuntimeError(f"Career archive manifest is missing: {manifest_path}")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Career archive manifest is unreadable: {manifest_path}") from exc
    if not isinstance(manifest, dict):
        raise RuntimeError(f"Career archive identity collision: {career_folder}")
    archive_type = manifest.get("archive_type")
    identity = manifest.get("identity")
    if archive_type != "umadump-career" or identity != expected_identity:
        raise RuntimeError(f"Career archive identity collision: {career_folder}")
    return manifest


def ensure_career_manifest(career_folder: Path, identity: CareerArchiveIdentity) -> dict[str, Any]:
    """Create an archive manifest once and never rewrite existing evidence."""

    manifest_path = career_folder / "manifest.json"
    if manifest_path.exists():
        return load_career_manifest(career_folder, identity)
    manifest = _career_manifest(identity)
    _write_json_file("career archive manifest", manifest_path, manifest)
    return manifest


def _write_immutable_career_payload(archive_key: str, label: str, output_path: Path, payload: dict[str, Any]) -> bool:
    """Write first-seen evidence and retain it if a later view conflicts."""

    payload_hash = _career_payload_hash(payload)
    if output_path.exists():
        if _career_payload_matches(output_path, payload_hash):
            logger.debug("career_data: %s is unchanged; retaining %s", label, output_path)
        else:
            logger.warning("career_data: %s changed after its first capture; retaining %s", label, output_path)
        return False
    _write_json_file(f"career_data[{archive_key}] {label}", output_path, payload)
    return True


def _turn_snapshots(turns_folder: Path) -> list[tuple[int, int, Path]]:
    """Return every turn snapshot as (turn, revision, path), in observation order."""

    if not turns_folder.is_dir():
        return []

    snapshots: list[tuple[int, int, Path]] = []
    for output_path in turns_folder.iterdir():
        match = _TURN_SNAPSHOT_FILE_RE.fullmatch(output_path.name)
        if match is not None and output_path.is_file():
            snapshots.append((int(match["turn"]), int(match["revision"] or 0), output_path))

    return sorted(snapshots)


def _turn_snapshot_paths(turns_folder: Path, turn: int) -> list[tuple[int, Path]]:
    """Return existing snapshots for one turn, ordered by their observation revision."""

    return [(revision, path) for number, revision, path in _turn_snapshots(turns_folder) if number == turn]


def _next_turn_snapshot_path(turns_folder: Path, turn: int, payload: dict[str, Any]) -> Path | None:
    """Retain a duplicate or allocate the next immutable same-turn revision."""

    snapshots = _turn_snapshot_paths(turns_folder, turn)
    if not snapshots:
        return turns_folder / f"turn_{turn:03d}_000.json"

    latest_revision, latest_path = snapshots[-1]
    if _career_payload_matches(latest_path, _career_payload_hash(payload)):
        logger.debug("career_data: turn %d revision %d is unchanged; retaining %s", turn, latest_revision, latest_path)
        return None

    revision = latest_revision + 1
    output_path = turns_folder / f"turn_{turn:03d}_{revision:03d}.json"
    logger.debug("career_data: turn %d changed after revision %d; writing %s", turn, latest_revision, output_path)
    return output_path


def _save_finalized_veteran(folder: Path, finalized_veteran: dict[str, Any]) -> bool:
    """Write veteran.json when it is new or changed; return whether it was written."""

    path = folder / "veteran.json"
    if path.exists() and _career_payload_matches(path, _career_payload_hash(finalized_veteran)):
        return False

    _write_json_file("career veteran", path, finalized_veteran)
    return True


def sealed_career_path(career_folder: Path) -> Path:
    """The sealed copy of a finished career: one gzipped JSON Lines file named after its folder."""

    return career_folder.with_name(f"{career_folder.name}.jsonl.gz")


def seal_career_archive(career_folder: Path) -> Path:
    """Write the whole career as one gzipped JSON Lines file, rebuilt from the folder, which stays as it is.

    One record per line: the manifest, every turn snapshot in observation order, then the final log, event timeline and
    veteran. Payloads are stored unchanged under ``data``.
    """

    manifest = json.loads((career_folder / "manifest.json").read_text(encoding="utf-8"))
    snapshots = _turn_snapshots(career_folder / "turns")
    records: list[dict[str, Any]] = [{"type": "manifest", "format": SEALED_CAREER_FORMAT,
                                      "format_version": SEALED_CAREER_FORMAT_VERSION, "sealed_by": CURRENT_VERSION,
                                      "snapshots": len(snapshots), "last_turn": snapshots[-1][0] if snapshots else None,
                                      "data": manifest}]

    for turn, revision, path in snapshots:
        records.append({"type": "turn", "turn": turn, "revision": revision,
                        "data": json.loads(path.read_text(encoding="utf-8"))})

    for record_type, name in _SEALED_FINAL_RECORDS:
        if (path := career_folder / name).exists():
            records.append({"type": record_type, "data": json.loads(path.read_text(encoding="utf-8"))})

    lines = "".join(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n" for record in records)
    sealed = sealed_career_path(career_folder)
    temporary = sealed.with_name(sealed.name + ".tmp")
    temporary.write_bytes(gzip.compress(lines.encode("utf-8"), compresslevel=6, mtime=0))
    temporary.replace(sealed)
    logger.info("career_data[%s]: sealed %d records to %s", career_folder.name, len(records), sealed)
    return sealed


@dataclass
class CareerSealCounts:
    sealed: int = 0
    already_sealed: int = 0
    unfinished: int = 0
    older_format: int = 0
    failed: int = 0


def seal_finished_careers(career_data: Path, stop: Event | None = None) -> CareerSealCounts:
    """Seal each finished career under ``career_data`` that has no sealed file yet."""

    counts = CareerSealCounts()
    if not career_data.is_dir():
        logger.warning("No careers to compress: %s is not a folder", career_data)
        return counts

    folders = sorted(path for path in career_data.iterdir() if (path / "manifest.json").is_file())
    for index, folder in enumerate(folders):
        if stop is not None and stop.is_set():
            logger.info("Stopped compressing careers; %d left unchecked", len(folders) - index)
            break

        try:
            manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
            if not isinstance(manifest, dict) or manifest.get("archive_type") != "umadump-career":
                counts.older_format += 1
            elif not (folder / "veteran.json").is_file():
                counts.unfinished += 1
            elif sealed_career_path(folder).exists():
                counts.already_sealed += 1
            else:
                seal_career_archive(folder)
                counts.sealed += 1
        except (OSError, ValueError) as exc:
            logger.warning("career_data[%s]: could not compress: %s", folder.name, exc)
            counts.failed += 1

    logger.info("Compressed %d finished careers in %s; %d already compressed, %d unfinished (no veteran.json), "
                "%d older archives, %d failed", counts.sealed, career_data, counts.already_sealed, counts.unfinished,
                counts.older_format, counts.failed)
    return counts


def write_career_archive_snapshot(output_folder: Path, key: str, snapshot: CareerArchiveSnapshot) -> None:
    """Persist a career observation without overwriting prior evidence; seal the career once it has its veteran.

    The veteran is the career's last step, so careers interrupted before it are never sealed.
    """

    career_folder = output_folder / key
    if not career_folder.exists() and sealed_career_path(career_folder).exists():
        logger.debug("career_data[%s]: sealed and its folder removed; not recreating it", key)
        return

    ensure_career_manifest(career_folder, snapshot.identity)
    written = False
    output_path = _next_turn_snapshot_path(career_folder / "turns", snapshot.turn, snapshot.payload)
    if output_path is not None:
        written = _write_immutable_career_payload(key, f"turn {snapshot.turn}", output_path, snapshot.payload)

    if snapshot.log_observation is not None:
        written |= CareerLogManager.write(career_folder, snapshot.log_observation,
                                          career_command_menu(snapshot.payload))

    if snapshot.finalized_veteran is not None:
        written |= _save_finalized_veteran(career_folder, snapshot.finalized_veteran)
        if written or not sealed_career_path(career_folder).exists():
            seal_career_archive(career_folder)
