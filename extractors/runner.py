"""Extractor preflight, source-read validation, persistence, and per-run bookkeeping."""
from __future__ import annotations

import json
import re
import time
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional, TYPE_CHECKING, cast as type_cast

from logger import logger
from memory import InconsistentMemoryReadError, MemoryReadObservation, MemoryReader, TransientMemoryReadError
from schema_validation import RuntimeTypeMetadataHandleMismatchError, TransientRuntimeValidationError
from .common import ExtractorFingerprint, FingerprintableExtractionData

if TYPE_CHECKING:
    from main import Extractor


def write_json_file(name: str, output_path: Path, payload: Any) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    pretty_json = json.dumps(payload, indent=2, ensure_ascii=False)
    output_path.write_text(pretty_json, encoding="utf-8")
    logger.info("%s: wrote JSON to %s", name, output_path)


def _write_multi_output_json(output_folder: Path, key: str, payload: Any) -> None:
    output_path = output_folder / f"{key}.json"
    write_json_file(f"{output_folder.name}[{key}]", output_path, payload)


@dataclass(frozen=True)
class PreparedExtractorRun:
    """Resolved input, shallow change key and source reads for one extraction attempt."""

    extractor: Extractor[Any, Any, Any]
    extraction_data: FingerprintableExtractionData
    fingerprint: ExtractorFingerprint
    reader: MemoryReader
    observation: Optional[MemoryReadObservation]


@dataclass
class ExtractorPassSkips:
    """Routine skipped extractors, reported once after a completed pass."""

    unavailable: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)

    def log(self) -> None:
        groups = []
        if self.unchanged:
            groups.append(f"unchanged=[{', '.join(self.unchanged)}]")
        if self.unavailable:
            groups.append(f"unavailable=[{', '.join(self.unavailable)}]")
        if groups:
            logger.debug("Extractor pass skips: %s", "; ".join(groups))


@dataclass
class ExtractorTimings:
    """Seconds per extractor phase within one pass, reported as one debug line."""

    seconds: dict[str, dict[str, float]] = field(default_factory=dict)

    def add(self, name: str, phase: str, seconds: float) -> None:
        phases = self.seconds.setdefault(name, {})
        phases[phase] = phases.get(phase, 0.0) + seconds

    @contextmanager
    def measure(self, name: str, phase: str) -> Iterator[None]:
        started = time.perf_counter()
        try:
            yield
        finally:
            self.add(name, phase, time.perf_counter() - started)

    def __str__(self) -> str:
        spent = []
        for name, phases in self.seconds.items():
            shown = [f"{phase} {seconds:.2f}s" for phase, seconds in phases.items() if seconds >= 0.005]
            if shown:
                spent.append(f"{name} {', '.join(shown)}")
        return "; ".join(spent) or "every phase under 5ms"


def _phase(timings: Optional[ExtractorTimings], name: str, phase: str) -> AbstractContextManager[None]:
    return timings.measure(name, phase) if timings is not None else nullcontext()


METADATA_HANDLE_MISMATCH_QUARANTINE_THRESHOLD = 3


@dataclass
class ExtractionRunState:
    fingerprints: dict[str, ExtractorFingerprint] = field(default_factory=dict)
    metadata_handle_mismatch_streaks: dict[str, int] = field(default_factory=dict)
    deferral_reasons: set[str] = field(default_factory=set)  # reasons reported since the last undeferred pass
    deferral_count: int = 0
    rejected: set[str] = field(default_factory=set)  # extractors whose reads the latest pass rejected as transient
    skip_reasons: dict[str, set[str]] = field(default_factory=dict)  # per extractor, until it decodes or is unavailable

    def note_skip(self, name: str, reason: str) -> bool:
        """Return whether a skipped extraction's reason is new to this extractor's stretch of skips."""
        reasons = self.skip_reasons.setdefault(name, set())
        if reason in reasons:
            return False
        reasons.add(reason)
        return True

    def end_skips(self, name: str) -> None:
        self.skip_reasons.pop(name, None)

    def note_deferral(self, reason: str) -> bool:
        """Count a deferred pass; return whether its reason is new to this stretch and worth reporting."""
        self.deferral_count += 1
        if reason in self.deferral_reasons:
            return False
        self.deferral_reasons.add(reason)
        return True

    def end_deferral(self) -> None:
        if self.deferral_count > 1:
            logger.info("Extractor passes resumed after %d deferred passes (%s)",
                        self.deferral_count, "; ".join(sorted(self.deferral_reasons)))
        self.deferral_reasons.clear()
        self.deferral_count = 0

    def note_metadata_handle_mismatch(self, name: str) -> int:
        failures = self.metadata_handle_mismatch_streaks.get(name, 0) + 1
        self.metadata_handle_mismatch_streaks[name] = failures
        return failures

    def clear_metadata_handle_mismatch(self, name: str) -> None:
        self.metadata_handle_mismatch_streaks.pop(name, None)

    def should_run(self, name: str, fingerprint: ExtractorFingerprint) -> bool:
        return self.fingerprints.get(name) != fingerprint

    def record(self, name: str, fingerprint: ExtractorFingerprint) -> None:
        self.fingerprints[name] = fingerprint


def _log_transient(message: str, name: str,
                   error: TransientMemoryReadError | TransientRuntimeValidationError) -> None:
    """Report confirmed byte changes at DEBUG and other transient failures at WARNING."""
    log = logger.debug if isinstance(error, InconsistentMemoryReadError) else logger.warning
    log(message, name, error)


def _deferral_reason(name: str, error: TransientMemoryReadError | TransientRuntimeValidationError) -> str:
    """Name a rejection by extractor and message, ignoring the addresses and counts that change between passes."""
    return f"{name}: {re.sub(r'0x[0-9A-Fa-f]+|\d+', '#', str(error))}"


@contextmanager
def _observe_extraction_reads(reader: MemoryReader, previous: Optional[MemoryReadObservation] = None) \
        -> Iterator[Optional[MemoryReadObservation]]:
    """Observe reads and recheck failed type guards before mismatch classification."""
    with reader.observe_reads(previous) as observation:
        try:
            yield observation
        except RuntimeTypeMetadataHandleMismatchError:
            if observation is not None:
                observation.validate()
            raise


def prepare_extractor_runs(
        reader: MemoryReader,
        extractors: tuple[Extractor[Any, Any, Any], ...],
        data: Any,
        state: Optional[ExtractionRunState],
        skips: Optional[ExtractorPassSkips] = None,
        timings: Optional[ExtractorTimings] = None) -> tuple[PreparedExtractorRun, ...]:
    """Prepare one pass; transients defer it while persistent type mismatches are isolated."""
    prepared_runs: list[PreparedExtractorRun] = []
    if state is not None:
        state.rejected.clear()
    for extractor in extractors:
        try:
            with _phase(timings, extractor.name, "prepare"):
                with _observe_extraction_reads(reader) as observation:
                    maybe_extraction_data = extractor.resolve(data)
                    if maybe_extraction_data is None:
                        if state is not None:
                            state.clear_metadata_handle_mismatch(extractor.name)
                            state.end_skips(extractor.name)
                        if skips is not None:
                            skips.unavailable.append(extractor.name)
                        continue
                    extraction_data = type_cast(FingerprintableExtractionData, maybe_extraction_data)
                    fingerprint = extraction_data.fingerprint()
                if observation is not None:
                    observation.validate()
        except RuntimeTypeMetadataHandleMismatchError as exc:
            failures = state.note_metadata_handle_mismatch(extractor.name) if state is not None else 1
            if failures < METADATA_HANDLE_MISMATCH_QUARANTINE_THRESHOLD:
                logger.warning(
                        "%s: type metadata mismatch (%d/%d); extractor pass deferred: %s",
                        extractor.name, failures, METADATA_HANDLE_MISMATCH_QUARANTINE_THRESHOLD, exc)
                return ()
            if failures == METADATA_HANDLE_MISMATCH_QUARANTINE_THRESHOLD:
                logger.error(
                        "%s: type metadata mismatch persisted across %d prechecks; "
                        "quarantining extractor until it recovers: %s",
                        extractor.name, METADATA_HANDLE_MISMATCH_QUARANTINE_THRESHOLD, exc)
            else:
                logger.debug("%s: quarantined type metadata mismatch persists: %s", extractor.name, exc)
            continue
        except (TransientMemoryReadError, TransientRuntimeValidationError) as exc:
            # Each reason warns once per stretch of deferred passes (the game at its title screen, say).
            if state is None or state.note_deferral(_deferral_reason(extractor.name, exc)):
                _log_transient("%s: transient memory state; extractor pass deferred: %s", extractor.name, exc)
            else:
                logger.debug("%s: transient memory state; extractor pass deferred again: %s", extractor.name, exc)
            if state is not None:
                state.rejected.update(deferred.name for deferred in extractors)
            return ()
        except Exception:
            logger.exception("Error preparing extractor %s", extractor.name)
            continue
        if state is not None:
            state.clear_metadata_handle_mismatch(extractor.name)
        if _skip_unchanged_extractor(extractor.name, fingerprint, state, skips):
            continue
        prepared_runs.append(PreparedExtractorRun(extractor, extraction_data, fingerprint, reader, observation))
    if state is not None:
        state.end_deferral()
    return tuple(prepared_runs)


def run_extractor_runs(prepared_runs: tuple[PreparedExtractorRun, ...], state: Optional[ExtractionRunState],
                       timings: Optional[ExtractorTimings] = None) -> None:
    """Decode and validate every prepared run, then persist the results."""
    decoded = [(prepared, result[0]) for prepared in prepared_runs
               if (result := _decode_extractor_run(prepared, state, timings)) is not None]
    for prepared, payload in decoded:
        _persist_extractor_run(prepared, payload, state, timings)


def _decode_extractor_run(prepared: PreparedExtractorRun, state: Optional[ExtractionRunState],
                          timings: Optional[ExtractorTimings]) -> tuple[Any] | None:
    """Decode one prepared run and validate its source reads; None when it was skipped."""
    extractor = prepared.extractor
    try:
        logger.info("Running extractor: %s", extractor.name)
        with (_phase(timings, extractor.name, "extract"),
              _observe_extraction_reads(prepared.reader, prepared.observation) as observation):
            payload = extractor.extract(prepared.extraction_data)
        if observation is not None:
            with _phase(timings, extractor.name, "validate"):
                observation.validate()
        if state is not None:
            state.end_skips(extractor.name)
        return (payload,)
    except RuntimeTypeMetadataHandleMismatchError as exc:
        logger.warning("%s: type metadata mismatch; extraction skipped: %s", extractor.name, exc)
    except (TransientMemoryReadError, TransientRuntimeValidationError) as exc:
        # Pointers below the precheck boundary can still change before decode. Each reason warns once per
        # stretch of skips, which recovery re-reads would otherwise repeat several times a second.
        if state is None or state.note_skip(extractor.name, _deferral_reason(extractor.name, exc)):
            _log_transient("%s: transient memory state; extraction skipped: %s", extractor.name, exc)
        else:
            logger.debug("%s: transient memory state; extraction skipped again: %s", extractor.name, exc)
        if state is not None:
            state.rejected.add(extractor.name)
    except Exception:
        logger.exception("Error in extractor %s", extractor.name)
    finally:
        if prepared.observation is not None:
            prepared.observation.reads.clear()
    return None


def _persist_extractor_run(prepared: PreparedExtractorRun, payload: Any, state: Optional[ExtractionRunState],
                           timings: Optional[ExtractorTimings]) -> None:
    """Write a validated payload and remember its fingerprint once it is saved."""
    extractor = prepared.extractor
    try:
        with _phase(timings, extractor.name, "write"):
            _write_extractor_payload(extractor, payload)
    except Exception:
        logger.exception("Error in extractor %s", extractor.name)
        return
    if state is not None:
        state.record(extractor.name, prepared.fingerprint)


def _skip_unchanged_extractor(
        name: str,
        fingerprint: ExtractorFingerprint,
        state: Optional[ExtractionRunState],
        skips: Optional[ExtractorPassSkips] = None) -> bool:
    if state is None or state.should_run(name, fingerprint):
        return False
    if skips is not None:
        skips.unchanged.append(name)
    return True


def _write_extractor_payload(extractor: Extractor[Any, Any, Any], payload: Any) -> None:
    if _is_empty_payload(payload):
        logger.debug("%s: empty payload; skipping write", extractor.name)
        return
    if extractor.output_path is not None:
        write_json_file(extractor.name, extractor.output_path, payload)
    elif extractor.output_folder is not None and extractor.key_fn is not None:
        _write_multi_output_payloads(extractor, payload)


def _write_multi_output_payloads(extractor: Extractor[Any, Any, Any], payload: Any) -> None:
    if extractor.output_folder is None or extractor.key_fn is None:
        return
    extractor.output_folder.mkdir(parents=True, exist_ok=True)
    writer = extractor.writer or _write_multi_output_json
    payloads = payload if isinstance(payload, list) else [payload]
    for item in payloads:
        if _is_empty_payload(item):
            logger.debug("%s: empty multi-output item; skipping write", extractor.name)
            continue
        key = extractor.key_fn(item)
        if key:
            writer(extractor.output_folder, key, item)


def _is_empty_payload(payload: Any) -> bool:
    def _is_container(value: Any) -> bool:
        return isinstance(value, (dict, list, tuple, set))

    if payload is None:
        return True
    if _is_container(payload) and not payload:
        return True
    if isinstance(payload, dict):
        container_values = [value for value in payload.values() if _is_container(value)]
        if container_values and all(not value for value in container_values):
            return True
    return False
