#!/usr/bin/env python3
"""Structured game-data extraction from live processes and full-memory minidumps."""
from __future__ import annotations

import os
import signal
import sys
import time
from argparse import Namespace
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from enum import Enum, auto
from pathlib import Path
from threading import Event
from types import FrameType
from typing import Any, Callable, Generic, Iterator, Optional, Protocol, TypeVar

from startup import require_supported_python, wait_for_exit as _wait_for_exit

require_supported_python(prompt=__name__ == "__main__")

from career_archive import CAREER_ARCHIVE_OUTPUT_FOLDER, seal_finished_careers, write_career_archive_snapshot
from career_log import CareerLogManager
from cli_config import ConfigError, log_file_path
from cli_config import parse_args as _parse_args
from extractors.cards import extract_card_data, extract_support_cards, resolve_card_data, resolve_support_cards
from extractors.career import career_snapshot_output_key, extract_career_snapshot, resolve_career_snapshot_data
from extractors.common import FingerprintableExtractionData
from extractors.friends import extract_friend_data, resolve_friend_data
from extractors.gacha import extract_gacha_data, resolve_gacha_data
from extractors.gallery import extract_event_gallery, resolve_event_gallery
from extractors.honors import extract_honor_list, resolve_honor_list
from extractors.idle_single_mode import (IdleSingleModeOutput, extract_idle_single_mode, idle_single_mode_output_key,
                                         resolve_idle_single_mode_data)
from extractors.race import (RaceReplayOutput, extract_race_info_replay, race_replay_output_key,
                             resolve_race_info_replay)
from extractors.runner import (ExtractionRunState, ExtractorPassSkips, ExtractorTimings, prepare_extractor_runs,
                               run_extractor_runs, write_json_file)
from extractors.succession_trained_chara import (extract_succession_trained_chara_data,
                                                 resolve_succession_trained_chara_data)
from extractors.talk_gallery import extract_talk_gallery, resolve_talk_gallery
from extractors.team_stadium import extract_team_stadium_replay, resolve_team_stadium_replay
from extractors.trained_chara import extract_trained_chara_data, resolve_trained_chara_data
from extractors.trophies import TrophyDataOutput, extract_trophy_data, resolve_trophy_data, trophy_data_output_key
from gacha_archive import gacha_output_key, write_gacha_archive
from il2cpp_runtime import LiveRuntimeIncompleteError, RuntimeSetup, build_resolver, setup_memory
from il2cpp_utils import Il2CppResolutionManager
from logger import close_log_file, configure_logging, logger
from memory import LiveMemoryReader, LiveTargetNotReadyError, MemoryReader, ProcessMemory, TransientMemoryReadError
from schema_validation import RuntimeValidatableIl2CppClassManager, TransientRuntimeValidationError
from singleton_roots import (ExtractionContext, ResolvedSingletonRoots, SingletonGenericIndex,
                             build_singleton_generic_index, refresh_live_singleton_roots, refresh_singleton_roots)
from update_check import CURRENT_VERSION, notify_if_update_available

# ---------------------------------------------------------------------------
# Extractor definitions
# ---------------------------------------------------------------------------

TExtractorInput = TypeVar("TExtractorInput")
TExtractionData = TypeVar("TExtractionData", bound=FingerprintableExtractionData)
TMultiOutputPayload = TypeVar("TMultiOutputPayload")


@dataclass(frozen=True)
class Extractor(Generic[TExtractorInput, TExtractionData, TMultiOutputPayload]):
    """
    Unified extractor definition.

    Single-file mode:  set ``output_path``; the extracted payload is serialised directly.
    Multi-file mode:   set ``output_folder``, ``key_fn`` (and optionally ``writer``);
                       the payload is written to ``output_folder/<key>.json``.
    """
    name: str
    resolve: Callable[[TExtractorInput], Optional[TExtractionData]]
    extract: Callable[[TExtractionData], Any]
    output_path: Optional[Path] = None
    output_folder: Optional[Path] = None
    key_fn: Optional[Callable[[TMultiOutputPayload], str]] = None
    writer: Optional[Callable[[Path, str, TMultiOutputPayload], None]] = None

    def with_output_dir(self, directory: Path) -> Extractor[TExtractorInput, TExtractionData, TMultiOutputPayload]:
        """Prefix the registered output path or folder without changing the registry."""
        return replace(
                self,
                output_path=directory / self.output_path if self.output_path is not None else None,
                output_folder=directory / self.output_folder if self.output_folder is not None else None,
        )


def _write_race_replay_json(output_folder: Path, key: str, replay: RaceReplayOutput) -> None:
    output_path = output_folder / f"{key}.json"
    write_json_file(f"{output_folder.name}[{key}]", output_path, replay.payload)


def _write_idle_single_mode_json(output_folder: Path, key: str, ism: IdleSingleModeOutput) -> None:
    output_path = output_folder / f"{key}.json"
    write_json_file(f"{output_folder.name}[{key}]", output_path, ism.payload)


def _write_trophy_data_json(output_folder: Path, key: str, trophies: TrophyDataOutput) -> None:
    write_json_file(key, output_folder / f"{key}.json", trophies.payload)


ExtractorSelection = tuple[Extractor[Any, Any, Any], ...]

EXTRACTORS: ExtractorSelection = (
    Extractor(
            name="support_cards",
            output_path=Path("support_card_data.json"),
            resolve=resolve_support_cards,
            extract=extract_support_cards,
    ),
    Extractor(
            name="trained_chara_data",
            output_path=Path("trained_chara_data.json"),
            resolve=resolve_trained_chara_data,
            extract=extract_trained_chara_data,
    ),
    Extractor(
            name="card_data",
            output_path=Path("card_data.json"),
            resolve=resolve_card_data,
            extract=extract_card_data,
    ),
    Extractor(
            name="friend_data",
            output_path=Path("friend_data.json"),
            resolve=resolve_friend_data,
            extract=extract_friend_data,
    ),
    Extractor(
            name="succession_trained_chara_data",
            output_path=Path("succession_trained_chara_data.json"),
            resolve=resolve_succession_trained_chara_data,
            extract=extract_succession_trained_chara_data,
    ),
    Extractor(
            name="honor_data",
            output_path=Path("honor_data.json"),
            resolve=resolve_honor_list,
            extract=extract_honor_list,
    ),
    Extractor(
            name="trophy_data",
            output_folder=Path("."),
            key_fn=trophy_data_output_key,
            writer=_write_trophy_data_json,
            resolve=resolve_trophy_data,
            extract=extract_trophy_data,
    ),
    Extractor(
            name="event_gallery_data",
            output_path=Path("event_data.json"),
            resolve=resolve_event_gallery,
            extract=extract_event_gallery,
    ),
    Extractor(
            name="talk_gallery_data",
            output_path=Path("talk_gallery_data.json"),
            resolve=resolve_talk_gallery,
            extract=extract_talk_gallery,
    ),
    Extractor(
            name="team_stadium_replay",
            output_folder=Path("race_replays"),
            resolve=resolve_team_stadium_replay,
            extract=extract_team_stadium_replay,
            key_fn=race_replay_output_key,
            writer=_write_race_replay_json,
    ),
    Extractor(
            name="race_info_replay",
            output_folder=Path("race_replays"),
            resolve=resolve_race_info_replay,
            extract=extract_race_info_replay,
            key_fn=race_replay_output_key,
            writer=_write_race_replay_json,
    ),
    Extractor(
            name="career_data",
            output_folder=CAREER_ARCHIVE_OUTPUT_FOLDER,
            resolve=resolve_career_snapshot_data,
            extract=extract_career_snapshot,
            key_fn=career_snapshot_output_key,
            writer=write_career_archive_snapshot,
    ),
    Extractor(
            name="idle_single_mode",
            output_folder=Path("idle_single_mode"),
            resolve=resolve_idle_single_mode_data,
            extract=extract_idle_single_mode,
            key_fn=idle_single_mode_output_key,
            writer=_write_idle_single_mode_json,
    ),
    Extractor(
            name="gacha_data",
            output_folder=Path("gacha_history"),
            resolve=resolve_gacha_data,
            extract=extract_gacha_data,
            key_fn=gacha_output_key,
            writer=write_gacha_archive,
    ),
)


def _dump_from_singleton_roots(
        mem: MemoryReader,
        roots: ResolvedSingletonRoots,
        state: ExtractionRunState,
        extractors: ExtractorSelection,
        timings: Optional[ExtractorTimings] = None) -> float:
    """Run the selected extractors from already-resolved roots and return elapsed seconds."""
    t_start = time.perf_counter()
    ctx = ExtractionContext(roots)
    skips = ExtractorPassSkips()
    prepared_runs = prepare_extractor_runs(mem, extractors, ctx, state, skips, timings)
    run_extractor_runs(prepared_runs, state, timings)
    skips.log()
    return time.perf_counter() - t_start


def _run_extractor_pass(
        mem: MemoryReader,
        resolver: Il2CppResolutionManager,
        singleton_index: SingletonGenericIndex,
        roots: ResolvedSingletonRoots,
        state: ExtractionRunState,
        extractors: ExtractorSelection) -> float:
    mem.clear_cache()
    timings = ExtractorTimings()
    try:
        with timings.measure("roots", "refresh"):
            refresh_live_singleton_roots(resolver, singleton_index, roots)
        return _dump_from_singleton_roots(mem, roots, state, extractors, timings)
    finally:
        logger.debug("Pass timings: %s; reads: %s", timings, mem.read_stats)
        mem.clear_cache()


class ExtractionPass(Protocol):
    """One extraction pass over the session's extractors, or over only the named ones; returns elapsed seconds."""

    def __call__(self, state: ExtractionRunState, only: Optional[frozenset[str]] = None) -> float: ...


class _SignalStop:
    """CLI-only stop flag. A signal can interrupt the same thread that is waiting, so it must not take a lock."""

    requested = False

    def is_set(self) -> bool:
        return self.requested

    def wait(self, timeout: float) -> bool:
        # A returning signal handler does not interrupt sleep permanently. Bound stop latency without changing
        # the polling deadline or waking the game reader to do extra work.
        deadline = time.monotonic() + timeout
        while not self.requested and (remaining := deadline - time.monotonic()) > 0:
            time.sleep(min(remaining, 0.25))

        return self.requested


StopRequest = _SignalStop | Event


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _run_live_reload_loop(
        mem: MemoryReader,
        run_pass: ExtractionPass,
        poll_interval: float) -> None:
    """Repeatedly rerun extractors using fixed singleton roots and fresh memory reads."""
    state = ExtractionRunState()
    pass_num = 1
    while True:
        if not mem.is_alive():
            logger.info("Target process has exited; stopping live reload")
            return

        try:
            elapsed = run_pass(state)
        except (TransientMemoryReadError, TransientRuntimeValidationError) as error:
            # A scene change can unmap runtime memory for a moment; let the user rescan.
            if not mem.is_alive():
                logger.info("Target process has exited; stopping live reload")
                return
            logger.warning("Reload extractor pass %d was deferred: %s", pass_num, error)
        else:
            logger.info("Reload extractor pass %d completed in %.2fs", pass_num, elapsed)

        try:
            response = input("Press Enter to rescan, d then Enter for daemon mode, or q then Enter to exit: ")
        except EOFError:
            return

        response = response.strip().lower()
        if response in {"q", "quit", "exit"}:
            return
        if response in {"d", "daemon"}:
            # The prompt needs the default Ctrl+C; its daemon stops after the current pass like the other modes.
            stop = _SignalStop()
            with _stop_on_signals(stop):
                _run_live_daemon_loop(mem, run_pass, poll_interval, state, stop=stop)
            return

        pass_num += 1


LIVE_PASS_FAILURE_LIMIT = 3
"""Consecutive passes that may fail on transient reads before the attached session counts as lost."""

LIVE_BOOTSTRAP_GRACE_SECONDS = 15.0
"""How long missing runtime structures in one game process count as startup rather than unsupported."""

WATCH_PARKED_RETRY_SECONDS = 30.0
"""How often a process whose bootstrap kept failing after the grace period is retried."""


class LiveSessionLostError(RuntimeError):
    """Consecutive passes could not read the attached game although it still appears to run."""


RECOVERY_POLL_INTERVAL = 0.25
"""Seconds before a daemon pass re-reads the extractors whose reads the previous pass rejected."""


@dataclass
class _RecoveryRepolls:
    """Re-read rejected extractors between regular daemon passes, whose cadence stays the poll interval.

    A screen can be gone by the next regular pass, so extractors whose reads a pass rejected as transient
    are re-read every RECOVERY_POLL_INTERVAL until they read cleanly or the next regular pass is due. An
    extractor still rejected then is left to the regular passes until one of them stops rejecting it, so a
    long stretch of rejections (the title screen, say) costs one burst of re-reads.
    """

    poll_interval: float
    due: float = 0.0  # when the next regular pass runs
    retry: frozenset[str] = frozenset()  # what the next pass re-reads; empty for a regular pass
    exhausted: set[str] = field(default_factory=set)  # extractors whose re-reads ran out in this stretch

    def schedule(self, rejected: Optional[frozenset[str]]) -> float:
        """Return the delay before the next pass, given what the latest pass rejected (None: it failed outright).

        The next pass re-reads ``retry`` when that is not empty and is a regular pass otherwise.
        """
        now = time.monotonic()
        if not self.retry:  # the latest pass was a regular one
            self.due = now + self.poll_interval
            if rejected is not None:
                self.exhausted &= rejected
        pending = (rejected or frozenset()) - self.exhausted
        if pending and now + RECOVERY_POLL_INTERVAL < self.due:
            self.retry = pending
            return RECOVERY_POLL_INTERVAL
        self.exhausted |= pending
        self.retry = frozenset()
        return max(0.0, self.due - now)


def _run_live_daemon_loop(
        mem: MemoryReader,
        run_pass: ExtractionPass,
        poll_interval: float,
        maybe_state: Optional[ExtractionRunState] = None, *, stop: StopRequest) -> bool:
    """Run extractors repeatedly; return whether the target exited rather than ``stop`` being set.

    A pass whose root refresh hits a transient read is deferred. The game can unmap its runtime
    while shutting down before the process ends, so only a sustained failure of the regular passes
    ends the session. Extractors whose reads a pass rejected are re-read sooner (_RecoveryRepolls).
    """
    state = maybe_state or ExtractionRunState()
    pass_num = 1
    failures = 0
    poll_interval = max(0.1, float(poll_interval))
    recovery = _RecoveryRepolls(poll_interval)
    logger.info("Daemon mode started; polling every %.2fs, re-reading rejected extractors after %.2fs",
                poll_interval, RECOVERY_POLL_INTERVAL)
    while not stop.is_set() and mem.is_alive():
        retry = recovery.retry
        rejected: Optional[frozenset[str]] = None
        try:
            elapsed = run_pass(state, retry or None)
        except (TransientMemoryReadError, TransientRuntimeValidationError) as error:
            if not mem.is_alive():
                break
            if retry:  # a failed re-read is not a missed regular pass
                logger.debug("Daemon pass %d re-reading %s deferred: %s", pass_num, ", ".join(sorted(retry)), error)
            else:
                failures += 1
                if failures >= LIVE_PASS_FAILURE_LIMIT:
                    raise LiveSessionLostError(
                            f"{failures} consecutive extractor passes could not read the game: {error}") from error
                logger.debug("Daemon extractor pass %d deferred (%d/%d): %s",
                             pass_num, failures, LIVE_PASS_FAILURE_LIMIT, error)
        else:
            rejected = frozenset(state.rejected)
            if retry:
                logger.debug("Daemon pass %d re-read %s in %.2fs; %s", pass_num, ", ".join(sorted(retry)), elapsed,
                             f"rejected again: {', '.join(sorted(rejected))}" if rejected else "none rejected")
            else:
                failures = 0
                logger.debug("Daemon extractor pass %d completed in %.2fs", pass_num, elapsed)

        pass_num += 1
        if stop.wait(recovery.schedule(rejected)):
            break

    if stop.is_set():
        logger.info("Stopping daemon mode")
        return False

    logger.info("Target process has exited; stopping daemon mode")
    return True


def _prepare_run_pass(setup: RuntimeSetup, args: Namespace, *, wait_for_runtime: bool = False,
                      allow_metadata_fallback: bool = True) -> ExtractionPass | None:
    """Bootstrap an attached process, returning no extraction pass for validation-only runs."""
    try:
        resolver = build_resolver(setup.mem, setup.metadata_path, wait_for_runtime=wait_for_runtime,
                                  allow_metadata_fallback=allow_metadata_fallback)
    finally:
        setup.mem.clear_cache()

    if args.validate_only:
        return None

    extractors = tuple(extractor for extractor in EXTRACTORS if extractor.name in args.enabled_extractors)
    if args.output_dir is not None:
        output_dir = Path(args.output_dir)
        extractors = tuple(extractor.with_output_dir(output_dir) for extractor in extractors)

    try:
        logger.info("Scanning %d generic class instantiations...", resolver.meta_reg.genericClassesCount)
        singleton_index = build_singleton_generic_index(resolver.meta_reg)
        roots = ResolvedSingletonRoots()
        refresh_singleton_roots(resolver, singleton_index, roots)
    finally:
        setup.mem.clear_cache()

    def run_pass(state: ExtractionRunState, only: Optional[frozenset[str]] = None) -> float:
        selected = extractors if only is None else tuple(
                extractor for extractor in extractors if extractor.name in only)
        return _run_extractor_pass(setup.mem, resolver, singleton_index, roots, state, selected)

    return run_pass


def _reset_process_state() -> None:
    RuntimeValidatableIl2CppClassManager.reset_runtime_handles()
    CareerLogManager.reset_session()


def _run_session(setup: RuntimeSetup, args: Namespace) -> None:
    """Run a single pass or the prompt on a game that is already running, or on a minidump."""
    _reset_process_state()
    run_pass = _prepare_run_pass(setup, args)
    if run_pass is None:
        return
    if args.rerun_mode == "prompt":
        _run_live_reload_loop(setup.mem, run_pass, args.poll_interval)
    else:
        elapsed = run_pass(ExtractionRunState())
        logger.info("Extractor pass completed in %.2fs", elapsed)


class _Attempt(Enum):
    """What one attach attempt left for the polling loop to do."""

    ABSENT = auto()  # no game process: poll again
    WAITING = auto()  # a game process cannot be read yet: poll again
    EXITED = auto()  # the attached game exited
    DONE = auto()  # the session finished: user stop or validate-only


@dataclass
class _AttachTarget:
    """Startup progress of one game process across attach polls."""

    identity: tuple[int, int]
    first_seen: float = field(default_factory=lambda: time.monotonic())
    last_reason: Optional[str] = None
    reported: bool = False  # a process still not ready after the grace was reported
    parked_at: Optional[float] = None  # bootstrap kept failing after the grace; retry at the slow cadence

    @property
    def startup_elapsed(self) -> float:
        return time.monotonic() - self.first_seen

    @property
    def grace_expired(self) -> bool:
        return self.startup_elapsed >= LIVE_BOOTSTRAP_GRACE_SECONDS

    @property
    def parked(self) -> bool:
        return self.parked_at is not None and time.monotonic() - self.parked_at < WATCH_PARKED_RETRY_SECONDS

    def describe(self) -> str:
        return f"game PID {self.identity[0]}"


@dataclass
class _AttachState:
    """The game process being attached to, kept across polls until it exits."""

    watch: bool  # otherwise daemon mode, which ends once its game is gone
    stop: StopRequest  # set to end the loop after the current pass or attach attempt
    target: Optional[_AttachTarget] = None
    attached: bool = False  # a session has run, so a missing game has exited rather than not started

    @property
    def label(self) -> str:
        return "Watch mode" if self.watch else "Daemon mode"

    def target_for(self, identity: tuple[int, int]) -> _AttachTarget:
        if self.target is None or self.target.identity != identity:
            self.target = _AttachTarget(identity)
        return self.target

    def note_not_ready(self, target: _AttachTarget, error: Exception) -> None:
        """Log a not-ready bootstrap quietly during the grace period, then report it once.

        A runtime structure still missing after the grace may mean an unsupported build, so that
        process is only retried at the slow cadence from then on.
        """
        reason = str(error)
        if reason != target.last_reason:
            logger.debug("%s: %s", self.label, reason)
            target.last_reason = reason
        if not target.grace_expired:
            return
        if isinstance(error, LiveRuntimeIncompleteError):
            if target.parked_at is None:
                logger.error("%s: %s after %.0fs; this game build may be unsupported. Retrying %s every %.0fs "
                             "until it exits", self.label, reason, target.startup_elapsed, target.describe(),
                             WATCH_PARKED_RETRY_SECONDS)
            target.parked_at = time.monotonic()
        elif not target.reported:
            logger.warning("%s: %s is still not ready after %.0fs: %s",
                           self.label, target.describe(), target.startup_elapsed, reason)
            target.reported = True


def _open_game(attach: _AttachState) -> LiveMemoryReader | _Attempt:
    """Open the game process, or say why polling continues."""
    try:
        return ProcessMemory()
    except ProcessLookupError:
        attach.target = None
        return _Attempt.ABSENT
    except LiveTargetNotReadyError as error:
        logger.debug("%s: %s", attach.label, error)
        return _Attempt.WAITING


def _bootstrap(setup: RuntimeSetup, args: Namespace, attach: _AttachState,
               target: _AttachTarget) -> ExtractionPass | _Attempt:
    """Bootstrap the opened game into an extraction pass, or say why polling continues."""
    _reset_process_state()
    try:
        # The protected image unpacks while starting; keep retrying in-memory discovery first.
        run_pass = _prepare_run_pass(setup, args, wait_for_runtime=True, allow_metadata_fallback=target.grace_expired)
    except (LiveTargetNotReadyError, TransientMemoryReadError, TransientRuntimeValidationError) as error:
        # Startup and teardown both leave runtime memory partly mapped while the process runs.
        if setup.mem.is_alive():
            attach.note_not_ready(target, error)
        return _Attempt.WAITING
    except (OSError, RuntimeError, ValueError):
        if not setup.mem.is_alive():
            return _Attempt.WAITING
        raise
    return _Attempt.DONE if run_pass is None else run_pass  # validate-only runs end with the bootstrap


def _run_attached(setup: RuntimeSetup, run_pass: ExtractionPass, args: Namespace,
                  attach: _AttachState, target: _AttachTarget) -> _Attempt:
    """Run daemon passes until the game exits, the user stops or the session is lost."""
    attach.attached = True
    try:
        exited = _run_live_daemon_loop(setup.mem, run_pass, args.poll_interval, stop=attach.stop)
    except LiveSessionLostError as error:
        # Dropping the target makes the next poll a fresh bootstrap with its own startup grace.
        logger.warning("%s: %s; reattaching to %s", attach.label, error, target.describe())
        attach.target = None
        return _Attempt.WAITING
    except (TransientMemoryReadError, TransientRuntimeValidationError):
        # The target can exit between the daemon's liveness check and its root refresh.
        if setup.mem.is_alive():
            raise
        exited = True
    if not exited:
        return _Attempt.DONE
    attach.target = None
    return _Attempt.EXITED


def _run_live_attempt(args: Namespace, attach: _AttachState) -> _Attempt:
    """Try to attach to the game and run one daemon session; every failure to attach is polled again."""
    mem = _open_game(attach)
    if isinstance(mem, _Attempt):
        return mem
    with mem:
        try:
            target = attach.target_for(mem.process_identity)
        except LiveTargetNotReadyError as error:  # the process identity could not be read
            logger.debug("%s: %s", attach.label, error)
            return _Attempt.WAITING
        if target.parked:
            return _Attempt.WAITING
        setup = RuntimeSetup(mem, Path(args.metadata_path) if args.metadata_path else None)
        run_pass = _bootstrap(setup, args, attach, target)
        if isinstance(run_pass, _Attempt):
            return run_pass
        return _run_attached(setup, run_pass, args, attach, target)


def _run_live_watch_loop(args: Namespace, stop: StopRequest) -> None:
    """Attach whenever the game runs: watch mode waits for every launch, daemon mode ends with the first.

    Daemon mode waits for the game exactly like watch mode, so a launcher or Steam launch options
    can start umadump together with the game.
    """
    watch = args.rerun_mode == "watch"
    poll_interval = max(0.1, float(args.poll_interval))
    attach = _AttachState(watch=watch, stop=stop)
    logger.info("%s started; waiting for the game (polling every %.2fs)", attach.label, poll_interval)
    while not stop.is_set():
        outcome = _run_live_attempt(args, attach)
        if outcome is _Attempt.DONE:
            return

        if not watch and attach.attached and outcome is not _Attempt.WAITING:
            if outcome is _Attempt.ABSENT:  # it exited while a lost session was being reattached
                logger.info("Target process has exited; stopping daemon mode")
            return

        if outcome is _Attempt.EXITED:
            logger.info("Watch mode: waiting for the game to reopen")

            if not args.no_update_check:
                notify_if_update_available(CURRENT_VERSION)

        stop.wait(poll_interval)
    logger.info("Stopping %s", attach.label.lower())


def _system_name() -> str:
    """Name the system; on Windows avoid using WMI query"""
    if sys.platform == "win32":
        return "Windows {}.{}.{}".format(*sys.getwindowsversion()[:3])

    system = os.uname()
    return f"{system.sysname} {system.release} {system.machine}"


def run_session(args: Namespace, log_file: Optional[Path], stop: StopRequest) -> None:
    """Run the selected extraction mode after the frontend has configured logging.

    Setting ``stop`` ends watch and daemon modes after the current pass or attach attempt.
    """
    t_start = time.perf_counter()

    logger.info("umadump %s", CURRENT_VERSION)
    if log_file is not None:
        logger.info("Debug log: %s", log_file)

    logger.info("Python %s on %s; rerun mode %s, poll interval %ss; working folder %s, output folder %s",
                sys.version.split()[0], _system_name(), args.rerun_mode, args.poll_interval, Path.cwd(),
                args.output_dir or "the working folder")

    if not args.no_update_check:
        notify_if_update_available(CURRENT_VERSION)

    if args.rerun_mode in ("watch", "daemon") and not args.validate_only:
        try:
            _run_live_watch_loop(args, stop)
        finally:
            logger.info("Total time: %.2fs", time.perf_counter() - t_start)
        return

    if stop.is_set():  # stopped during the startup update check, before this pass began
        logger.info("Stopped before extraction")
        return

    setup = setup_memory(args.minidump, args.metadata_path)
    with setup.mem:
        try:
            _run_session(setup, args)
        finally:
            logger.info("Total time: %.2fs", time.perf_counter() - t_start)


STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM)


@contextmanager
def _stop_on_signals(stop: _SignalStop) -> Iterator[None]:
    """Let the first stop signal end the run after the current pass, and a second one end it at once."""

    def request_stop(_signum: int, _frame: FrameType | None) -> None:
        if stop.requested:
            raise KeyboardInterrupt
        stop.requested = True

    previous = [(number, signal.signal(number, request_stop)) for number in STOP_SIGNALS]
    try:
        yield
    finally:
        for number, handler in previous:
            signal.signal(number, handler)


def describe_error(error: BaseException) -> str:
    """One line for the user about an error that ended the run."""
    hint = ". Start the game and try again." if isinstance(error, ProcessLookupError) else ""
    return f"{error}{hint}"


def main() -> None:
    extractor_names = tuple(extractor.name for extractor in EXTRACTORS)
    try:
        args = _parse_args(extractor_names=extractor_names)
    except ConfigError as error:
        print(f"ERROR: {error}", file=sys.stderr, flush=True)
        if sys.stdin.isatty():
            _wait_for_exit()
        raise SystemExit(2) from None

    log_file = configure_logging(args.verbose, log_file_path())

    if args.compress_old_careers:
        output_dir = Path() if args.output_dir is None else Path(args.output_dir)
        if seal_finished_careers(output_dir / CAREER_ARCHIVE_OUTPUT_FOLDER).failed:
            raise SystemExit(1)
        return

    stop = _SignalStop()
    # The interactive prompt keeps the default Ctrl+C, which input() needs in order to return.
    with nullcontext() if args.rerun_mode == "prompt" else _stop_on_signals(stop):
        run_session(args, log_file, stop)

    if args.minidump and not args.validate_only and sys.stdin.isatty():
        _wait_for_exit()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:  # a second stop signal, or Ctrl+C at the prompt
        logger.info("Stopped at once")
        raise SystemExit(130) from None
    except (RuntimeError, OSError, ValueError) as exc:
        logger.error("%s", describe_error(exc))
        logger.debug("Exception details:", exc_info=True)
        if sys.stdin.isatty():
            _wait_for_exit()
        raise SystemExit(1)
    finally:
        close_log_file()
