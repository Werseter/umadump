"""Reconcile the bounded game log once, then derive dialogue and event views."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from game_structs.enums import SingleModeLogGroupType, SingleModePlayingState, StoryLogInfoType, TrainingCommandId
from logger import logger

_RESTART_OVERLAP_MINIMUM = 3  # entries, and distinct lines among them, before a restart reuses saved records
_COLOR_TAG = re.compile(r"</?color(?:=[^>]+)?>")


@dataclass(frozen=True)
class CareerLogEntry:
    """One entry of the game's log pool: a group heading (no substance) or one of its lines."""

    group_address: int
    substance_address: int
    group: dict[str, Any]
    substance: dict[str, Any] | None

    @property
    def source(self) -> tuple[int, int]:
        return self.group_address, self.substance_address


@dataclass(frozen=True)
class CareerChoiceObservation:
    """Stored choice effects; source identifies a process-local cache generation."""

    source: tuple[int, int, int]
    event: dict[str, Any]
    choice_reward_array: list[dict[str, Any]]


@dataclass(frozen=True)
class CareerLogObservation:
    """One pass's view of the log pool and its cursor."""

    pool_address: int
    turn: int
    playing_state: int
    cursor: dict[str, Any]
    entries: tuple[CareerLogEntry, ...]
    choice: CareerChoiceObservation | None = None


@dataclass
class CareerLogState:
    """The reconciled log, with this session's source identities."""

    records: list[dict[str, Any]] = field(default_factory=list)
    window: list[int] = field(default_factory=list)
    sources: dict[tuple[int, int], int] = field(default_factory=dict)
    pool_address: int = 0
    restarting: bool = True
    cursor: dict[str, Any] = field(default_factory=dict)
    choice_observations: list[dict[str, Any]] = field(default_factory=list)
    choice_sources: set[tuple[int, int, int]] = field(default_factory=set)


def _load_log(path: Path) -> CareerLogState:
    if not path.exists():
        return CareerLogState()

    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("archive_type") != "umadump-career-rolling-log" or payload.get("format_version") != 1:
        raise ValueError(f"Unrecognized career log: {path}")

    records, window = payload["entries"], payload["active_window"]
    if not isinstance(records, list) or not isinstance(window, list):
        raise ValueError(f"Invalid career log records/window: {path}")

    for index, record in enumerate(records, 1):
        if not isinstance(record, dict) or record.get("sequence") != index:
            raise ValueError(f"Invalid career log sequence: {path}")

    if any(type(index) is not int or not 1 <= index <= len(records) for index in window):
        raise ValueError(f"Invalid career log window: {path}")

    choices = payload.get("choice_observations", [])
    if not isinstance(choices, list):
        raise ValueError(f"Invalid career choice observations: {path}")

    for index, choice in enumerate(choices, 1):
        if (not isinstance(choice, dict) or choice.get("sequence") != index
                or type(choice.get("event_sequence")) is not int
                or not 1 <= choice["event_sequence"] <= len(records)):
            raise ValueError(f"Invalid career choice sequence: {path}")

    return CareerLogState(records=records, window=window, cursor=payload.get("cursor", {}),
                          choice_observations=choices)


def _same_payload(record: dict[str, Any], entry: CareerLogEntry) -> bool:
    return bool(record["group"] == entry.group and record["substance"] == entry.substance)


def _restart_overlap(state: CareerLogState, entries: tuple[CareerLogEntry, ...]) -> list[int]:
    """After a restart, the saved window's longest tail the pool starts with, if long and varied enough to trust."""
    for count in range(min(len(state.window), len(entries)), _RESTART_OVERLAP_MINIMUM - 1, -1):
        tail = state.window[-count:]
        if all(_same_payload(state.records[sequence - 1], entry) for sequence, entry in zip(tail, entries)):
            lines = {json.dumps(state.records[sequence - 1]["substance"], sort_keys=True) for sequence in tail}
            if len(lines) >= _RESTART_OVERLAP_MINIMUM:
                return tail

    return []


def _existing_sequence(previous: CareerLogState, entry: CareerLogEntry, position: int,
                       sources: dict[tuple[int, int], int], overlap: list[int]) -> int:
    """The record an entry continues (0 for a new one): its source's, or after a restart the overlapping one."""
    sequence = sources.get(entry.source, 0)
    tail = previous.window[-1] if previous.window else 0
    # Only the window's last line may change in place (AddLog can merge text); elsewhere a change is a new line
    if (sequence and sequence != tail and entry.substance is not None
            and previous.records[sequence - 1]["substance"] != entry.substance):
        sequence = 0

    if not sequence and position < len(overlap):
        sequence = overlap[position]

    return sequence


def _retain_choice(state: CareerLogState, previous: CareerLogState, observation: CareerLogObservation) -> None:
    """Retain each cache generation once, at the current observed log heading."""
    choice = observation.choice
    event_sequence = state.cursor["current_event_sequence"]
    if choice is None or event_sequence is None or choice.source in state.choice_sources:
        return

    state.choice_sources.add(choice.source)
    if previous.restarting and state.choice_observations:
        latest = state.choice_observations[-1]
        if (latest["event_sequence"] == event_sequence and latest["event"] == choice.event
                and latest["choice_reward_array"] == choice.choice_reward_array):
            return  # the same observation, seen again after a restart

    after_sequence = max(sequence for sequence in state.window
                         if state.records[sequence - 1]["event_sequence"] == event_sequence)
    state.choice_observations.append({
        "sequence": len(state.choice_observations) + 1,
        "event_sequence": event_sequence,
        "after_sequence": after_sequence,
        "turn": observation.turn,
        "playing_state": SingleModePlayingState(observation.playing_state).name,
        "event": choice.event,
        "choice_reward_array": choice.choice_reward_array,
    })


def reconcile_career_log(previous: CareerLogState, observation: CareerLogObservation) -> CareerLogState:
    """Source identity wins during a run; repeated text at a new source stays repeated.

    Groups always have a heading record, including before their first substance.
    Previously retained groups have no trustworthy historical turn attribution.
    """
    restarting = previous.restarting
    same_pool = previous.pool_address == observation.pool_address and not restarting
    sources = previous.sources if same_pool else {}
    overlap = _restart_overlap(previous, observation.entries) if restarting else []
    state = CareerLogState(records=list(previous.records), pool_address=observation.pool_address, restarting=False,
                           cursor=dict(observation.cursor), choice_observations=list(previous.choice_observations),
                           choice_sources=set(previous.choice_sources) if same_pool else set())

    event_sequence = 0
    for position, entry in enumerate(observation.entries):
        sequence = _existing_sequence(previous, entry, position, sources, overlap)
        if sequence:
            record = state.records[sequence - 1]
            if entry.substance is None:
                event_sequence = record["event_sequence"]
            if not _same_payload(record, entry):
                state.records[sequence - 1] = {**record, "group": entry.group, "substance": entry.substance}
        else:
            sequence = len(state.records) + 1
            if entry.substance is None:
                event_sequence = sequence
            if restarting:
                timing: dict[str, Any] = {"preexisting": True}
            else:
                timing = {"turn": observation.turn,
                          "playing_state": SingleModePlayingState(observation.playing_state).name}
            state.records.append({"sequence": sequence, "event_sequence": event_sequence, **timing,
                                  "group": entry.group, "substance": entry.substance})

        state.sources[entry.source] = sequence
        state.window.append(sequence)

    current_index = state.cursor.pop("current_group_window_index", None)
    if current_index is not None and 0 <= current_index < len(state.window):
        state.cursor["current_event_sequence"] = state.window[current_index]
    else:
        state.cursor["current_event_sequence"] = None

    _retain_choice(state, previous, observation)
    return state


def _record_timing(record: dict[str, Any]) -> dict[str, Any]:
    """Project the observation timing retained by a log record."""
    if record.get("preexisting", False):
        return {"preexisting": True}

    return {"turn": record["turn"], "playing_state": record["playing_state"]}


def _event_heading(group: dict[str, Any]) -> dict[str, Any]:
    """Keep useful action metadata; the complete runtime group remains in log.json."""
    kind = group["type"]["name"]
    title = group["event_title"]
    if not title:
        title = kind.removesuffix("Event")
        if group["type"]["value"] == SingleModeLogGroupType.TrainingEvent:
            command = TrainingCommandId(group["training_kind"])
            title = f"Training: {command.name} (level {group['training_level']})"

    details = {key: group[key] for key in ("training_kind", "training_level", "support_card_id", "dress_id")
               if group.get(key, -1) > 0}
    return {"kind": kind, "title": title, "details": details}


def career_events_payload(state: CareerLogState) -> dict[str, Any]:
    """Project canonical log entries and stored choice-effect observations."""
    events: dict[int, dict[str, Any]] = {}
    for record in state.records:
        event_sequence = record["event_sequence"]
        if event_sequence not in events:
            events[event_sequence] = {"sequence": event_sequence, **_record_timing(record),
                                      **_event_heading(record["group"]), "effects": []}
        substance = record["substance"]
        if substance is None:
            continue

        event, timing = events[event_sequence], _record_timing(record)
        if substance.get("is_result"):
            event["effects"].append({"sequence": record["sequence"], "text": _COLOR_TAG.sub("", substance["text"]),
                                     **timing})
        if substance["type"]["value"] == StoryLogInfoType.Choice:
            event.setdefault("selections", []).append({"sequence": record["sequence"], "text": substance["text"],
                                                       **timing})

    for choice in state.choice_observations:
        events[choice["event_sequence"]].setdefault("choice_observations", []).append(choice)

    return {
        "archive_type": "umadump-career-events",
        "source": "log.json entries and choice_observations; sequence identifies a log occurrence",
        "cursor": state.cursor,
        "events": list(events.values()),
    }


def _log_payload(state: CareerLogState) -> dict[str, Any]:
    return {
        "format_version": 1,
        "archive_type": "umadump-career-rolling-log",
        "source": "WorkSingleModeData.groupLogPool",
        "updated_utc": datetime.now(UTC).isoformat(),
        "entries": state.records,
        "active_window": state.window,
        "cursor": state.cursor,
        "choice_source": "retained career event and WorkSingleModeData.eventChoiceRewardDict",
        "choice_observations": state.choice_observations,
    }


def _replace_json(path: Path, payload: dict[str, Any]) -> None:
    temporary = path.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


class CareerLogManager:
    """Keep process-local pointer identities out of persistent archive records."""

    _states: dict[Path, CareerLogState] = {}

    @classmethod
    def reset_session(cls) -> None:
        """Forget process-local identities; the next observation resumes from the saved log."""
        cls._states.clear()

    @classmethod
    def write(cls, folder: Path, observation: CareerLogObservation) -> bool:
        """Reconcile the observation into log.json and events.json, keeping only this career's state in memory."""
        path = folder / "log.json"
        previous = cls._states.get(folder)
        if previous is None:
            previous = _load_log(path)

        state = reconcile_career_log(previous, observation)
        changed = (state.records != previous.records or state.window != previous.window
                   or state.cursor != previous.cursor or state.choice_observations != previous.choice_observations)
        write = changed or not path.exists() or not (folder / "events.json").exists()
        if write:
            # Commit the canonical log last. A failed companion write must not make
            # a retry reload the newly persisted short window as an unknown restart.
            _replace_json(folder / "events.json", career_events_payload(state))
            _replace_json(path, _log_payload(state))
            logger.info("career_data[%s]: updated log.json and events.json", folder.name)

        cls._states = {folder: state}
        return write
