"""Reconcile the bounded game log once, then derive dialogue and event views."""
from __future__ import annotations

import json
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from game_structs.enums import (SingleModeCommandType, SingleModeLogGroupType, SingleModePlayingState, StoryLogInfoType,
                                TrainingCommandId)
from logger import logger

# Command log groups besides training, by the command type that adds them
_COMMAND_GROUP_TYPES = {
    SingleModeLogGroupType.RestEvent: SingleModeCommandType.Holiday,
    SingleModeLogGroupType.OutingEvent: SingleModeCommandType.Outing,
    SingleModeLogGroupType.HealthRoomEvent: SingleModeCommandType.Hospital,
}
_MENU_TURNS_KEPT = 4
_RESTART_OVERLAP_MINIMUM = 3  # entries, and distinct lines among them, before a restart reuses saved records
_REPLACE_RETRIES = 10  # a reader holding a file open on Windows blocks replacing it while it reads
_REPLACE_RETRY_SECONDS = 0.05
_COLOR_TAG = re.compile(r"</?color(?:=[^>]+)?>")

type _Menus = dict[int, frozenset[tuple[int, int]]]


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


@dataclass(frozen=True)
class CareerCommandMenu:
    """Enabled commands and race turns of the snapshot taken with a log observation."""

    turn: int
    commands: frozenset[tuple[int, int]]  # enabled (command_type, command_id)
    race_turns: frozenset[int]


def career_command_menu(payload: dict[str, Any]) -> CareerCommandMenu:
    """Read the enabled commands and race turns from an API-shaped career snapshot."""
    common = payload["single_mode_load_common"]
    commands = frozenset((command["command_type"], command["command_id"])
                         for command in common["home_info"]["command_info_array"] if command["is_enable"])

    return CareerCommandMenu(common["chara_info"]["turn"], commands,
                             frozenset(race["turn"] for race in common["race_history"]))


@dataclass
class CareerLogState:
    """The reconciled log, with this session's source identities and command menus."""

    records: list[dict[str, Any]] = field(default_factory=list)
    window: list[int] = field(default_factory=list)
    sources: dict[tuple[int, int], int] = field(default_factory=dict)
    pool_address: int = 0
    restarting: bool = True
    cursor: dict[str, Any] = field(default_factory=dict)
    choice_observations: list[dict[str, Any]] = field(default_factory=list)
    choice_sources: set[tuple[int, int, int]] = field(default_factory=set)
    command_menus: _Menus = field(default_factory=dict)  # this session's recent turns
    first_session_turn: int = 0
    last_command_turn: int = 0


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

    last_command_turn = max((record["command_turn"] for record in records if record.get("command_turn") is not None),
                            default=0)
    return CareerLogState(records=records, window=window, cursor=payload.get("cursor", {}),
                          choice_observations=choices, last_command_turn=last_command_turn)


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


def _is_command_group(group: dict[str, Any]) -> bool:
    kind = group["type"]["value"]
    return kind == SingleModeLogGroupType.TrainingEvent or kind in _COMMAND_GROUP_TYPES


def _offers_command(group: dict[str, Any], commands: frozenset[tuple[int, int]]) -> bool:
    kind = group["type"]["value"]
    if kind == SingleModeLogGroupType.TrainingEvent:
        return any(command_id == group["training_kind"] for _, command_id in commands)

    return any(command_type == _COMMAND_GROUP_TYPES[kind] for command_type, _ in commands)


def career_command_turn(group: dict[str, Any], turn: int, menus: _Menus, race_turns: frozenset[int],
                        last_command_turn: int, first_session_turn: int) -> tuple[int | None, int]:
    """Return the turn whose command added a group seen at ``turn`` (None if unclear) and the last turn taken."""
    earlier = turn - 1
    if last_command_turn < earlier and first_session_turn <= earlier and earlier not in menus:
        return None, turn  # the earlier turn went unseen and may own the group

    # A group shows up on its command's turn or one later: the earlier turn wins while it offered the command and
    # has no group yet. Race turns only when nothing else fits, as some scenario races run beside a command.
    candidates = [candidate for candidate in (earlier, turn)
                  if candidate > last_command_turn and candidate in menus and _offers_command(group, menus[candidate])]
    if not candidates:
        return None, last_command_turn

    command_turn = next((candidate for candidate in candidates if candidate not in race_turns), candidates[0])
    return command_turn, command_turn


def _session_menus(previous: CareerLogState, menu: CareerCommandMenu) -> _Menus:
    """Add the observed menu to this session's recent ones; a restart starts a new session."""
    menus: _Menus = {}
    if not previous.restarting:
        menus.update(previous.command_menus)

    menus[menu.turn] = menus.get(menu.turn, frozenset()) | menu.commands
    return {turn: commands for turn, commands in menus.items() if turn > menu.turn - _MENU_TURNS_KEPT}


def _observed_timing(state: CareerLogState, entry: CareerLogEntry, observation: CareerLogObservation,
                     race_turns: frozenset[int]) -> dict[str, Any]:
    """When a new record was first seen; a command heading also gets the turn of its command."""
    timing: dict[str, Any] = {"turn": observation.turn,
                              "playing_state": SingleModePlayingState(observation.playing_state).name}
    if entry.substance is not None or not _is_command_group(entry.group):
        return timing

    command_turn, state.last_command_turn = career_command_turn(
            entry.group, observation.turn, state.command_menus, race_turns, state.last_command_turn,
            state.first_session_turn)
    if command_turn is None:
        logger.warning("Career log: no command turn for the %s seen at turn %d",
                       entry.group["type"]["name"], observation.turn)

    timing["command_turn"] = command_turn
    return timing


def _lines_agree(first: list[str], second: list[str]) -> bool:
    """Whether one list of lines opens the other; the shorter one's last line may be cut short."""
    pairs = list(zip(first, second))
    if not pairs:
        return False

    *settled, (left, right) = pairs
    return all(a == b for a, b in settled) and (left.startswith(right) or right.startswith(left))


def _repeats(first: dict[str, Any], heading: dict[str, Any], lines: dict[int, list[str]]) -> bool:
    """Whether a heading repeats the one before it; a repeated command group is one the command rule left unplaced."""
    if heading["group"] != first["group"] or heading["turn"] != first["turn"]:
        return False

    if _is_command_group(heading["group"]):
        unplaced = "command_turn" in heading and heading["command_turn"] is None
        if not unplaced or first.get("command_turn") is None:
            return False

    return _lines_agree(lines[first["sequence"]], lines[heading["sequence"]])


def _replay_roots(records: list[dict[str, Any]]) -> dict[int, int]:
    """Map each replayed heading (an event restarted mid-way) to the first occurrence it repeats."""
    lines: dict[int, list[str]] = defaultdict(list)
    for record in records:
        if record["substance"] is not None:
            lines[record["event_sequence"]].append(record["substance"]["text"])

    roots: dict[int, int] = {}
    previous: dict[str, Any] | None = None
    for record in records:
        if record["substance"] is not None or "turn" not in record:
            continue

        if previous is not None and _repeats(previous, record, lines):
            roots[record["sequence"]] = roots.get(previous["sequence"], previous["sequence"])
        previous = record

    return roots


def _mark_replays(records: list[dict[str, Any]]) -> None:
    """Keep replay_of in step with _replay_roots, replacing records rather than mutating those states share."""
    roots = _replay_roots(records)
    for index, record in enumerate(records):
        root = roots.get(record["sequence"])
        if record["substance"] is not None or record.get("replay_of") == root:
            continue

        # replay_of goes before group and substance
        updated = {key: value for key, value in record.items() if key not in ("replay_of", "group", "substance")}
        if root is not None:
            updated["replay_of"] = root
        records[index] = {**updated, "group": record["group"], "substance": record["substance"]}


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


def reconcile_career_log(previous: CareerLogState, observation: CareerLogObservation,
                         menu: CareerCommandMenu) -> CareerLogState:
    """Source identity wins during a run; repeated text at a new source stays repeated.

    Groups always have a heading record, including before their first substance.
    Previously retained groups have no trustworthy historical turn attribution.
    New command headings get command_turn, and replayed groups replay_of.
    """
    restarting = previous.restarting
    same_pool = previous.pool_address == observation.pool_address and not restarting
    sources = previous.sources if same_pool else {}
    overlap = _restart_overlap(previous, observation.entries) if restarting else []
    state = CareerLogState(records=list(previous.records), pool_address=observation.pool_address, restarting=False,
                           cursor=dict(observation.cursor), choice_observations=list(previous.choice_observations),
                           choice_sources=set(previous.choice_sources) if same_pool else set(),
                           command_menus=_session_menus(previous, menu),
                           first_session_turn=observation.turn if restarting else previous.first_session_turn,
                           last_command_turn=previous.last_command_turn)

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
                timing = _observed_timing(state, entry, observation, menu.race_turns)
            state.records.append({"sequence": sequence, "event_sequence": event_sequence, **timing,
                                  "group": entry.group, "substance": entry.substance})

        state.sources[entry.source] = sequence
        state.window.append(sequence)

    _mark_replays(state.records)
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

    timing = {"turn": record["turn"], "playing_state": record["playing_state"]}
    if "command_turn" in record:
        timing["command_turn"] = record["command_turn"]

    return timing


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


def _fold_replays(events: dict[int, dict[str, Any]], records: list[dict[str, Any]]) -> dict[int, int]:
    """Fold each replayed event into its first occurrence, which keeps the fullest occurrence's text."""
    lines = Counter(record["event_sequence"] for record in records if record["substance"] is not None)
    roots = {record["sequence"]: record["replay_of"] for record in records if "replay_of" in record}
    fullest = {root: root for root in roots.values()}
    for replay, root in roots.items():
        occurrence, first = events.pop(replay), events[root]
        first.setdefault("replays", []).append(replay)
        if lines[replay] > lines[fullest[root]]:
            fullest[root] = replay
            first["effects"] = occurrence["effects"]
            first.pop("selections", None)
            if "selections" in occurrence:
                first["selections"] = occurrence["selections"]

    return roots


def career_events_payload(state: CareerLogState) -> dict[str, Any]:
    """Project canonical log entries and stored choice-effect observations; replays fold into their first event."""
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

    roots = _fold_replays(events, state.records)
    for choice in state.choice_observations:
        event_sequence = choice["event_sequence"]
        events[roots.get(event_sequence, event_sequence)].setdefault("choice_observations", []).append(choice)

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
    for _ in range(_REPLACE_RETRIES):
        try:
            temporary.replace(path)
            return
        except PermissionError:
            time.sleep(_REPLACE_RETRY_SECONDS)

    temporary.replace(path)  # still held, or not writable: the pass fails and the next one writes again


class CareerLogManager:
    """Keep process-local pointer identities out of persistent archive records."""

    _states: dict[Path, CareerLogState] = {}

    @classmethod
    def reset_session(cls) -> None:
        """Forget process-local identities; the next observation resumes from the saved log."""
        cls._states.clear()

    @classmethod
    def write(cls, folder: Path, observation: CareerLogObservation, menu: CareerCommandMenu) -> bool:
        """Reconcile the observation into log.json and events.json, keeping only this career's state in memory."""
        path = folder / "log.json"
        previous = cls._states.get(folder)
        if previous is None:
            previous = _load_log(path)

        state = reconcile_career_log(previous, observation, menu)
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
