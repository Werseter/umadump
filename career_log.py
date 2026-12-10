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

from game_structs.enums import (SingleModeEventPlayTiming, SingleModeLogGroupType, SingleModePlayingState,
                                StoryLogInfoType, TrainingCommandId)
from logger import logger

_COMMAND_GROUP_TYPES = frozenset({SingleModeLogGroupType.TrainingEvent, SingleModeLogGroupType.RestEvent,
                                  SingleModeLogGroupType.OutingEvent, SingleModeLogGroupType.HealthRoomEvent})
# Commands logged after the server replies, so never at the start of their own turn
_LOGGED_AFTER_REPLY = frozenset({SingleModeLogGroupType.TrainingEvent, SingleModeLogGroupType.OutingEvent})
_STORY_GROUP_TYPES = frozenset({SingleModeLogGroupType.MainCharaEvent, SingleModeLogGroupType.SupportCharaEvent,
                                SingleModeLogGroupType.MainScenarioEvent, SingleModeLogGroupType.TypicalCharaEvent,
                                SingleModeLogGroupType.TypicalCharaNoIconEvent})
# Groups that are never their turn's action, a command or race
_SIDE_GROUP_TYPES = frozenset({SingleModeLogGroupType.ShopItemUseEvent, SingleModeLogGroupType.LiveSkillGet,
                               SingleModeLogGroupType.VenusSpirit})
# Whether events of a play timing play after their turn's action (True) or before it; other timings are not counted
_TIMING_AFTER_ACTION: dict[int, bool] = {
    SingleModeEventPlayTiming.TurnStart: False,
    SingleModeEventPlayTiming.RaceStart: False,
    SingleModeEventPlayTiming.RaceEnd: True,
    SingleModeEventPlayTiming.CommandStart: True,
    SingleModeEventPlayTiming.Continue: False,
    SingleModeEventPlayTiming.MiniGameEnd: True,
    SingleModeEventPlayTiming.TeamRaceEnd: True,
    SingleModeEventPlayTiming.TeamRaceAfterEvent: True,
    SingleModeEventPlayTiming.TeamRaceAfterTeamParameterRankUp: False,
    SingleModeEventPlayTiming.LiveEnd: True,
    SingleModeEventPlayTiming.GRSEnd: True,
}
_RESTART_OVERLAP_MINIMUM = 3  # entries, and distinct lines among them, before a restart reuses saved records
_REPLACE_RETRIES = 10  # a reader holding a file open on Windows blocks replacing it while it reads
_REPLACE_RETRY_SECONDS = 0.05
_COLOR_TAG = re.compile(r"</?color(?:=[^>]+)?>")

# (turn, event_id, story_id, whether it plays after the turn's action)
type _KnownEvents = set[tuple[int, int, int, bool]]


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
class CareerLogEvent:
    """An event the server delivered, the same one while it waits to play (pending) and once its story began."""

    address: int
    event_id: int
    story_id: int
    play_timing: int
    pending: bool = field(compare=False)
    entry: int = field(default=0, compare=False)  # once begun: the object the game makes on entering its story


@dataclass(frozen=True)
class CareerLogObservation:
    """One pass's view of the log pool and its cursor."""

    pool_address: int
    turn: int
    playing_state: int
    cursor: dict[str, Any]
    entries: tuple[CareerLogEntry, ...]
    choice: CareerChoiceObservation | None = None
    events: tuple[CareerLogEvent, ...] = ()


@dataclass
class CareerLogState:
    """The reconciled log, with this session's source identities and events."""

    records: list[dict[str, Any]] = field(default_factory=list)
    window: list[int] = field(default_factory=list)
    sources: dict[tuple[int, int], int] = field(default_factory=dict)
    pool_address: int = 0
    restarting: bool = True
    cursor: dict[str, Any] = field(default_factory=dict)
    choice_observations: list[dict[str, Any]] = field(default_factory=list)
    choice_sources: set[tuple[int, int, int]] = field(default_factory=set)
    event_observations: list[dict[str, Any]] = field(default_factory=list)
    observed_turn: int = 0  # by the last pass
    observed_events: set[CareerLogEvent] = field(default_factory=set)  # waiting, since a story was last entered
    begun_event: CareerLogEvent | None = None  # the last one seen
    known_events: _KnownEvents = field(default_factory=set)  # the observed ones whose turn is clear
    action_turn: int | None = None  # of the last command or race, with the story headings since
    unsettled_stories: list[int] = field(default_factory=list)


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

    events = payload.get("event_observations", [])
    if not isinstance(events, list):
        raise ValueError(f"Invalid career event observations: {path}")

    for index, event in enumerate(events, 1):
        if (not isinstance(event, dict) or event.get("sequence") != index
                or any(type(event.get(key)) is not int for key in ("turn", "event_id", "story_id", "play_timing"))
                or "event_turn" not in event or not (event["event_turn"] is None or type(event["event_turn"]) is int)):
            raise ValueError(f"Invalid career event observation: {path}")

    return CareerLogState(records=records, window=window, cursor=payload.get("cursor", {}),
                          choice_observations=choices, event_observations=events)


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
    return group["type"]["value"] in _COMMAND_GROUP_TYPES


def _event_turn(previous: CareerLogState, observation: CareerLogObservation, event: CareerLogEvent) -> int | None:
    """Return the turn of an event this pass sees, unless it is unclear or the event's play timing is not counted."""
    after_action = _TIMING_AFTER_ACTION.get(event.play_timing)
    if after_action is None:
        return None

    at_turn_start = observation.playing_state == SingleModePlayingState.TurnStart
    turn = observation.turn - 1 if after_action and at_turn_start else observation.turn
    if event.pending:
        turn_is_clear = turn == observation.turn  # an event after the action can't wait before it: a torn read
    else:  # its story began at some point since the last pass
        turn_is_clear = previous.observed_turn == turn or not after_action and previous.action_turn == turn - 1

    return turn if turn_is_clear else None


def _same_entry(event: CareerLogEvent | None, other: CareerLogEvent | None) -> bool:
    """Whether two begun events are one entry into a story; entering one again makes a new entry."""
    return event == other and (event is None or other is not None and event.entry == other.entry)


def _see_events(previous: CareerLogState,
                observation: CareerLogObservation) -> tuple[_KnownEvents, list[dict[str, Any]]]:
    """Add the events this pass sees to those counted, if their turn is clear, and record each once."""
    known, records = set(previous.known_events), list(previous.event_observations)
    for event in observation.events:
        seen = event in previous.observed_events
        # A begun event is new unless the last pass saw its entry, or saw it waiting since; a pending one may be a
        # recurring story's, at a reused address. The begun event a session starts with is of an unclear turn.
        if not event.pending and (seen or previous.restarting or _same_entry(event, previous.begun_event)):
            continue

        turn = _event_turn(previous, observation, event)
        ids = {"event_id": event.event_id, "story_id": event.story_id, "play_timing": event.play_timing}
        if turn is not None:
            known.add((turn, event.event_id, event.story_id, _TIMING_AFTER_ACTION[event.play_timing]))
            # A waiting event is seen again on every pass, and after a restart
            if any(record["event_turn"] == turn and ids.items() <= record.items() for record in records):
                continue
        elif seen:
            continue

        records.append({"sequence": len(records) + 1, "turn": observation.turn,
                        "playing_state": SingleModePlayingState(observation.playing_state).name,
                        "event_turn": turn, **ids})

    return known, records


def _session_action_turn(records: list[dict[str, Any]], observation: CareerLogObservation) -> int | None:
    """Return the turn of the last action when a session starts, if the saved log has it."""
    action_turn: int | None = 0
    for record in records:
        kind = record["group"]["type"]["value"]
        if record["substance"] is None and kind not in _STORY_GROUP_TYPES | _SIDE_GROUP_TYPES:
            action_turn = record.get("command_turn", record.get("event_turn"))

    last = observation.turn - (observation.playing_state == SingleModePlayingState.TurnStart)
    return action_turn if action_turn is not None and action_turn >= last else None


def _story_turns(action_turn: int, seen_turns: list[int], known_events: _KnownEvents) -> list[int | None]:
    """Return the turns of the stories logged after a turn's action: first that turn's, then the next turn's."""
    on_time = seen_turns.count(action_turn)
    same_turn = sum(after_action and turn == action_turn for turn, *_, after_action in known_events)
    next_turn = sum(not after_action and turn == action_turn + 1 for turn, *_, after_action in known_events)

    # Stories between the counted ones stay unclear, as do all late ones if the counts clash
    same_until, next_from = max(on_time, same_turn), len(seen_turns) - next_turn
    if same_until > next_from or any(turn - action_turn not in (0, 1) for turn in seen_turns):
        same_until, next_from = on_time, len(seen_turns)

    return [action_turn if index < same_until else None if index < next_from else action_turn + 1
            for index in range(len(seen_turns))]


def _settle_stories(state: CareerLogState, action_turn: int | None) -> None:
    """Settle the stories logged since the last action, before a new one."""
    if action_turn is not None and action_turn == state.action_turn:
        return  # a scenario race after its turn's command or race

    if state.action_turn is not None and action_turn is not None:
        stories = [state.records[sequence - 1] for sequence in state.unsettled_stories]
        turns = _story_turns(state.action_turn, [story["turn"] for story in stories], state.known_events)
        for story, turn in zip(stories, turns):
            if story["event_turn"] is None:
                state.records[story["sequence"] - 1] = {**story, "event_turn": turn}
    elif action_turn is not None:  # this turn's events may have followed an unclear action, whose stories are dropped
        state.known_events = {known for known in state.known_events if known[0] != action_turn}

    state.action_turn, state.unsettled_stories = action_turn, []


def _command_turn(state: CareerLogState, previous: CareerLogState, observation: CareerLogObservation,
                  kind: int) -> int | None:
    """Return the turn of a command whose heading this pass sees first, unless it is unclear."""
    after_reply = kind in _LOGGED_AFTER_REPLY
    last = observation.turn - (after_reply and observation.playing_state == SingleModePlayingState.TurnStart)
    if state.action_turn is not None:  # every turn has one action, so this is the one after the last
        turn = state.action_turn + 1
        return turn if min(previous.observed_turn, last) <= turn <= last else None

    # The heading came after the last pass, and after a reply that may have moved the turn on
    return last if previous.observed_turn - after_reply >= last else None


def _race_turn(previous: CareerLogState, observation: CareerLogObservation) -> int | None:
    """Return the turn of a race whose result this pass sees first, unless a missed turn makes it unclear."""
    last = observation.turn - (observation.playing_state == SingleModePlayingState.TurnStart)
    return last if previous.observed_turn >= last else None


def _observed_timing(state: CareerLogState, previous: CareerLogState, entry: CareerLogEntry,
                     observation: CareerLogObservation) -> dict[str, Any]:
    """When a new record was first seen; a heading also gets the turn of its command, or of its race or story."""
    timing: dict[str, Any] = {"turn": observation.turn,
                              "playing_state": SingleModePlayingState(observation.playing_state).name}
    if entry.substance is not None:
        return timing

    kind = entry.group["type"]["value"]
    if _is_command_group(entry.group):
        command_turn = _command_turn(state, previous, observation, kind)
        if command_turn is None:
            logger.warning("Career log: no command turn for the %s seen at turn %d",
                           entry.group["type"]["name"], observation.turn)

        timing["command_turn"] = command_turn
        _settle_stories(state, command_turn)
    elif kind == SingleModeLogGroupType.RaceEvent:
        race_turn = _race_turn(previous, observation)
        timing["event_turn"] = race_turn
        _settle_stories(state, race_turn)
    elif kind in _STORY_GROUP_TYPES:
        on_time = observation.turn in (1, state.action_turn)  # any other turn may have moved on first
        timing["event_turn"] = observation.turn if on_time else None
        state.unsettled_stories.append(len(state.records) + 1)
    elif kind not in _SIDE_GROUP_TYPES:
        state.action_turn = None  # a group type new to umadump may be an action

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


def reconcile_career_log(previous: CareerLogState, observation: CareerLogObservation) -> CareerLogState:
    """Source identity wins during a run; repeated text at a new source stays repeated.

    Groups always have a heading record, including before their first substance.
    Previously retained groups have no trustworthy historical turn attribution.
    New command headings get command_turn, story and race headings event_turn, and replayed groups replay_of.
    """
    restarting = previous.restarting
    same_pool = previous.pool_address == observation.pool_address and not restarting
    sources = previous.sources if same_pool else {}
    overlap = _restart_overlap(previous, observation.entries) if restarting else []
    begun_event = next((event for event in observation.events if not event.pending), previous.begun_event)
    # Entering a story forgets the events seen waiting before it: a later event may reuse their address
    seen_events = previous.observed_events if _same_entry(begun_event, previous.begun_event) else set()
    known_events, event_observations = _see_events(previous, observation)
    state = CareerLogState(records=list(previous.records), pool_address=observation.pool_address, restarting=False,
                           cursor=dict(observation.cursor), choice_observations=list(previous.choice_observations),
                           choice_sources=set(previous.choice_sources) if same_pool else set(),
                           event_observations=event_observations,
                           observed_turn=observation.turn,
                           observed_events=seen_events | {event for event in observation.events if event.pending},
                           begun_event=begun_event,
                           known_events=known_events, action_turn=previous.action_turn,
                           unsettled_stories=list(previous.unsettled_stories))
    if sources and sources.keys().isdisjoint(entry.source for entry in observation.entries):
        state.action_turn = None  # the game emptied its log, perhaps with headings not seen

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
                timing = _observed_timing(state, previous, entry, observation)
            state.records.append({"sequence": sequence, "event_sequence": event_sequence, **timing,
                                  "group": entry.group, "substance": entry.substance})

        state.sources[entry.source] = sequence
        state.window.append(sequence)

    if restarting:
        state.action_turn = _session_action_turn(state.records, observation)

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
    for key in ("command_turn", "event_turn"):
        if key in record:
            timing[key] = record[key]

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
        "event_source": "WorkSingleModeData.storyInfoListDic and successionEventInfo, and the retained career event",
        "event_observations": state.event_observations,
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
    def write(cls, folder: Path, observation: CareerLogObservation) -> bool:
        """Reconcile the observation into log.json and events.json, keeping only this career's state in memory."""
        path = folder / "log.json"
        previous = cls._states.get(folder)
        if previous is None:
            previous = _load_log(path)

        state = reconcile_career_log(previous, observation)
        changed = (state.records != previous.records or state.window != previous.window
                   or state.cursor != previous.cursor or state.choice_observations != previous.choice_observations
                   or state.event_observations != previous.event_observations)
        write = changed or not path.exists() or not (folder / "events.json").exists()
        if write:
            # Commit the canonical log last. A failed companion write must not make
            # a retry reload the newly persisted short window as an unknown restart.
            _replace_json(folder / "events.json", career_events_payload(state))
            _replace_json(path, _log_payload(state))
            logger.info("career_data[%s]: updated log.json and events.json", folder.name)

        cls._states = {folder: state}
        return write
