from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, TypeAlias

from career_archive import CareerArchiveSnapshot, career_archive_descriptor
from ctypes_utils import C_Ptr
from game_structs.collections import GenericDictionary, GenericList
from game_structs.enums import SingleModePlayingState, SingleModeScenarioId, SingleModeState, TEAM_RACE_PLAYING_STATES
from game_structs.race import RaceInfoObject, SingleRaceStartInfoObject
from game_structs.single_mode import (FactorSelectInfoObject, PartsSingleModeResultRankScoreModelObject,
                                      SingleModeChangeViewManagerObject, SingleModeEventAccesorObject,
                                      SingleModeFactorSelectCommonObject, SingleModeResultSequenceObject,
                                      SingleModeResultSequencePartsObject, SingleModeResultViewControllerObject,
                                      WorkSingleModeChangeParameterInfoObject, WorkSingleModeDataEventInfoObject,
                                      WorkSingleModeDataObject, WorkSingleModeDataRaceStartResultInfoObject,
                                      WorkSingleModeEventChoiceRewardDictionaryEntry, WorkSingleModeHomeInfoObject)
from game_structs.single_mode_scenarios import (WorkSingleModeScenarioFreeObject, WorkSingleModeScenarioLiveObject,
                                                WorkSingleModeScenarioLivePerformanceDataObject,
                                                WorkSingleModeScenarioTeamRaceObject, WorkSingleModeScenarioVenusObject)
from game_structs.trained_chara import TrainedCharaDataObject
from game_structs.ui import SceneManagerObject
from game_structs.work_single_mode_chara import WorkSingleModeCharaDataObject
from json_encoders.career import decode_career_data, decode_career_log
from json_encoders.trained_chara import _decode_trained_chara_entry
from logger import logger
from schema_validation import RuntimeValidatableIl2CppClassManager, TransientRuntimeValidationError
from .common import (ExtractorContext, ExtractorFingerprint, array_fingerprint, dictionary_pointer_fingerprint,
                     list_pointer_fingerprint, object_array_fingerprint, object_list_fingerprint,
                     object_pointer_fingerprint, pointer_fingerprint)
from .trained_chara import resolve_finalized_veteran

ChangeParameterInfoObjectPtr: TypeAlias = C_Ptr[WorkSingleModeChangeParameterInfoObject]
LivePerformancePtr: TypeAlias = C_Ptr[WorkSingleModeScenarioLivePerformanceDataObject]
ChoiceRewardDictPtr: TypeAlias = C_Ptr[GenericDictionary[WorkSingleModeEventChoiceRewardDictionaryEntry]]
FactorChoicesPtr: TypeAlias = C_Ptr[GenericList[C_Ptr[FactorSelectInfoObject]]]


def _live_performance_fingerprint(name: str, value: LivePerformancePtr) -> ExtractorFingerprint:
    if not value:
        return name, 0
    f = value.contents.fields
    return name, value.address, f.dance.value, f.passion.value, f.vocal.value, f.visual.value, f.mental.value


def _career_live_change_parameter_fingerprint(value: ChangeParameterInfoObjectPtr) -> ExtractorFingerprint:
    if not value:
        return "change_parameter", pointer_fingerprint(value)
    fields = value.contents.fields
    return (
        "change_parameter",
        pointer_fingerprint(value),
        _live_performance_fingerprint("performance", fields.performance),
        _live_performance_fingerprint("performance_max", fields.performanceMax),
        ("limit_performance", list_pointer_fingerprint(fields.limitPerformanceTypeList)),
    )


def _career_live_state_fingerprint(value: C_Ptr[WorkSingleModeScenarioLiveObject]) -> ExtractorFingerprint:
    if not value:
        return "scenario_live", pointer_fingerprint(value)
    fields = value.contents.fields
    return (
        "scenario_live",
        pointer_fingerprint(value),
        _live_performance_fingerprint("performance", fields.performance),
        _live_performance_fingerprint("performance_max", fields.performanceMax),
        ("reservedTreeSquareId", fields.reservedTreeSquareId.value),
    )


def _career_team_state_fingerprint(value: C_Ptr[WorkSingleModeScenarioTeamRaceObject],
                                   playing_state: int) -> ExtractorFingerprint:
    if not value:
        return "scenario_team", pointer_fingerprint(value)
    fields = value.contents.fields
    soul_skills = []
    for dictionary in (fields.soulSkillTipsDictionary, fields.spSoulSkillTipsDictionary):
        first_value: ExtractorFingerprint = ("first", ("ptr", 0))
        if dictionary and (entry := dictionary.contents.first()) is not None:
            first_value = object_pointer_fingerprint("first", entry.value)
        soul_skills.append((dictionary_pointer_fingerprint(dictionary), first_value))
    result: ExtractorFingerprint = (
        "scenario_team",
        pointer_fingerprint(value),
        object_list_fingerprint("team_members", fields.teamMemberList),
        object_list_fingerprint("team_deck", fields.deckDataList),
        object_pointer_fingerprint("team_effect", fields.teamEventEffectInfo),
        object_array_fingerprint("team_history", fields.teamRaceHistoryArray),
        object_array_fingerprint("team_skills", fields.skillTipsArray),
        tuple(soul_skills),
    )
    if playing_state in TEAM_RACE_PLAYING_STATES:
        result += (
            fields.finalWinType,
            object_array_fingerprint("frame_order", fields.teamFrameOrderArray),
            object_list_fingerprint("running_deck", fields.runRaceDeckDataList),
            object_array_fingerprint("opponents", fields.opponentListArray),
            object_list_fingerprint("team_results", fields.singleTeamResultList),
            object_pointer_fingerprint("selected_opponent", fields.selectedOpponent),
        )
    return result


def _career_free_change_parameter_fingerprint(value: ChangeParameterInfoObjectPtr) -> ExtractorFingerprint:
    if not value:
        return "change_parameter", pointer_fingerprint(value)
    fields = value.contents.fields
    commands = fields.scenarioFreeCommandInfo
    if commands and (first_command := commands.contents.first()) is not None and first_command:
        first_command_fields = first_command.contents.fields
        command_parameter_deltas = object_array_fingerprint("command_parameter_deltas",
                                                            first_command_fields.params_inc_dec_info_array)
    else:
        command_parameter_deltas = "command_parameter_deltas", ("array", 0, 0), ("first", ("ptr", 0))
    return (
        "change_parameter",
        pointer_fingerprint(value),
        object_list_fingerprint("free_commands", commands),
        command_parameter_deltas,
    )


def _career_free_state_fingerprint(value: C_Ptr[WorkSingleModeScenarioFreeObject]) -> ExtractorFingerprint:
    if not value:
        return "scenario_free", pointer_fingerprint(value)
    fields = value.contents.fields
    npcs = fields.singleModeFreeTwinkleRaceNpcInfoList
    results = fields.singleModeTwikleRaceNpcResultList
    if npcs and (first_npc := npcs.contents.first()) is not None and first_npc:
        first_npc_fields = first_npc.contents.fields
        npc_skills_fingerprint = object_array_fingerprint("npc_skills", first_npc_fields.skillArray)
    else:
        npc_skills_fingerprint = "npc_skills", ("array", 0, 0), ("first", ("ptr", 0))
    if results and (first_result := results.contents.first()) is not None and first_result:
        first_result_fields = first_result.contents.fields
        npc_results_fingerprint = object_list_fingerprint("npc_results", first_result_fields.raceResultList)
    else:
        npc_results_fingerprint = "npc_results", ("list", 0, 0, 0), ("first", ("ptr", 0))
    return (
        "scenario_free",
        pointer_fingerprint(value),
        fields.coinNum.value,
        fields.gainedCoinNum.value,
        fields.shopId.value,
        fields.saleValue.value,
        fields.winPoints.value,
        fields.twinkleRaceRanking.value,
        fields.uncheckedEventAchievementId.value,
        object_array_fingerprint("user_items", fields.userItemInfoArray),
        object_array_fingerprint("shop_items", fields.pickUpItemInfoArray),
        object_array_fingerprint("item_effects", fields.singleModeFreeItemEffectArray),
        object_array_fingerprint("rival_races", fields.singleModeRivalRaceInfoArray),
        object_list_fingerprint("twinkle_npcs", npcs),
        npc_skills_fingerprint,
        object_list_fingerprint("twinkle_results", results),
        npc_results_fingerprint,
    )


def _career_venus_state_fingerprint(value: C_Ptr[WorkSingleModeScenarioVenusObject]) -> ExtractorFingerprint:
    if not value:
        return "scenario_venus", pointer_fingerprint(value)
    fields = value.contents.fields
    return (
        "scenario_venus",
        pointer_fingerprint(value),
        object_array_fingerprint("spirits", fields.spiritInfoArray),
        object_array_fingerprint("active_effects", fields.venusSpiritActiveEffectInfoArray),
        object_array_fingerprint("goddesses", fields.venusCharaInfoArray),
        object_array_fingerprint("command_spirits", fields.venusCharaCommandInfoArray),
        object_array_fingerprint("race_history", fields.venusRaceHistoryArray),
        object_pointer_fingerprint("race_start", fields.raceStartInfo),
        ("race_scenario", fields.raceScenario.address),
        object_pointer_fingerprint("race_condition", fields.venusRaceCondition),
        ("live_item_id", fields.liveItemId),
        object_pointer_fingerprint("race_reward", fields.raceRewardInfo),
    )


def _career_scenario_fingerprint(career: WorkSingleModeDataObject,
                                 chara: WorkSingleModeCharaDataObject) -> ExtractorFingerprint:
    fields = career.fields
    chara_fields = chara.fields
    scenario_id = chara_fields.scenarioId.value
    if scenario_id == SingleModeScenarioId.URA:
        ura = chara_fields.workScenarioURA
        if not ura:
            return "scenario_ura", pointer_fingerprint(ura)
        return "scenario_ura", pointer_fingerprint(ura), ura.contents.fields.versusLevel.value
    if scenario_id == SingleModeScenarioId.TeamRace:
        return _career_team_state_fingerprint(chara_fields.teamRace, fields.playingState.value)
    if scenario_id == SingleModeScenarioId.Live:
        return (
            "scenario_live",
            _career_live_change_parameter_fingerprint(fields.changeParameterInfo),
            _career_live_state_fingerprint(chara_fields.scenarioLive),
        )
    if scenario_id == SingleModeScenarioId.Free:
        return (
            "scenario_free",
            _career_free_change_parameter_fingerprint(fields.changeParameterInfo),
            _career_free_state_fingerprint(chara_fields.workScenarioFree),
        )
    if scenario_id == SingleModeScenarioId.Venus:
        return _career_venus_state_fingerprint(chara_fields.scenarioVenus)
    return "scenario_unsupported", scenario_id


def _career_active_chara_collections_fingerprint(chara: WorkSingleModeCharaDataObject) -> ExtractorFingerprint:
    fields = chara.fields
    return (
        "chara_collections",
        object_list_fingerprint("acquired_skills", fields.acquiredSkillList),
        ("disabled_skills", list_pointer_fingerprint(fields.disableSkillIdList)),
        object_list_fingerprint("skill_tips", fields.skillTipsList),
        object_list_fingerprint("evaluations", fields.evaluationList),
        ("nicknames", array_fingerprint(fields.acquiredNickNameIdArray)),
        ("chara_effects", array_fingerprint(fields.charaEffectIdArray)),
    )


def _active_home_info_fingerprint(home_info: C_Ptr[WorkSingleModeHomeInfoObject]) -> ExtractorFingerprint:
    if not home_info:
        return "home_info", pointer_fingerprint(home_info)
    command_lists_dict = home_info.contents.fields.turnInfoListDic
    if command_lists_dict and (first_command_list := command_lists_dict.contents.first()) is not None:
        command_list_fingerprint = object_list_fingerprint("commands", first_command_list.value)
    else:
        command_list_fingerprint = "commands", ("list", 0, 0, 0), ("first", ("ptr", 0))
    return (
        "home_info",
        pointer_fingerprint(home_info),
        dictionary_pointer_fingerprint(command_lists_dict),
        command_list_fingerprint,
    )


def _career_log_fingerprint(career: WorkSingleModeDataObject) -> ExtractorFingerprint:
    if not (pool_ptr := career.fields.groupLogPool):
        return "log", 0
    pool = pool_ptr.contents.fields
    result: ExtractorFingerprint = (
        "log", pool_ptr.address, object_list_fingerprint("groups", pool.logGroupPool),
        object_pointer_fingerprint("current_group", pool.currentGroup),
        pool.currentEventInfoType, pool.eventTitleName.address,
    )
    if not pool.currentGroup:
        return result
    group = pool.currentGroup.contents.fields
    result += (group.groupType, group.eventTitle.address, group.dressId, group.genderId,
               group.trainingLev, group.trainingKind, group.supportCardId, group.talkerId,
               object_list_fingerprint("substances", group.substList))
    if group.substList and (tail_ptr := group.substList.contents.last()):
        tail = tail_ptr.contents.fields
        result += (tail_ptr.address, tail.name.address, tail.text.address, tail.colorText.address,
                   tail.sheetId.address, tail.selectorLabel.address, tail.voiceIndex,
                   tail.logType, tail.soundType, tail.isResult, tail.forceSetMobIcon,
                   tail.analyzeResultIconId, list_pointer_fingerprint(tail.charaIdList))
    return result


@dataclass(frozen=True)
class CareerChoiceSources:
    """Retained career event and its populated, event-matched reward cache."""

    event: WorkSingleModeDataEventInfoObject
    rewards: ChoiceRewardDictPtr


def _career_event_accessor(data: CareerDataExtractionData) -> C_Ptr[SingleModeEventAccesorObject] | None:
    """Return what the game made on entering its last story, holding that story's event; each entry makes a new one."""
    change_view = data.single_mode_change_view
    if not change_view or not (accessor := change_view.contents.fields.eventInfoAccesor):
        return None
    # The declared interface can also hold a gallery accessor. Do not interpret
    # that object as a career event (or quarantine the extractor for its type).
    expected = RuntimeValidatableIl2CppClassManager.get_expected_type_metadata_handle(SingleModeEventAccesorObject)
    actual = accessor.contents._il2cpp_obj.klass
    if expected is not None and (not actual or actual.contents.typeMetadataHandle.address != expected):
        return None

    return accessor


def _career_choice_sources(data: CareerDataExtractionData) -> CareerChoiceSources | None:
    if not (accessor := data.event_accessor()) or not (event_ptr := accessor.contents.fields.eventInfo):
        return None

    event = event_ptr.contents
    fields = data.career.fields
    # ApplyEventChoiceRewardData writes the event ID after populating the cache.
    # Neither the retained event nor the cache proves a choice box is visible.
    if not fields.cachedRewardEventId or fields.cachedRewardEventId != event.fields.eventId.value:
        return None
    cache = fields.eventChoiceRewardDict
    if not cache or cache.contents.first() is None:
        return None
    return CareerChoiceSources(event, cache)


def _career_choice_fingerprint(sources: CareerChoiceSources | None) -> ExtractorFingerprint:
    if sources is None:
        return "choice_rewards", None
    first = sources.rewards.contents.first()
    branch: ExtractorFingerprint = ("first", ("ptr", 0))
    if first is not None and first.value:
        branch = object_array_fingerprint("branches", first.value.contents.fields.branchRewardArray)
    event = sources.event.fields
    return ("choice_rewards", event.eventId.value, event.storyId.value,
            dictionary_pointer_fingerprint(sources.rewards), branch)


def resume_factor_select_fingerprint(value: C_Ptr[SingleModeFactorSelectCommonObject]) -> ExtractorFingerprint:
    """Track retained selection identity, counters and the shallow choice array."""
    result: ExtractorFingerprint = (object_pointer_fingerprint("factor_select", value),)
    if value:
        fields = value.contents.fields
        result += (fields.lottery_count, fields.lottery_remain_num, fields.select_lottery_id,
                   object_array_fingerprint("factor_choices", fields.factor_select_info_array))
    return result


def _career_pending_actions_fingerprint(career: WorkSingleModeDataObject) -> ExtractorFingerprint:
    """Track pending events, factor choices and reserved race decks."""
    f = career.fields
    queues = f.storyInfoListDic
    queue_versions = tuple(
            (entry.key, object_list_fingerprint("events", entry.value)) for entry in queues.contents
    ) if queues else ()
    result: ExtractorFingerprint = (
        dictionary_pointer_fingerprint(queues), queue_versions, resume_factor_select_fingerprint(f.resumeFactorSelect))
    context = f.character.contents.fields.raceReserveContext
    if context and (repository := context.contents.fields.reserveRepository):
        entities = repository.contents.fields.entities
        result += (object_array_fingerprint("reserved_decks", entities),)
        if entity := entities.first():
            result += (object_pointer_fingerprint("first_deck", entity.contents.fields.deckInfo),)
    return result


@dataclass(frozen=True)
class CareerRaceSources:
    """Race sources associated with the current observation.

    ``loaded`` is the retained RaceStartResultInfo whose saved character,
    turn, playing state and program match this career. Its nullable members
    describe that loaded context; runtime values must not replace its nulls.
    ``runtime`` is RaceInfo validated against the start program and seed.
    """

    start: C_Ptr[SingleRaceStartInfoObject]
    loaded: C_Ptr[WorkSingleModeDataRaceStartResultInfoObject] | None
    runtime: C_Ptr[RaceInfoObject] | None


def _career_race_sources(career: WorkSingleModeDataObject,
                         runtime: C_Ptr[RaceInfoObject] | None) -> CareerRaceSources | None:
    fields = career.fields
    phase = fields.playingState.value
    chara = fields.character.contents.fields
    program_id = chara.entryProgramId.value
    if program_id <= 0:
        return None
    holder = fields.raceStartResultInfoData
    if not holder:
        return None
    retained_fields = holder.contents.fields
    if not (start := retained_fields.startInfo):
        return None
    start_fields = start.contents.fields
    if start_fields.program_id != program_id or not start_fields.race_horse_data:
        return None
    if len(start_fields.race_horse_data) == 0:
        return None
    if runtime:
        race = runtime.contents.fields
        if (race.singleRaceProgramId, race.randomSeed) != (start_fields.program_id, start_fields.random_seed):
            logger.debug("career_data: ignoring RaceInfo for a different program/seed")
            runtime = None
    loaded: C_Ptr[WorkSingleModeDataRaceStartResultInfoObject] | None = None
    if retained := retained_fields.charaInfo:
        chara_state = (chara.id.value, fields.totalTurnNum.value, phase, program_id)
        saved = retained.contents.fields
        saved_state = (saved.single_mode_chara_id, saved.turn, saved.playing_state, saved.race_program_id)
        if chara_state == saved_state:
            loaded = holder
    if loaded is None and runtime is None:
        return None
    return CareerRaceSources(start, loaded, runtime)


def _career_race_fingerprint(sources: CareerRaceSources | None) -> ExtractorFingerprint:
    if sources is None:
        return "race", None
    start = sources.start.contents.fields
    result: ExtractorFingerprint = (
        "race", sources.start.address, start.program_id, start.random_seed, start.continue_num,
        object_array_fingerprint("horses", start.race_horse_data),
        object_pointer_fingerprint("loaded", sources.loaded) if sources.loaded else ("ptr", 0),
        object_pointer_fingerprint("runtime", sources.runtime) if sources.runtime else ("ptr", 0),
    )
    if sources.loaded:
        loaded = sources.loaded.contents.fields
        result += (loaded.raceScenario.address, loaded.prevGradeType,
                   object_pointer_fingerprint("reward", loaded.rewardInfo),
                   object_pointer_fingerprint("add_trophy", loaded.addTrophyInfo),
                   object_pointer_fingerprint("trophy_reward", loaded.trophyRewardInfo))
    if sources.runtime:
        race = sources.runtime.contents.fields
        result += (race.season,)
        if not sources.loaded:
            result += (race.prevGradeType, race.simDataBase64.address,
                       object_pointer_fingerprint("race_reward", race.raceRewardSingle))
    return result


@dataclass(frozen=True)
class CareerFactorSources:
    """Current result-screen offers, independent of the retained load response."""

    path: tuple[int, ...]
    choices: FactorChoicesPtr
    rank_model: C_Ptr[PartsSingleModeResultRankScoreModelObject]

    @staticmethod
    def _comparison_choices(parts: C_Ptr[SingleModeResultSequencePartsObject]) \
            -> tuple[FactorChoicesPtr, tuple[int, ...]] | None:
        if not parts or not (selector := parts.contents.fields.factorSelect):
            return None

        if not (model := selector.contents.fields.model):
            return None

        if not (choices := model.contents.fields.factorSelectInfoList):
            raise TransientRuntimeValidationError('Spark comparison choices are not initialized')

        return choices, (parts.address, selector.address, model.address)

    @staticmethod
    def result_sequence(scene: SceneManagerObject, character_id: int) \
            -> tuple[tuple[int, ...], SingleModeResultSequenceObject] | None:
        """Resolve a matching result flow even after its spark-selection step ends."""
        if not (controller := scene.fields.currentViewController):
            return None

        if not (klass := controller.contents.klass):
            return None
        view = klass.contents

        if view.namespaze.as_string != 'Gallop' or view.name.as_string != 'SingleModeResultViewController':
            return None

        typed = C_Ptr[SingleModeResultViewControllerObject](controller.address)
        if not (sequence := typed.contents.fields.sequence):
            return None
        result = sequence.contents

        if not (rank := result.fields.rankScoreModel) or rank.contents.fields.characterId != character_id:
            return None

        return (controller.address, sequence.address, rank.address), result

    @classmethod
    def from_scene(cls, scene: SceneManagerObject, character_id: int) -> CareerFactorSources | None:
        if (result := cls.result_sequence(scene, character_id)) is None:
            return None

        path, sequence = result
        fields = sequence.fields
        rank = fields.rankScoreModel
        # Comparison offers supersede the original model and remain after selection.
        if (comparison := cls._comparison_choices(fields.sequenceParts)) is not None:
            choices, route = comparison
            return cls(path + route, choices, rank)

        if not (initial := fields.factorModel):
            return None

        if not (choices := initial.contents.fields.factorSelectInfoList):
            return None

        return cls(path + (initial.address,), choices, rank)

    def fingerprint(self) -> ExtractorFingerprint:
        if not (first := self.choices.contents.first()):
            raise TransientRuntimeValidationError('Spark choices are not initialized')

        rank = self.rank_model.contents.fields
        return ("factor_offers", self.path, rank.characterId, rank.rankScore, rank.trainingRank,
                list_pointer_fingerprint(self.choices), first.address,
                object_array_fingerprint("factors", first.contents.fields.factor_info_array))


@dataclass(frozen=True)
class CareerDataExtractionData:
    """Stable active-career input rooted at ``WorkDataManager.singleMode``."""

    career_ptr: C_Ptr[WorkSingleModeDataObject]
    context: ExtractorContext
    race_info: C_Ptr[RaceInfoObject] | None = None
    finalized_veteran: C_Ptr[TrainedCharaDataObject] | None = None
    single_mode_change_view: C_Ptr[SingleModeChangeViewManagerObject] | None = None

    def event_accessor(self) -> C_Ptr[SingleModeEventAccesorObject] | None:
        return _career_event_accessor(self)

    def choice_sources(self) -> CareerChoiceSources | None:
        return _career_choice_sources(self)

    def race_sources(self) -> CareerRaceSources | None:
        return _career_race_sources(self.career, self.race_info)

    def factor_sources(self) -> CareerFactorSources | None:
        character_id = self.career.fields.character.contents.fields.cardId.value // 100
        return CareerFactorSources.from_scene(self.context.scene_manager, character_id)

    @property
    def career(self) -> WorkSingleModeDataObject:
        return self.career_ptr.contents

    @property
    def start_time(self) -> str:
        career_fields = self.career.fields
        chara = career_fields.character.contents
        return chara.fields.startTime.value_or()

    def fingerprint(self) -> ExtractorFingerprint:
        career = self.career
        fields = career.fields
        chara = fields.character.contents
        chara_fields = chara.fields
        veteran = self.finalized_veteran
        factors = self.factor_sources()
        active_view = (
            pointer_fingerprint(self.career_ptr),
            chara_fields.id.value,
            chara_fields.cardId.value,
            chara_fields.scenarioId.value,
            chara_fields.routeId.value,
            chara_fields.startTime.value_or(),
            fields.totalTurnNum.value,
            fields.state.value,
            fields.playingState.value,
            chara_fields.entryProgramId.value,
            chara_fields.scenarioProgress.value,
            _active_home_info_fingerprint(fields.homeInfo),
            _career_active_chara_collections_fingerprint(chara),
            _career_scenario_fingerprint(career, chara),
        )
        return (
            "career_data",
            active_view,
            _career_race_fingerprint(self.race_sources()),
            _career_pending_actions_fingerprint(career),
            _career_log_fingerprint(career),
            _career_choice_fingerprint(self.choice_sources()),
            factors.fingerprint() if factors is not None else ("factor_offers", None),
            object_pointer_fingerprint("finalized_veteran", veteran) if veteran else ("ptr", 0),
        )


def resolve_active_career_data_ptr(context: ExtractorContext) -> Optional[C_Ptr[WorkSingleModeDataObject]]:
    wdm = context.work_data_manager
    career_data_ptr = wdm.fields.singleMode
    if not career_data_ptr:
        return None

    fields = career_data_ptr.contents.fields
    if not fields.isExistPlayingData:
        return None

    if not fields.isPlaying:
        if not fields.character:
            return None

        character_id = fields.character.contents.fields.cardId.value // 100
        if CareerFactorSources.result_sequence(context.scene_manager, character_id) is None:
            return None

    if not fields.character:
        logger.debug("WorkSingleModeData.character is null")
        return None

    return career_data_ptr


def is_career_data_ready(data: CareerDataExtractionData) -> bool:
    """Return whether the career root has a coherent archive payload."""

    career = data.career
    fields = career.fields
    chara = fields.character.contents.fields

    if fields.playingState.value == SingleModePlayingState.None_:
        return False

    if chara.id.value <= 0 or chara.cardId.value <= 0 or fields.totalTurnNum.value <= 0:
        return False

    if not chara.startTime.value_or():
        return False

    if not (home_info := fields.homeInfo):
        return False

    if not (command_lists_dict := home_info.contents.fields.turnInfoListDic):
        return False

    if (first_command_list := command_lists_dict.contents.first()) is None or not first_command_list.value:
        return False

    return len(first_command_list.value.contents) > 0


def resolve_career_snapshot(context: ExtractorContext) -> Optional[CareerDataExtractionData]:
    """Resolve a career observation after checking its activity and archive readiness."""

    career_ptr = resolve_active_career_data_ptr(context)
    if career_ptr is None:
        return None
    data = CareerDataExtractionData(career_ptr=career_ptr, context=context)
    if not is_career_data_ready(data):
        return None
    return data


def resolve_career_snapshot_data(context: ExtractorContext) -> Optional[CareerDataExtractionData]:
    data = resolve_career_snapshot(context)
    if data is None:
        return None
    race_static = context.race_manager_static

    finalized_veteran: C_Ptr[TrainedCharaDataObject] | None = None
    career_fields = data.career.fields
    if career_fields.state.value == SingleModeState.FinishComplete:
        chara = career_fields.character.contents.fields
        chara_identity = (chara.cardId.value, chara.scenarioId.value, chara.fanCount.value)
        finalized_veteran = resolve_finalized_veteran(context.work_data_manager, chara_identity)

    return CareerDataExtractionData(
            career_ptr=data.career_ptr,
            context=data.context,
            race_info=race_static.raceInfo if race_static else None,
            finalized_veteran=finalized_veteran,
            single_mode_change_view=context.single_mode_change_view,
    )


def extract_career_snapshot(data: CareerDataExtractionData) -> CareerArchiveSnapshot:
    payload = decode_career_data(data)
    chara_info = payload["single_mode_load_common"]["chara_info"]
    key, identity = career_archive_descriptor(data)
    logger.info("Decoded active career data: chara=%d card=%d turn=%d",
                chara_info["single_mode_chara_id"], chara_info["card_id"], chara_info["turn"])
    finalized_veteran = _decode_trained_chara_entry(data.finalized_veteran.contents) if data.finalized_veteran else None
    return CareerArchiveSnapshot(key, chara_info["turn"], identity, payload, decode_career_log(data), finalized_veteran)


def career_snapshot_output_key(snapshot: CareerArchiveSnapshot) -> str:
    return snapshot.key
