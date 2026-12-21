from __future__ import annotations

from ctypes import c_bool, c_float, c_int32, c_int64, c_uint64
from typing import Literal as L

from ctypes_utils import ArrayType, CStructureDataclass, C_Int, C_Ptr, C_UDeclPtr
from game_structs.collections import GenericArrayPtr
from game_structs.single_mode import ViewControllerBaseStorage
from game_structs.strings import SystemStringObjectPtr
from game_structs.trained_chara import FactorExtendObject, FactorInfoObject, TrainedCharaDataObject
from il2cpp_structs import RuntimeIl2CppObject
from schema_validation import register_runtime_validatable


# ---------------------------------------------------------------------------
# Gallop.HonorData
# ---------------------------------------------------------------------------

class HonorDataFields(CStructureDataclass):
    honor_id: C_Int[c_int32]
    _ignored_1: c_int32  # omitted: step
    _ignored_2: C_UDeclPtr  # omitted: create_time


@register_runtime_validatable('Gallop::HonorData')
class HonorDataObject(CStructureDataclass):
    _il2cpp_obj: RuntimeIl2CppObject
    fields: HonorDataFields


# ---------------------------------------------------------------------------
# Gallop.CircleInfoAtFriend
# ---------------------------------------------------------------------------

class CircleInfoAtFriendFields(CStructureDataclass):
    circle_id: C_Int[c_int32]
    name: SystemStringObjectPtr
    _ignored_1: c_int32  # omitted: monthly_rank


@register_runtime_validatable('Gallop::CircleInfoAtFriend')
class CircleInfoAtFriendObject(CStructureDataclass):
    _il2cpp_obj: RuntimeIl2CppObject
    fields: CircleInfoAtFriendFields


# ---------------------------------------------------------------------------
# Gallop.CircleUser
# ---------------------------------------------------------------------------

class CircleUserFields(CStructureDataclass):
    viewer_id: C_Int[c_int64]
    circle_id: C_Int[c_int32]
    membership: C_Int[c_int32]
    join_time: SystemStringObjectPtr
    penalty_end_time: SystemStringObjectPtr
    item_request_end_time: SystemStringObjectPtr


@register_runtime_validatable('Gallop::CircleUser')
class CircleUserObject(CStructureDataclass):
    _il2cpp_obj: RuntimeIl2CppObject
    fields: CircleUserFields


# ---------------------------------------------------------------------------
# Gallop.UserSupportCardAtFriend
# ---------------------------------------------------------------------------

class UserSupportCardAtFriendFields(CStructureDataclass):
    support_card_id: C_Int[c_int32]
    exp: C_Int[c_int32]
    limit_break_count: C_Int[c_int32]


@register_runtime_validatable('Gallop::UserSupportCardAtFriend')
class UserSupportCardAtFriendObject(CStructureDataclass):
    _il2cpp_obj: RuntimeIl2CppObject
    fields: UserSupportCardAtFriendFields


# ---------------------------------------------------------------------------
# Gallop.UserTrainedCharaAtFriend
# ---------------------------------------------------------------------------

class UserTrainedCharaAtFriendFields(CStructureDataclass):
    viewer_id: C_Int[c_int64]
    trained_chara_id: C_Int[c_int32]
    card_id: C_Int[c_int32]
    rank_score: C_Int[c_int32]
    rank: C_Int[c_int32]
    proper_distance_short: C_Int[c_int32]
    proper_distance_mile: C_Int[c_int32]
    proper_distance_middle: C_Int[c_int32]
    proper_distance_long: C_Int[c_int32]
    proper_running_style_nige: C_Int[c_int32]
    proper_running_style_senko: C_Int[c_int32]
    proper_running_style_sashi: C_Int[c_int32]
    proper_running_style_oikomi: C_Int[c_int32]
    proper_ground_turf: C_Int[c_int32]
    proper_ground_dirt: C_Int[c_int32]
    rarity: C_Int[c_int32]
    talent_level: C_Int[c_int32]
    register_time: SystemStringObjectPtr
    factor_info_array: GenericArrayPtr[C_Ptr[FactorInfoObject]]
    factor_extend_array: GenericArrayPtr[C_Ptr[FactorExtendObject]]
    skill_count: C_Int[c_int32]


@register_runtime_validatable('Gallop::UserTrainedCharaAtFriend')
class UserTrainedCharaAtFriendObject(CStructureDataclass):
    _il2cpp_obj: RuntimeIl2CppObject
    fields: UserTrainedCharaAtFriendFields


# ---------------------------------------------------------------------------
# Gallop.UserInfoAtFriend
# ---------------------------------------------------------------------------

class UserInfoAtFriendFields(CStructureDataclass):
    viewer_id: C_Int[c_int64]
    name: SystemStringObjectPtr
    honor_data: C_Ptr[HonorDataObject]
    last_login_time: SystemStringObjectPtr
    leader_chara_id: C_Int[c_int32]
    support_card_id: C_Int[c_int32]
    comment: SystemStringObjectPtr
    fan: C_Int[c_uint64]
    _ignored_1: c_int32  # omitted: directory_level
    rank_score: C_Int[c_int32]
    team_stadium_win_count: C_Int[c_int32]
    single_mode_play_count: C_Int[c_int32]
    team_evaluation_point: C_Int[c_int32]
    _ignored_2: c_int32  # omitted: best_team_evaluation_point
    friend_state: C_Int[c_int32]
    circle_info: C_Ptr[CircleInfoAtFriendObject]
    circle_user: C_Ptr[CircleUserObject]
    user_support_card: C_Ptr[UserSupportCardAtFriendObject]
    leader_chara_dress_id: C_Int[c_int32]
    user_trained_chara: C_Ptr[UserTrainedCharaAtFriendObject]
    _ignored_3: c_int32  # omitted: state


@register_runtime_validatable('Gallop::UserInfoAtFriend')
class UserInfoAtFriendObject(CStructureDataclass):
    _il2cpp_obj: RuntimeIl2CppObject
    fields: UserInfoAtFriendFields


# ---------------------------------------------------------------------------
# Gallop.SingleModeStartViewController.EntryInfo
# ---------------------------------------------------------------------------

class BoolPairStorage(CStructureDataclass):
    value: ArrayType[c_bool, L[2]]


class SingleModeStartEntryInfoFields(CStructureDataclass):
    _ignored_1: c_int32  # omitted: cardId
    _ignored_2: ArrayType[C_UDeclPtr, L[2]]  # omitted: supportSerialIdArray, rentalSupportCardIdArray
    _ignored_3: c_int32  # omitted: friendSupportCardPosition
    _ignored_4: ArrayType[C_UDeclPtr, L[5]]  # omitted: eventRentalTrainedCharaArray … successionTrainedChara_Second
    _ignored_5: c_int32  # omitted: scenarioId
    _ignored_6: BoolPairStorage  # omitted: useEventRental
    _ignored_7: ArrayType[c_int32, L[2]]  # omitted: useTp, useTpWhenBoostMode
    _ignored_8: c_bool  # omitted: enableTpBoost
    _ignored_9: ArrayType[c_int32, L[2]]  # omitted: difficultyId, difficulty
    _ignored_10: ArrayType[C_UDeclPtr, L[2]]  # omitted: paramDict, cardDressIdSet
    _ignored_11: c_int32  # omitted: enableEventType
    _ignored_12: ArrayType[C_UDeclPtr, L[2]]  # omitted: friendCardInfoList, selectFriendCardInfo
    rentalUserInfoArray: GenericArrayPtr[C_Ptr[UserInfoAtFriendObject]]
    rentalTrainedCharaArray: GenericArrayPtr[C_Ptr[TrainedCharaDataObject]]
    eventRentalUserInfoArray: GenericArrayPtr[C_Ptr[UserInfoAtFriendObject]]
    eventRentalTrainedCharaArray: GenericArrayPtr[C_Ptr[TrainedCharaDataObject]]


@register_runtime_validatable('Gallop::SingleModeStartViewController.EntryInfo')
class SingleModeStartEntryInfoObject(CStructureDataclass):
    _il2cpp_obj: RuntimeIl2CppObject
    fields: SingleModeStartEntryInfoFields


# ---------------------------------------------------------------------------
# Gallop.SingleModeStartViewController
# ---------------------------------------------------------------------------

class RectStorage(CStructureDataclass):
    value: ArrayType[c_float, L[4]]


class SingleModeStartViewControllerFields(CStructureDataclass):
    _ignored_1: C_UDeclPtr  # omitted: singleModeStartModel
    _ignored_2: c_bool  # omitted: isBegin
    _ignored_3: C_UDeclPtr  # omitted: singleModeDifficultyTitle
    _ignored_4: ArrayType[c_float, L[2]]  # omitted: bgMoveTime, bgMoveDeltaTime
    _ignored_5: ArrayType[RectStorage, L[3]]  # omitted: initialBgRect … endRect
    entry: C_Ptr[SingleModeStartEntryInfoObject]


@register_runtime_validatable('Gallop::SingleModeStartViewController')
class SingleModeStartViewControllerObject(CStructureDataclass):
    _il2cpp_obj: RuntimeIl2CppObject
    _view_controller_base: ViewControllerBaseStorage
    fields: SingleModeStartViewControllerFields


# ---------------------------------------------------------------------------
# Gallop.HomeHubViewController
# ---------------------------------------------------------------------------

class HomeHubViewControllerFields(CStructureDataclass):
    _ignored_1: ArrayType[c_bool, L[2]]  # omitted: isChildrenInitialized, isSetChildViewInstances
    _ignored_2: C_UDeclPtr  # omitted: childViewControllerList
    childCurrentController: C_Ptr[RuntimeIl2CppObject]


@register_runtime_validatable('Gallop::HomeHubViewController')
class HomeHubViewControllerObject(CStructureDataclass):
    """The home screen's hub, which hosts career setup as its current child view."""
    _il2cpp_obj: RuntimeIl2CppObject
    _view_controller_base: ViewControllerBaseStorage
    fields: HomeHubViewControllerFields
