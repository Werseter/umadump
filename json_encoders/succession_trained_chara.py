"""JSON decoders for umadump output."""
from __future__ import annotations

from typing import Any, TYPE_CHECKING

from ctypes_utils import C_Ptr
from game_structs.collections import GenericArrayPtr
from game_structs.single_mode_start import UserInfoAtFriendObject, UserTrainedCharaAtFriendObject
from game_structs.trained_chara import FactorExtendObject, TrainedCharaDataObject
from logger import logger
from .common import timestamp_to_str
from .trained_chara import _decode_factor_info_entry, _decode_trained_chara_entry

if TYPE_CHECKING:
    from extractors.succession_trained_chara import SuccessionTrainedCharaExtractionData


# ---------------------------------------------------------------------------
# Borrowable parents (career setup)
# ---------------------------------------------------------------------------

def _decode_factor_extend_entry(entry: FactorExtendObject) -> dict[str, Any]:
    f = entry.fields
    return {
        "position_id": f.position_id,
        "base_factor_id": f.base_factor_id,
        "factor_id": f.factor_id,
        "register_time": f.register_time.value_or(),
    }


def _decode_user_trained_chara_at_friend(entry: UserTrainedCharaAtFriendObject) -> dict[str, Any]:
    f = entry.fields
    return {
        "viewer_id": f.viewer_id,
        "trained_chara_id": f.trained_chara_id,
        "card_id": f.card_id,
        "rank_score": f.rank_score,
        "rank": f.rank,
        "proper_ground_turf": f.proper_ground_turf,
        "proper_ground_dirt": f.proper_ground_dirt,
        "proper_running_style_nige": f.proper_running_style_nige,
        "proper_running_style_senko": f.proper_running_style_senko,
        "proper_running_style_sashi": f.proper_running_style_sashi,
        "proper_running_style_oikomi": f.proper_running_style_oikomi,
        "proper_distance_short": f.proper_distance_short,
        "proper_distance_mile": f.proper_distance_mile,
        "proper_distance_middle": f.proper_distance_middle,
        "proper_distance_long": f.proper_distance_long,
        "rarity": f.rarity,
        "talent_level": f.talent_level,
        "register_time": f.register_time.value_or(),
        "factor_info_array": [_decode_factor_info_entry(x.contents) for x in f.factor_info_array if x],
        "factor_extend_array": [_decode_factor_extend_entry(x.contents) for x in f.factor_extend_array if x],
        "skill_count": f.skill_count,
    }


def _decode_summary_user_info_entry(entry: UserInfoAtFriendObject) -> dict[str, Any]:
    f = entry.fields
    honor_id = f.honor_data.contents.fields.honor_id if f.honor_data else 0
    trained_chara = f.user_trained_chara.contents if f.user_trained_chara else None
    support_card = f.user_support_card.contents.fields if f.user_support_card else None
    circle_info = f.circle_info.contents.fields if f.circle_info else None
    circle_user = f.circle_user.contents.fields if f.circle_user else None
    return {
        "viewer_id": f.viewer_id,
        "name": f.name.value_or(),
        "honor_id": honor_id,
        "honor_data": {
            "honor_id": honor_id,
        },
        "last_login_time": f.last_login_time.value_or(),
        "leader_chara_id": f.leader_chara_id,
        "leader_chara_dress_id": f.leader_chara_dress_id,
        "support_card_id": f.support_card_id,
        # The client keeps the lent veteran's ID in user_trained_chara instead.
        "partner_chara_id": trained_chara.fields.trained_chara_id if trained_chara else 0,
        "comment": f.comment.value_or(),
        "fan": f.fan,
        "rank_score": f.rank_score,
        "team_stadium_win_count": f.team_stadium_win_count,
        "single_mode_play_count": f.single_mode_play_count,
        "team_evaluation_point": f.team_evaluation_point,
        "user_support_card": {
            "support_card_id": support_card.support_card_id,
            "exp": support_card.exp,
            "limit_break_count": support_card.limit_break_count,
        } if support_card else None,
        "user_trained_chara": _decode_user_trained_chara_at_friend(trained_chara) if trained_chara else None,
        "circle_info": {
            "circle_id": circle_info.circle_id,
            "name": circle_info.name.value_or(),
        } if circle_info else None,
        "circle_user": {
            "viewer_id": circle_user.viewer_id,
            "circle_id": circle_user.circle_id,
            "membership": circle_user.membership,
            "join_time": circle_user.join_time.value_or(),
            "penalty_end_time": circle_user.penalty_end_time.value_or(),
            "item_request_end_time": circle_user.item_request_end_time.value_or(),
            "last_check_post_id": 0,
            "ranking_result_check_time": timestamp_to_str(0),
        } if circle_user else None,
        "friend_state": f.friend_state,
    }


def _decode_succession_trained_chara_list(
        trained_charas: GenericArrayPtr[C_Ptr[TrainedCharaDataObject]],
        user_infos: GenericArrayPtr[C_Ptr[UserInfoAtFriendObject]]) -> dict[str, list[dict[str, Any]]]:
    return {
        "succession_trained_chara_array": [_decode_trained_chara_entry(x.contents) for x in trained_charas if x],
        "summary_user_info_array": [_decode_summary_user_info_entry(x.contents) for x in user_infos if x],
    }


def decode_succession_trained_chara_data(data: SuccessionTrainedCharaExtractionData) -> dict[str, Any]:
    """Descend SingleModeStartViewController -> EntryInfo rental arrays."""
    entry = data.entry.fields
    logger.debug("SuccessionTrainedChara: rental=%d, event_rental=%d",
                 len(entry.rentalTrainedCharaArray), len(entry.eventRentalTrainedCharaArray))
    return {
        "succession_trained_chara_data": _decode_succession_trained_chara_list(
                entry.rentalTrainedCharaArray, entry.rentalUserInfoArray),
        "event_succession_trained_chara_data": _decode_succession_trained_chara_list(
                entry.eventRentalTrainedCharaArray, entry.eventRentalUserInfoArray),
    }
