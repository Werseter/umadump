"""Borrowable parents listed while a career is being set up."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from ctypes_utils import C_Ptr, StructOrSimple
from game_structs.collections import GenericArrayPtr
from game_structs.single_mode_start import (HomeHubViewControllerObject, SingleModeStartEntryInfoObject,
                                            SingleModeStartViewControllerObject)
from game_structs.ui import SceneManagerObject
from il2cpp_structs import RuntimeIl2CppObject
from json_encoders.succession_trained_chara import decode_succession_trained_chara_data
from logger import logger
from schema_validation import TransientRuntimeValidationError
from .common import ExtractorContext, ExtractorFingerprint, array_fingerprint


@dataclass(frozen=True)
class SuccessionTrainedCharaExtractionData:
    controller_address: int
    entry_address: int
    entry: SingleModeStartEntryInfoObject

    def fingerprint(self) -> ExtractorFingerprint:
        fields = self.entry.fields
        return (
            "succession_trained_chara_data",
            self.controller_address,
            self.entry_address,
            _elements_fingerprint("rental", fields.rentalTrainedCharaArray),
            _elements_fingerprint("rental_users", fields.rentalUserInfoArray),
            _elements_fingerprint("event_rental", fields.eventRentalTrainedCharaArray),
            _elements_fingerprint("event_rental_users", fields.eventRentalUserInfoArray),
        )


def _elements_fingerprint[T: StructOrSimple](name: str, items: GenericArrayPtr[C_Ptr[T]]) -> ExtractorFingerprint:
    """Fingerprint every element, so a list refilled in place is exported again."""
    return name, array_fingerprint(items), tuple(item.address for item in items)


def _require_filled[T: StructOrSimple](name: str, items: GenericArrayPtr[C_Ptr[T]]) -> None:
    if any(not item for item in items):
        raise TransientRuntimeValidationError(f'{name} has unfilled slots')


def _view_name(controller: C_Ptr[RuntimeIl2CppObject]) -> Optional[str]:
    if not (klass := controller.contents.klass):
        return None
    view = klass.contents
    return view.name.as_string if view.namespaze.as_string == 'Gallop' else None


def _single_mode_start_controller(scene: SceneManagerObject) -> Optional[C_Ptr[SingleModeStartViewControllerObject]]:
    """Return the career setup controller while it is the current view, directly or as the home hub's child."""
    if not (controller := scene.fields.currentViewController):
        return None
    if _view_name(controller) == 'HomeHubViewController':
        hub = C_Ptr[HomeHubViewControllerObject](controller.address)
        if not (controller := hub.contents.fields.childCurrentController):
            return None
    if _view_name(controller) != 'SingleModeStartViewController':
        return None
    return C_Ptr[SingleModeStartViewControllerObject](controller.address)


def resolve_succession_trained_chara_data(context: ExtractorContext) -> Optional[SuccessionTrainedCharaExtractionData]:
    """Resolve the rental parent lists the client received for career setup."""
    if not (controller := _single_mode_start_controller(context.scene_manager)):
        return None
    if not (entry_ptr := controller.contents.fields.entry):
        return None
    entry = entry_ptr.contents
    fields = entry.fields
    # The lists are filled when the parent selection step loads them; until then nothing is exported.
    if not fields.rentalTrainedCharaArray and not fields.eventRentalTrainedCharaArray:
        return None
    _require_filled("Rental parents", fields.rentalTrainedCharaArray)
    _require_filled("Rental users", fields.rentalUserInfoArray)
    _require_filled("Event rental parents", fields.eventRentalTrainedCharaArray)
    _require_filled("Event rental users", fields.eventRentalUserInfoArray)
    return SuccessionTrainedCharaExtractionData(controller.address, entry_ptr.address, entry)


def extract_succession_trained_chara_data(data: SuccessionTrainedCharaExtractionData) -> dict[str, object]:
    payload = decode_succession_trained_chara_data(data)
    logger.info("Decoded %d borrowable parents and %d event borrowable parents",
                len(payload["succession_trained_chara_data"]["succession_trained_chara_array"]),
                len(payload["event_succession_trained_chara_data"]["succession_trained_chara_array"]))
    return payload
