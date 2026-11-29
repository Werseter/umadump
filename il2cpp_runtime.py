#!/usr/bin/env python3
"""Shared IL2CPP runtime bootstrap for schema and raw dump tools."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ctypes_utils import C_Ptr
from il2cpp_metadata import (default_metadata_path_from_exe, parse_minimal_metadata_from_file,
                             parse_minimal_metadata_from_memory)
from il2cpp_registration import (Il2CppMetadataResolver, Il2CppRegistrationResolver, MetadataNotInitializedError,
                                 require_populated_code_sections)
from il2cpp_structs import RuntimeIl2CppCodeRegistration, RuntimeIl2CppMetadataRegistration
from il2cpp_utils import Il2CppResolutionManager
from logger import logger
from memory import LiveTargetNotReadyError, MemoryReader, MinidumpMemory, ProcessMemory, TARGET_MODULE
from schema_validation import validate_registered_schema


class LiveRuntimeIncompleteError(LiveTargetNotReadyError):
    """A watched game lacks a runtime structure bootstrap needs.

    During startup the protected code and data sections are still being unpacked, so this is
    normally not ready; if it persists, the build may be unsupported.
    """


@dataclass(frozen=True)
class RuntimeSetup:
    mem: MemoryReader
    metadata_path: Optional[Path]


def setup_memory(minidump: Optional[str], metadata_path: Optional[str]) -> RuntimeSetup:
    """Select the memory backend and optional explicit metadata-file override."""
    mem: MemoryReader
    if minidump:
        logger.info("Offline mode from minidump: %s", minidump)
        mem = MinidumpMemory(minidump)
    else:
        logger.info("Live mode from process memory")
        mem = ProcessMemory()

    resolved_metadata_path = Path(metadata_path) if metadata_path else None
    return RuntimeSetup(mem=mem, metadata_path=resolved_metadata_path)


def build_resolver(mem: MemoryReader, metadata_path: Optional[Path] = None, *,
                   wait_for_runtime: bool = False, allow_metadata_fallback: bool = True) -> Il2CppResolutionManager:
    """Discover the metadata or use an explicit file, falling back to the default location if available.

    With ``wait_for_runtime``, structures that are not found yet raise ``LiveRuntimeIncompleteError``
    so a watcher can retry; ``allow_metadata_fallback=False`` defers the installed-file fallback too.
    """

    base, size = mem.module_info(TARGET_MODULE)
    if wait_for_runtime:
        require_populated_code_sections(mem, base, size)
    if metadata_path is not None:
        metadata = parse_minimal_metadata_from_file(metadata_path)
        logger.info("Metadata source: explicit file override (%s)", metadata_path)
    else:
        try:
            metadata_resolver = Il2CppMetadataResolver(mem, base, size)
            data_address, header_address = metadata_resolver.find_global_metadata()
            metadata = parse_minimal_metadata_from_memory(mem, data_address, header_address)
        except (ValueError, RuntimeError) as error:
            if wait_for_runtime and isinstance(error, MetadataNotInitializedError):
                raise LiveTargetNotReadyError("IL2CPP metadata globals are not initialized; "
                                              "supply --metadata-path if this persists") from error
            if wait_for_runtime and not allow_metadata_fallback:
                raise LiveRuntimeIncompleteError(f"In-memory metadata discovery failed: {error}") from error
            if not isinstance(mem, ProcessMemory):
                raise
            try:
                fallback_path = default_metadata_path_from_exe(mem.exe_path())
                logger.warning("In-memory metadata discovery failed (%s); trying installed metadata file %s",
                               error, fallback_path)
                metadata = parse_minimal_metadata_from_file(fallback_path)
            except (OSError, ValueError, RuntimeError) as fallback_error:
                if not wait_for_runtime:
                    raise
                # Discovery may still succeed once the game finishes unpacking, so let the caller retry.
                raise LiveRuntimeIncompleteError(f"In-memory metadata discovery failed ({error}) and the "
                                                 f"installed metadata file was unusable: {fallback_error}") \
                    from fallback_error
            logger.info("Metadata source: installed file fallback (%s)", fallback_path)
        else:
            logger.info("Metadata source: in-memory discovery")
    logger.info("Parsed metadata: type_defs=%d", len(metadata.type_defs))

    def missing(name: str) -> RuntimeError:
        if wait_for_runtime:
            # Misses are expected while the game starts, so these retries stay quiet.
            logger.debug("%s was not found in the module scan range", name)
            return LiveRuntimeIncompleteError(f"Could not locate Il2Cpp{name}")
        logger.warning("%s was not found in the module scan range", name)
        return RuntimeError(f"Could not locate Il2Cpp{name}")

    registration_resolver = Il2CppRegistrationResolver(mem, base, size)
    param_ranges_count = metadata.unresolved_indirect_call_param_ranges_count
    code_reg_va = registration_resolver.find_code_registration(param_ranges_count, len(metadata.image_defs))
    if code_reg_va is None:
        raise missing("CodeRegistration")
    code_reg = C_Ptr[RuntimeIl2CppCodeRegistration](code_reg_va).contents

    reg_va = registration_resolver.find_metadata_registration(len(metadata.type_defs))
    if reg_va is None:
        raise missing("MetadataRegistration")
    meta_reg = C_Ptr[RuntimeIl2CppMetadataRegistration](reg_va).contents

    resolver = Il2CppResolutionManager(mem, metadata, code_reg, meta_reg)
    validate_registered_schema(resolver)
    return resolver
