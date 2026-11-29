#!/usr/bin/env python3
"""
Unified memory reader infrastructure.

Contains:
  - Target process / module constants
  - MemoryReader Protocol
  - WindowsProcessMemory — live process reader via Win32/ntdll
  - LinuxProcessMemory — live process reader via /proc and process_vm_readv
  - MinidumpMemory — offline reader backed by a full-memory minidump
"""
from __future__ import annotations

import errno
import os
import re
import struct
from bisect import bisect_right
from contextlib import AbstractContextManager, ExitStack, contextmanager
from ctypes import (Array, POINTER as _POINTER, addressof, byref as _byref, c_char, c_int, c_long, c_size_t, c_ssize_t,
                    c_ulong, c_void_p, create_string_buffer, create_unicode_buffer, sizeof)
from ctypes.wintypes import BOOL, DWORD, FILETIME, HANDLE, HMODULE, INT, LPWSTR, WCHAR
from dataclasses import dataclass, field
from mmap import PAGESIZE
from pathlib import Path
from typing import (Any, Callable, Iterable, Iterator, Literal as L, Optional, Protocol, Self, TYPE_CHECKING, TypeAlias,
                    TypeVar, cast as type_cast)

from ctypes_utils import CStructureDataclass, C_VoidPtr, PointerReader, StrArrayType, set_pointer_reader
from minidump_zstd import open_compressed_dump

if TYPE_CHECKING:
    from minidump.common_structs import MinidumpMemorySegment
    from minidump.minidumpfile import MinidumpFile

TARGET_PROCESS = "UmamusumePrettyDerby.exe"
TARGET_MODULE = "GameAssembly.dll"
POINTER_SIZE = 8  # x64 only
DEFAULT_CACHE_FETCH_WINDOW_SIZE = 1 * 1024 * 1024
_READ_VALIDATION_MAX_GAP = 1024
type MemoryReadSet = dict[tuple[int, int], bytes]
type MemoryReadValidator = Callable[[MemoryReadSet], None]
type _ReadSamples = list[tuple[int, bytes]]
type _PageReads = dict[int, _ReadSamples]


class TransientMemoryReadError(RuntimeError):
    """A failed live memory read eligible for transient retry."""

    def __init__(self, message: str, *, address: int, size: Optional[int] = None) -> None:
        super().__init__(message)
        self.address = address
        self.size = size


class InconsistentMemoryReadError(TransientMemoryReadError):
    """Repeated observations returned different bytes for the same source range."""
    pass


class LiveTargetNotReadyError(RuntimeError):
    """The live target disappeared or its modules are not ready to inspect."""


# ---------------------------------------------------------------------------
# Protocol
# ---------------------------------------------------------------------------

class MemoryReader(Protocol):
    """Protocol for process memory access (live or offline)."""

    def __enter__(self) -> Self: ...

    def __exit__(self, *_: Any) -> None: ...

    def close(self) -> None: ...

    def clear_cache(self) -> None: ...

    @property
    def read_stats(self) -> ReadStats: ...

    def observe_reads(self, previous: Optional[MemoryReadObservation] = None) \
            -> AbstractContextManager[Optional[MemoryReadObservation]]: ...

    def is_alive(self) -> bool: ...

    def exe_path(self) -> str: ...

    def module_info(self, module_name: str) -> tuple[int, int]: ...

    def scan(self, base: int, size: int, pattern_re: re.Pattern[bytes], overlap: int = 0) -> Iterable[int]: ...

    def read(self, address: int, size: int) -> bytes: ...

    def read_pointer(self, address: int) -> int: ...

    def read_u32(self, address: int) -> int: ...

    def read_i32(self, address: int) -> int: ...

    def read_cstring(self, address: int, max_len: int = 256) -> str: ...


# ---------------------------------------------------------------------------
# Shared reader helpers (mixin)
# ---------------------------------------------------------------------------

class _ReaderMixin:
    """Stateless scalar-read helpers and bounded cache-window calculations."""

    def read(self, address: int, size: int) -> bytes:
        raise NotImplementedError  # must be implemented by concrete subclass

    def read_pointer(self, address: int) -> int:
        return int.from_bytes(self.read(address, POINTER_SIZE), "little")

    def read_u32(self, address: int) -> int:
        return int(struct.unpack("<I", self.read(address, 4))[0])

    def read_i32(self, address: int) -> int:
        return int(struct.unpack("<i", self.read(address, 4))[0])

    def read_cstring(self, address: int, max_len: int = 256) -> str:
        raw = self.read(address, max_len)
        end = raw.find(b"\0")
        return raw[:end if end >= 0 else len(raw)].decode("utf-8", errors="replace")

    def _cache_fetch_bounds(
            self,
            region_start: int,
            region_end: int,
            address: int,
            min_size: int,
            window_size: Optional[int] = None) -> tuple[int, int]:
        """Return a bounded cache window that contains *address* and prefers read locality."""
        region_start = int(region_start)
        region_end = int(region_end)
        address = int(address)
        if region_end <= region_start:
            raise RuntimeError(f"Invalid memory region: 0x{region_start:X}-0x{region_end:X}")
        if not region_start <= address < region_end:
            raise RuntimeError(f"0x{address:X} is outside memory region 0x{region_start:X}-0x{region_end:X}")

        window_size = DEFAULT_CACHE_FETCH_WINDOW_SIZE if window_size is None else max(1, int(window_size))
        min_size = max(1, int(min_size))
        start_offset = ((address - region_start) // window_size) * window_size
        fetch_start = region_start + start_offset
        fetch_end = min(region_end, max(fetch_start + window_size, address + min_size))
        return fetch_start, fetch_end


@dataclass
class ReadStats:
    """Read work since the last report: cache fills, validation re-reads and memory-map scans."""

    fetches: int = 0
    fetched_bytes: int = 0
    validated_bytes: int = 0
    map_scans: int = 0

    def __str__(self) -> str:
        text = (f"{self.fetches} fetches ({self.fetched_bytes / 2 ** 20:.1f} MiB), "
                f"{self.validated_bytes / 2 ** 20:.1f} MiB revalidated")
        return text + (f", {self.map_scans} memory-map scans" if self.map_scans else "")


class _ReadCache:
    """Bisect-backed in-memory byte cache shared by both memory backends.

    Stores complete region/span contents keyed by start VA.  ``lookup`` finds
    the entry containing *address* in O(log n); ``insert`` maintains sorted
    order.  Both backends populate entries lazily on first access.
    """

    __slots__ = ("_starts", "_entries", "_observed", "stats")

    def __init__(self) -> None:
        self._starts: list[int] = []
        # start -> (exclusive_end, data)
        self._entries: dict[int, tuple[int, bytes]] = {}
        self._observed: Optional[MemoryReadSet] = None
        self.stats = ReadStats()

    def lookup(self, address: int) -> Optional[tuple[int, int, bytes]]:
        """Return ``(start, end, data)`` for the cached block containing *address*, or ``None``."""
        idx = bisect_right(self._starts, address) - 1
        if idx < 0:
            return None
        start = self._starts[idx]
        end, data = self._entries[start]
        return (start, end, data) if address < end else None

    def insert(self, start: int, end: int, data: bytes) -> None:
        """Insert a new block; *start* must not already be present."""
        idx = bisect_right(self._starts, start)
        self._starts.insert(idx, start)
        self._entries[start] = (end, data)
        self.stats.fetches += 1
        self.stats.fetched_bytes += end - start

    def clear(self) -> None:
        """Drop all cached memory blocks and start new read counters."""
        self._starts.clear()
        self._entries.clear()
        self.stats = ReadStats()

    def read(self, address: int, size: int) -> Optional[bytes]:
        """Serve *size* bytes from *address* if fully covered by one cached block."""
        block = self.lookup(address)
        if block is None:
            return None
        start, end, data = block
        if address + size > end:
            return None  # request spans beyond this block
        off = address - start
        return self.record_read(address, size, data[off: off + size])

    def record_read(self, address: int, size: int, data: bytes) -> bytes:
        if self._observed is not None and size:
            if self._observed.setdefault((address, size), data) != data:
                raise InconsistentMemoryReadError('Conflicting bytes observed during extraction',
                                                  address=address, size=size)
        return data

    def _validate_read_batch(self, start: int, end: int, reads: _ReadSamples, fetch: PointerReader) -> None:
        self.stats.validated_bytes += end - start
        current = fetch(start, end - start)
        if len(current) != end - start:
            raise TransientMemoryReadError('Dependency validation returned an incomplete memory span',
                                           address=start, size=end - start)
        for address, expected in reads:
            offset = address - start
            if current[offset:offset + len(expected)] != expected:
                raise InconsistentMemoryReadError('Cached dependency changed during extraction',
                                                  address=address, size=len(expected))

    def _group_reads_by_window(self, observed: MemoryReadSet) -> Iterable[_PageReads]:
        """Group reads by enclosing cache window and start page, retaining encounter order."""
        windows: dict[tuple[int, int], _PageReads] = {}
        for (address, size), expected in observed.items():
            if not size:
                continue
            block = self.lookup(address)
            window = (block[0], block[1]) if block and address + size <= block[1] else (address, address + size)
            pages = windows.setdefault(window, {})
            pages.setdefault(address // PAGESIZE, []).append((address, expected))
        return windows.values()

    def _validate_window_reads(self, pages: _PageReads, fetch: PointerReader) -> None:
        """Merge nearby page spans within one window, then verify each batch."""
        batch_start = batch_end = 0
        merged_reads: _ReadSamples = []
        for _, page_reads in sorted(pages.items()):
            start = min(address for address, _ in page_reads)
            end = max(address + len(expected) for address, expected in page_reads)
            if merged_reads and start > batch_end + _READ_VALIDATION_MAX_GAP:
                self._validate_read_batch(batch_start, batch_end, merged_reads, fetch)
                merged_reads = []
            if not merged_reads:
                batch_start, batch_end = start, end
            else:
                batch_end = max(batch_end, end)
            merged_reads.extend(page_reads)
        if merged_reads:
            self._validate_read_batch(batch_start, batch_end, merged_reads, fetch)

    def validate_reads(self, observed: MemoryReadSet, fetch: PointerReader) -> None:
        """Verify observed bytes without updating the cache or comparing padding.

        Keep page buckets, merging gaps of at most 1 KiB within a cached window.
        Cross-window requests retain their exact extent; every observation is
        checked in full, including reads that cross pages or overlap other reads.
        """
        for pages in self._group_reads_by_window(observed):
            self._validate_window_reads(pages, fetch)


@dataclass(frozen=True)
class MemoryReadObservation:
    """Requested source bytes for one attempted live export, never a replacement cache.

    A ctypes request includes the whole struct, not just its accessed fields.
    Validation is conservative and best-effort, not an atomic target snapshot.
    """

    validator: MemoryReadValidator
    reads: MemoryReadSet = field(default_factory=dict, repr=False)

    def validate(self) -> None:
        self.validator(self.reads)


class _ReadObservationMixin(_ReaderMixin):
    """Cache-owned observation scope lifecycle."""

    _cache: _ReadCache

    def _new_read_observation(self) -> Optional[MemoryReadObservation]:
        """Immutable readers need no live-read validation."""
        return None

    @property
    def read_stats(self) -> ReadStats:
        """Read work since the cache was last cleared, which brackets each extraction pass."""
        return self._cache.stats

    @contextmanager
    def observe_reads(self, previous: Optional[MemoryReadObservation] = None) \
            -> Iterator[Optional[MemoryReadObservation]]:
        """Collect a non-nested scope, optionally resuming the preflight observation."""
        observation = previous if previous is not None else self._new_read_observation()
        if observation is None:
            yield None
        else:
            self._cache._observed = observation.reads
            try:
                yield observation
            finally:
                self._cache._observed = None


@dataclass(frozen=True, slots=True)
class ScanRegion:
    """A normalized scannable region with backend-supplied read implementation."""

    start: int
    end: int
    read: Callable[[int, int], bytes]


class _RegionChunkScanMixin(_ReaderMixin):
    """Shared scan pipeline over backend-provided regions and chunk reads."""

    _SCAN_CHUNK_SIZE = 16 * 1024 * 1024

    def scan(self, base: int, size: int, pattern_re: re.Pattern[bytes], overlap: int = 0) -> Iterator[int]:
        start, end = self._normalized_scan_bounds(base, size)
        if end <= start:
            return
        yield from self._iter_scan_matches(self._iter_region_chunks(start, end, overlap), pattern_re, overlap)

    @staticmethod
    def _normalized_scan_bounds(base: int, size: int) -> tuple[int, int]:
        start = max(0, int(base))
        end = start + max(0, int(size))
        return start, end

    def _iter_matches(self, blob: bytes, pat: re.Pattern[bytes]) -> Iterator[int]:
        """Yield all (possibly overlapping) start offsets of pat in blob."""
        pos = 0
        while (m := pat.search(blob, pos)) is not None:
            yield m.start()
            pos = m.start() + 1

    def _iter_scan_matches(self, region_chunks: Iterable[tuple[int, bytes, int]],
                           pattern_re: re.Pattern[bytes], overlap: int) -> Iterator[int]:
        """Yield virtual addresses of regex matches from pre-windowed scan chunks."""
        if not pattern_re.pattern:
            return

        overlap = max(0, overlap)
        for window_base, window, chunk_va in region_chunks:
            min_emit_va = chunk_va - overlap
            for off in self._iter_matches(window, pattern_re):
                match_va = window_base + off
                if match_va >= min_emit_va:
                    yield match_va

    def _iter_region_chunks(self, start: int, end: int, overlap: int) -> Iterator[tuple[int, bytes, int]]:
        """Yield (window_base, window, chunk_va) across scan regions with overlap carry."""
        overlap = max(0, overlap)
        carry = b""
        prev_end: Optional[int] = None

        for region in self._iter_scan_regions(start, end):
            if region.start >= region.end:
                continue
            if prev_end is not None and region.start != prev_end:
                carry = b""
            prev_end = region.end

            cursor = region.start
            while cursor < region.end:
                take = min(region.end - cursor, self._SCAN_CHUNK_SIZE)
                try:
                    chunk = region.read(cursor, take)
                except RuntimeError:
                    break
                if not chunk:
                    break
                window = carry + chunk
                yield cursor - len(carry), window, cursor
                carry = window[-overlap:] if overlap else b""
                cursor += len(chunk)

    def _iter_scan_regions(self, start: int, end: int) -> Iterable[ScanRegion]:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# MinidumpMemory
# ---------------------------------------------------------------------------

class MinidumpMemory(_ReadObservationMixin, _RegionChunkScanMixin):
    """Offline process memory via python-minidump.

    Span data is loaded into ``_ReadCache`` on first access so subsequent reads
    to the same span are served entirely from memory without further file I/O.
    """

    def __init__(self, dump_path: str) -> None:
        # Make dependency required only if MinidumpMemory is actually used
        from minidump.common_structs import MinidumpMemorySegment
        from minidump.minidumpfile import MinidumpFile

        is_compressed = dump_path.lower().endswith(".zst")
        with ExitStack() as cleanup:
            self._fh = open_compressed_dump(dump_path) if is_compressed else open(dump_path, "rb")
            cleanup.callback(self._fh.close)
            self._dump = MinidumpFile.parse_external(self._fh, filename=dump_path)
            self._reader = self._dump.get_reader()

            _sorted = sorted(self._reader.memory_segments, key=lambda s: int(s.start_virtual_address))
            self._span_starts: tuple[int, ...] = tuple(int(s.start_virtual_address) for s in _sorted)
            self._spans: tuple[MinidumpMemorySegment, ...] = tuple(_sorted)
            self._cache = _ReadCache()
            cleanup.pop_all()
        self._register()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _register(self) -> None:
        set_pointer_reader(self.read)

    def _deregister(self) -> None:
        set_pointer_reader(None)

    def close(self) -> None:
        self._deregister()
        self._fh.close()

    def clear_cache(self) -> None:
        self._cache.clear()

    def is_alive(self) -> bool:
        return True

    def exe_path(self) -> str:
        raise NotImplementedError("MinidumpMemory does not expose the original exe path")

    def module_info(self, module_name: str) -> tuple[int, int]:
        m = self._reader.get_module_by_name(module_name)
        if m is None:
            raise RuntimeError(f"Module not found in dump: {module_name}")
        return int(m.baseaddress), int(m.size)

    def read(self, address: int, size: int) -> bytes:
        if size < 0:
            raise ValueError(f"size must be non-negative, got {size}")
        if size == 0:
            return b""

        # Fast path — fully served from cache.
        cached = self._cache.read(address, size)
        if cached is not None:
            return cached

        # Multi-region stitching with lazy span population.
        out = bytearray()
        cursor, end = address, address + size
        while cursor < end:
            # Ensure the span containing cursor is cached.
            if self._cache.lookup(cursor) is None:
                span = self._span_at(cursor)
                if span is None:
                    raise RuntimeError(f"0x{cursor:X} not in dump")
                span_start = int(span.start_virtual_address)
                span_end = int(span.end_virtual_address)
                fetch_start, fetch_end = self._cache_fetch_bounds(span_start, span_end, cursor, end - cursor)
                fetch_size = fetch_end - fetch_start
                try:
                    data = span.read(fetch_start, fetch_size, self._fh)
                except Exception:
                    raise
                if len(data) <= cursor - fetch_start:
                    raise RuntimeError(f"0x{cursor:X} not covered by minidump read window")
                self._cache.insert(fetch_start, fetch_start + len(data), data)

            block = self._cache.lookup(cursor)
            if block is None:
                raise RuntimeError(f"0x{cursor:X} not in dump after cache population")
            block_start, block_end, block_data = block
            take = min(end - cursor, block_end - cursor)
            off = cursor - block_start
            out.extend(block_data[off: off + take])
            cursor += take

        return bytes(out)

    def _iter_scan_regions(self, start: int, end: int) -> Iterable[ScanRegion]:
        for seg_start, seg_end, _span in self._relevant_spans(start, end - start):
            yield ScanRegion(start=seg_start, end=seg_end, read=self.read)

    def _relevant_spans(self, base: int, size: int) -> Iterator[tuple[int, int, MinidumpMemorySegment]]:
        """Yield (seg_start, seg_end, span) for each span overlapping [base, base+size)."""
        scan_end = base + size
        start_idx = max(0, bisect_right(self._span_starts, base) - 1)
        for span_start, span in zip(self._span_starts[start_idx:], self._spans[start_idx:]):
            if span_start >= scan_end:
                break
            seg_start = max(base, span_start)
            seg_end = min(scan_end, int(span.end_virtual_address))
            if seg_start < seg_end:
                yield seg_start, seg_end, span

    def _span_at(self, va: int) -> Optional[MinidumpMemorySegment]:
        idx = bisect_right(self._span_starts, va) - 1
        if idx < 0:
            return None
        span = self._spans[idx]
        return span if va < int(span.end_virtual_address) else None


# ---------------------------------------------------------------------------
# WindowsProcessMemory
# ---------------------------------------------------------------------------

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
INVALID_HANDLE_VALUE = c_void_p(-1).value
ERROR_NO_MORE_FILES = 18
ERROR_BAD_LENGTH = 24
ERROR_INVALID_PARAMETER = 87
STILL_ACTIVE = 259
ERROR_PARTIAL_COPY = 299

MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100

MEMORY_BASIC_INFORMATION_CLASS = 0


class _PROCESSENTRY32W(CStructureDataclass):
    dwSize: DWORD
    cntUsage: DWORD
    th32ProcessID: DWORD
    th32DefaultHeapID: C_VoidPtr
    th32ModuleID: DWORD
    cntThreads: DWORD
    th32ParentProcessID: DWORD
    pcPriClassBase: c_long
    dwFlags: DWORD
    szExeFile: StrArrayType[WCHAR, L[260]]


class _MEMORY_BASIC_INFORMATION(CStructureDataclass):
    BaseAddress: C_VoidPtr
    AllocationBase: C_VoidPtr
    AllocationProtect: DWORD
    RegionSize: c_size_t
    State: DWORD
    Protect: DWORD
    Type: DWORD


class _MODULEENTRY32W(CStructureDataclass):
    dwSize: DWORD
    th32ModuleID: DWORD
    th32ProcessID: DWORD
    GlblcntUsage: DWORD
    ProccntUsage: DWORD
    modBaseAddr: C_VoidPtr
    modBaseSize: DWORD
    hModule: HMODULE
    szModule: StrArrayType[WCHAR, L[256]]
    szExePath: StrArrayType[WCHAR, L[260]]


# -----------------------------------------------------------------------------
# process_vm_readv
# -----------------------------------------------------------------------------

class IOVec(CStructureDataclass):
    iov_base: c_void_p
    iov_len: c_size_t


@dataclass(slots=True, frozen=True)
class MemoryRegion:
    start: int
    end: int
    perms: str
    pathname: str
    offset: int = 0

    @property
    def size(self) -> int:
        return self.end - self.start

    @property
    def readable(self) -> bool:
        return "r" in self.perms


if TYPE_CHECKING:
    from _ctypes import _CData, _Pointer

    CDT = TypeVar("CDT", bound=_CData)

    POINTER: TypeAlias = _Pointer[CDT]


    def byref(obj: CDT) -> POINTER[CDT]:
        ...
else:
    class POINTER:
        @classmethod
        def __class_getitem__(cls, item):
            # Not actually deprecated
            # PyCharm bug treats _Pointer[str] deprecation as if all _Pointer[T] are deprecated
            # noinspection PyDeprecation
            return _POINTER(item)


    byref = _byref


# noinspection PyPep8Naming
class _Kernel32Api:
    """Typed kernel32 wrapper with named forwarding stubs."""

    def __init__(self) -> None:
        dll = WinDLL("kernel32", use_last_error=True)
        self._open_process = WINFUNCTYPE(HANDLE, DWORD, BOOL, DWORD, use_last_error=True)(("OpenProcess", dll))
        self._create_toolhelp32_snapshot = WINFUNCTYPE(
                HANDLE, DWORD, DWORD, use_last_error=True
        )(("CreateToolhelp32Snapshot", dll))
        self._process32_first_w = WINFUNCTYPE(
                BOOL, HANDLE, POINTER[_PROCESSENTRY32W], use_last_error=True
        )(("Process32FirstW", dll))
        self._process32_next_w = WINFUNCTYPE(
                BOOL, HANDLE, POINTER[_PROCESSENTRY32W], use_last_error=True
        )(("Process32NextW", dll))
        self._module32_first_w = WINFUNCTYPE(
                BOOL, HANDLE, POINTER[_MODULEENTRY32W], use_last_error=True
        )(("Module32FirstW", dll))
        self._module32_next_w = WINFUNCTYPE(
                BOOL, HANDLE, POINTER[_MODULEENTRY32W], use_last_error=True
        )(("Module32NextW", dll))
        self._query_full_process_image_name_w = WINFUNCTYPE(
                BOOL, HANDLE, DWORD, LPWSTR, POINTER[DWORD], use_last_error=True
        )(("QueryFullProcessImageNameW", dll))
        self._get_exit_code_process = WINFUNCTYPE(
                BOOL, HANDLE, POINTER[DWORD], use_last_error=True
        )(("GetExitCodeProcess", dll))
        self._get_process_times = WINFUNCTYPE(
                BOOL, HANDLE, POINTER[FILETIME], POINTER[FILETIME], POINTER[FILETIME], POINTER[FILETIME],
                use_last_error=True
        )(("GetProcessTimes", dll))
        self._close_handle = WINFUNCTYPE(BOOL, HANDLE, use_last_error=True)(("CloseHandle", dll))

    def OpenProcess(self, dwDesiredAccess: int, bInheritHandle: bool, dwProcessId: int) -> HANDLE:
        return type_cast(
                HANDLE,
                self._open_process(DWORD(dwDesiredAccess), BOOL(bool(bInheritHandle)), DWORD(dwProcessId)))

    def CreateToolhelp32Snapshot(self, dwFlags: int, th32ProcessID: int) -> HANDLE:
        return type_cast(
                HANDLE,
                self._create_toolhelp32_snapshot(DWORD(dwFlags), DWORD(th32ProcessID)))

    def Process32FirstW(self, hSnapshot: HANDLE, lppe: _PROCESSENTRY32W) -> BOOL:
        return type_cast(
                BOOL,
                self._process32_first_w(hSnapshot, byref(lppe)))

    def Process32NextW(self, hSnapshot: HANDLE, lppe: _PROCESSENTRY32W) -> BOOL:
        return type_cast(
                BOOL,
                self._process32_next_w(hSnapshot, byref(lppe)))

    def Module32FirstW(self, hSnapshot: HANDLE, lpme: _MODULEENTRY32W) -> BOOL:
        return type_cast(
                BOOL,
                self._module32_first_w(hSnapshot, byref(lpme)))

    def Module32NextW(self, hSnapshot: HANDLE, lpme: _MODULEENTRY32W) -> BOOL:
        return type_cast(
                BOOL,
                self._module32_next_w(hSnapshot, byref(lpme)))

    def QueryFullProcessImageNameW(self, hProcess: HANDLE, dwFlags: int, lpExeName: Any, lpdwSize: Any) -> BOOL:
        return type_cast(
                BOOL,
                self._query_full_process_image_name_w(hProcess, DWORD(dwFlags), lpExeName, lpdwSize))

    def GetExitCodeProcess(self, hProcess: HANDLE, lpExitCode: Any) -> BOOL:
        return type_cast(
                BOOL,
                self._get_exit_code_process(hProcess, lpExitCode))

    def process_creation_time(self, handle: HANDLE) -> int:
        created, exited, kernel, user = FILETIME(), FILETIME(), FILETIME(), FILETIME()
        if not self._get_process_times(handle, byref(created), byref(exited), byref(kernel), byref(user)):
            raise WinError(get_last_error())
        return (created.dwHighDateTime << 32) | created.dwLowDateTime

    def CloseHandle(self, hObject: HANDLE) -> BOOL:
        return type_cast(
                BOOL,
                self._close_handle(hObject))


# noinspection PyPep8Naming
class _NtdllApi:
    """Typed ntdll wrapper with named forwarding stubs."""

    def __init__(self) -> None:
        dll = WinDLL("ntdll", use_last_error=True)
        self._nt_read_virtual_memory = WINFUNCTYPE(
                c_long, HANDLE, c_void_p, c_void_p, c_size_t, POINTER[c_size_t], use_last_error=True
        )(("NtReadVirtualMemory", dll))
        self._nt_query_virtual_memory = WINFUNCTYPE(
                c_long, HANDLE, c_void_p, INT, c_void_p, c_size_t, POINTER[c_size_t], use_last_error=True
        )(("NtQueryVirtualMemory", dll))
        self._nt_close = WINFUNCTYPE(c_long, HANDLE, use_last_error=True)(("NtClose", dll))

    def NtReadVirtualMemory(self, ProcessHandle: HANDLE, BaseAddress: c_void_p, Buffer: Array[c_char],
                            NumberOfBytesToRead: int, NumberOfBytesRead: POINTER[c_size_t]) -> int:
        return int(self._nt_read_virtual_memory(
                ProcessHandle,
                BaseAddress,
                Buffer,
                c_size_t(NumberOfBytesToRead),
                NumberOfBytesRead
        ))

    def NtQueryVirtualMemory(self, ProcessHandle: HANDLE, BaseAddress: c_void_p, MemoryInformationClass: int,
                             MemoryInformation: POINTER[_MEMORY_BASIC_INFORMATION], MemoryInformationLength: int,
                             ReturnLength: POINTER[c_size_t]) -> int:
        return int(self._nt_query_virtual_memory(
                ProcessHandle,
                BaseAddress,
                INT(MemoryInformationClass),
                MemoryInformation,
                c_size_t(MemoryInformationLength),
                ReturnLength
        ))

    def NtClose(self, Handle: HANDLE) -> int:
        return int(self._nt_close(Handle))


class _LibCAPI:
    """Typed libc wrapper with named forwarding stubs."""

    def __init__(self) -> None:
        dll = CDLL("libc.so.6", use_errno=True)
        self._process_vm_readv = CFUNCTYPE(
                c_ssize_t, c_int, _POINTER(IOVec), c_ulong, _POINTER(IOVec), c_ulong, c_ulong, use_errno=True
        )(("process_vm_readv", dll))

    def process_vm_readv(self, pid: int, local_iov: POINTER[IOVec], liovcnt: int, remote_iov: POINTER[IOVec],
                         riovcnt: int, flags: int) -> int:
        return int(self._process_vm_readv(
                c_int(pid),
                local_iov,
                c_ulong(liovcnt),
                remote_iov,
                c_ulong(riovcnt),
                c_ulong(flags)
        ))


if TYPE_CHECKING:
    _kernel32: _Kernel32Api
    _ntdll: _NtdllApi
    _libc: _LibCAPI

if os.name == "nt":
    from ctypes import WINFUNCTYPE, WinDLL, WinError, get_last_error

    _kernel32 = _Kernel32Api()
    _ntdll = _NtdllApi()
else:
    from ctypes import CFUNCTYPE, CDLL, get_errno

    _libc = _LibCAPI()


# ---------------------------------------------------------------------------
# Toolhelp snapshot helpers
# ---------------------------------------------------------------------------

def _toolhelp_error(operation: str, code: int, module_pid: int | None) -> RuntimeError:
    target = "" if module_pid is None else f" for PID {module_pid}"
    message = f"{operation}{target} failed: {WinError(code)}"
    if module_pid is not None and code in (ERROR_BAD_LENGTH, ERROR_INVALID_PARAMETER, ERROR_PARTIAL_COPY):
        return LiveTargetNotReadyError(message)
    return RuntimeError(message)


@contextmanager
def _snapshot_entries[T: (_PROCESSENTRY32W, _MODULEENTRY32W)](
        entry_type: type[T], first_fn: Callable[[HANDLE, T], BOOL], next_fn: Callable[[HANDLE, T], BOOL], *,
        module_pid: int | None = None) -> Iterator[Iterator[T]]:
    """Iterate processes, or modules for one PID, while the snapshot handle is open."""

    def entries(snap: HANDLE) -> Iterator[T]:
        entry = entry_type()
        entry.dwSize = DWORD(sizeof(entry_type))
        ok = first_fn(snap, entry)
        while ok:
            yield entry
            ok = next_fn(snap, entry)
        if (error := get_last_error()) != ERROR_NO_MORE_FILES:
            operation = "Process enumeration" if module_pid is None else "Module enumeration"
            raise _toolhelp_error(operation, error, module_pid)

    flags = TH32CS_SNAPPROCESS if module_pid is None else TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32
    snap = _kernel32.CreateToolhelp32Snapshot(flags, module_pid or 0)
    if snap == INVALID_HANDLE_VALUE:
        error = get_last_error()
        raise _toolhelp_error(f"CreateToolhelp32Snapshot(flags=0x{flags:X})", error, module_pid)
    try:
        yield entries(snap)
    finally:
        _kernel32.CloseHandle(snap)


class WindowsProcessMemory(_ReadObservationMixin, _RegionChunkScanMixin):
    """Live process memory backend using Windows ntdll APIs through ctypes.

    Each readable VM region is fetched in full via a single ``NtReadVirtualMemory``
    call on first access, then cached in ``_ReadCache``.  Subsequent reads to the
    same region are served from the in-memory cache with bisect lookup — the same
    pattern used by ``MinidumpMemory`` for dump spans.
    """

    _READABLE_PROTECTIONS = {
        PAGE_READONLY,
        PAGE_READWRITE,
        PAGE_WRITECOPY,
        PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE,
        PAGE_EXECUTE_WRITECOPY,
    }

    def __init__(self, process_name: str = TARGET_PROCESS) -> None:
        self._process_name = process_name
        self._pid, self._process = self._open_target_process(process_name)
        self._cache = _ReadCache()
        self._register()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _register(self) -> None:
        set_pointer_reader(self.read)

    def _deregister(self) -> None:
        set_pointer_reader(None)

    def _new_read_observation(self) -> MemoryReadObservation:
        return MemoryReadObservation(self._validate_read_set)

    def _validate_read_set(self, observed: MemoryReadSet) -> None:
        self._cache.validate_reads(observed, self._read_remote)

    def close(self) -> None:
        self._deregister()
        process = self._process
        if process:
            _ntdll.NtClose(process)
            self._process = HANDLE()

    def clear_cache(self) -> None:
        self._cache.clear()

    @property
    def process_identity(self) -> tuple[int, int]:
        # Attach retries open a new handle; the numeric PID can be reused in between.
        try:
            return self._pid, _kernel32.process_creation_time(self._process)
        except PermissionError:
            raise
        except OSError as error:
            raise LiveTargetNotReadyError(f"GetProcessTimes failed for PID {self._pid}: {error}") from error

    def is_alive(self) -> bool:
        if not self._process:
            return False
        exit_code = DWORD(0)
        ok = _kernel32.GetExitCodeProcess(self._process, byref(exit_code))
        return bool(ok) and int(exit_code.value) == STILL_ACTIVE

    def exe_path(self) -> str:
        cap = DWORD(32768)
        buf = create_unicode_buffer(cap.value)
        ok = _kernel32.QueryFullProcessImageNameW(self._process, 0, buf, byref(cap))
        if not ok:
            raise RuntimeError(f"QueryFullProcessImageNameW failed (winerror={get_last_error()})")
        return buf.value

    def module_info(self, module_name: str) -> tuple[int, int]:
        return self._find_module_by_name(self._pid, module_name)

    def _iter_scan_regions(self, start: int, end: int) -> Iterable[ScanRegion]:
        for seg_start, seg_end, _ in self._iter_readable_regions(start, end - start):
            yield ScanRegion(start=seg_start, end=seg_end, read=self.read)

    def read(self, address: int, size: int) -> bytes:
        if size < 0:
            raise ValueError(f"size must be non-negative, got {size}")
        if size == 0:
            return b""

        # Fast path — fully served from cache.
        cached = self._cache.read(address, size)
        if cached is not None:
            return cached

        # Multi-region stitching with lazy region population.
        out = bytearray()
        cursor, end_addr = address, address + size
        while cursor < end_addr:
            # Populate the cache for the region containing cursor if not yet present.
            if self._cache.lookup(cursor) is None:
                self._fetch_region_into_cache(cursor, end_addr - cursor)

            block = self._cache.lookup(cursor)
            if block is None:
                raise TransientMemoryReadError(
                        f"Failed to read 0x{cursor:X}: region not readable or not committed",
                        address=cursor,
                        size=end_addr - cursor)
            block_start, block_end, block_data = block
            take = min(end_addr - cursor, block_end - cursor)
            off = cursor - block_start
            out.extend(block_data[off: off + take])
            cursor += take

        return self._cache.record_read(address, size, bytes(out))

    def _fetch_region_into_cache(self, address: int, min_size: int) -> None:
        """Query and read a bounded window from the committed readable region containing *address*."""
        mbi = _MEMORY_BASIC_INFORMATION()
        ret_len = c_size_t(0)
        status = _ntdll.NtQueryVirtualMemory(
                self._process,
                c_void_p(address),
                MEMORY_BASIC_INFORMATION_CLASS,
                byref(mbi),
                sizeof(mbi),
                byref(ret_len),
        )
        if status < 0:
            raise TransientMemoryReadError(
                    f"NtQueryVirtualMemory(0x{address:X}) failed (status=0x{status & 0xFFFFFFFF:08X})",
                    address=address)

        if not self._is_region_readable(mbi):
            raise TransientMemoryReadError(f"0x{address:X} is in a non-readable region", address=address)

        region_base = int(mbi.BaseAddress or 0)
        region_size = int(mbi.RegionSize)
        if region_size <= 0:
            raise RuntimeError(f"0x{address:X}: region size is zero")
        region_end = region_base + region_size
        fetch_start, fetch_end = self._cache_fetch_bounds(region_base, region_end, address, min_size)
        fetch_size = fetch_end - fetch_start

        data = self._read_remote(fetch_start, fetch_size)
        if len(data) <= address - fetch_start:
            raise TransientMemoryReadError(
                    f"Read window 0x{fetch_start:X}-0x{fetch_end:X} did not cover 0x{address:X}",
                    address=fetch_start, size=fetch_size)
        self._cache.insert(fetch_start, fetch_start + len(data), data)

    def _read_remote(self, address: int, size: int) -> bytes:
        buf = create_string_buffer(size)
        read_len = c_size_t(0)
        status = _ntdll.NtReadVirtualMemory(
                self._process,
                c_void_p(address),
                buf,
                size,
                byref(read_len),
        )
        actual = int(read_len.value)
        if status < 0 or actual == 0:
            raise TransientMemoryReadError(
                    f"NtReadVirtualMemory(0x{address:X}, size={size}) failed "
                    f"(status=0x{status & 0xFFFFFFFF:08X}, read={actual})",
                    address=address,
                    size=size)
        return bytes(buf.raw[:actual])

    @staticmethod
    def _matching_pids(process_name: str) -> list[int]:
        name = process_name.lower()
        with _snapshot_entries(_PROCESSENTRY32W, _kernel32.Process32FirstW, _kernel32.Process32NextW) as entries:
            return [int(entry.th32ProcessID) for entry in entries if entry.szExeFile.lower() == name]

    @staticmethod
    def _open_process(pid: int) -> HANDLE:
        access = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION
        handle = _kernel32.OpenProcess(access, False, pid)
        if not handle:
            error = get_last_error()
            error_type = LiveTargetNotReadyError if error == ERROR_INVALID_PARAMETER else RuntimeError
            raise error_type(f"OpenProcess failed for PID {pid}: {WinError(error)}")
        return handle

    @staticmethod
    def _find_module_by_name(pid: int, module_name: str) -> tuple[int, int]:
        target = module_name.lower()
        with _snapshot_entries(_MODULEENTRY32W, _kernel32.Module32FirstW, _kernel32.Module32NextW,
                               module_pid=pid) as entries:
            for entry in entries:
                if entry.szModule.lower() == target:
                    return int(entry.modBaseAddr), int(entry.modBaseSize)
        raise LiveTargetNotReadyError(f"{module_name} is not loaded in PID {pid}; the game may still be starting")

    @classmethod
    def _open_target_process(cls, process_name: str) -> tuple[int, HANDLE]:
        pids = cls._matching_pids(process_name)
        if not pids:
            raise ProcessLookupError(f"Target process not found: {process_name}")
        if len(pids) == 1:
            # Bootstrap already checks the module; only probe here to disambiguate candidates.
            return pids[0], cls._open_process(pids[0])

        failure: RuntimeError | None = None
        for pid in pids:
            try:
                cls._find_module_by_name(pid, TARGET_MODULE)
                return pid, cls._open_process(pid)
            except LiveTargetNotReadyError:
                continue
            except RuntimeError as error:
                failure = error
        if failure is not None:
            raise failure
        raise LiveTargetNotReadyError(f"No ready {process_name} process has {TARGET_MODULE} loaded; "
                                      "the game may still be starting or only launcher processes remain")

    def _iter_regions(self, base: int, size: int) -> Iterator[tuple[int, int, _MEMORY_BASIC_INFORMATION]]:
        cursor = max(0, int(base))
        end = cursor + max(0, int(size))
        while cursor < end:
            mbi = _MEMORY_BASIC_INFORMATION()
            ret_len = c_size_t(0)
            status = _ntdll.NtQueryVirtualMemory(
                    self._process,
                    c_void_p(cursor),
                    MEMORY_BASIC_INFORMATION_CLASS,
                    byref(mbi),
                    sizeof(mbi),
                    byref(ret_len),
            )
            if status < 0:
                break

            region_base = int(mbi.BaseAddress or 0)
            region_size = int(mbi.RegionSize)
            if region_size <= 0:
                break
            region_end = region_base + region_size
            if region_end <= cursor:
                break

            yield max(cursor, region_base), min(end, region_end), mbi
            cursor = region_end

    @classmethod
    def _is_region_readable(cls, mbi: _MEMORY_BASIC_INFORMATION) -> bool:
        if mbi.State != MEM_COMMIT:
            return False
        protect = int(mbi.Protect)
        if protect == 0:
            return False
        if protect & PAGE_GUARD or protect & PAGE_NOACCESS:
            return False
        return (protect & 0xFF) in cls._READABLE_PROTECTIONS

    def _iter_readable_regions(self, base: int, size: int) -> Iterator[tuple[int, int, _MEMORY_BASIC_INFORMATION]]:
        for seg_start, seg_end, mbi in self._iter_regions(base, size):
            if seg_start < seg_end and self._is_region_readable(mbi):
                yield seg_start, seg_end, mbi


# -----------------------------------------------------------------------------
# Linux ProcessMemory
# -----------------------------------------------------------------------------

class LinuxProcessMemory(_ReadObservationMixin, _RegionChunkScanMixin):
    """
    Linux live process reader using:

      - /proc/<pid>/maps
      - process_vm_readv()

    Region caching semantics match the Windows implementation.
    """

    def __init__(self, process_name: str = TARGET_PROCESS) -> None:
        process_name = process_name[:15]
        self._process_name = process_name
        self._pid = self._find_pid_by_name(process_name)
        # The start time distinguishes this process from a later one reusing its PID.
        try:
            self._start_ticks = _linux_process_stat(self._pid)[1]
        except (FileNotFoundError, ProcessLookupError, ValueError, IndexError) as error:
            raise ProcessLookupError(f"Target process {self._pid} exited during selection") from error

        self._cache = _ReadCache()
        self._map_view: Optional[tuple[list[int], list[MemoryRegion]]] = None

        self._register()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _register(self) -> None:
        set_pointer_reader(self.read)

    def _deregister(self) -> None:
        set_pointer_reader(None)

    def _new_read_observation(self) -> MemoryReadObservation:
        return MemoryReadObservation(self._validate_read_set)

    def _validate_read_set(self, observed: MemoryReadSet) -> None:
        self._cache.validate_reads(observed, self._read_remote)

    def close(self) -> None:
        self._deregister()

    def clear_cache(self) -> None:
        self._cache.clear()
        self._map_view = None

    @property
    def process_identity(self) -> tuple[int, int]:
        return self._pid, self._start_ticks

    def is_alive(self) -> bool:
        """Whether the attached process still runs; zombies and a reused PID count as exited."""
        try:
            state, start_ticks = _linux_process_stat(self._pid)
        except (FileNotFoundError, ProcessLookupError, ValueError, IndexError):
            return False
        return state not in _LINUX_EXITED_STATES and start_ticks == self._start_ticks

    def exe_path(self) -> str:
        module_path = self._mapped_module_path(TARGET_MODULE)
        exe_path = module_path.parent / TARGET_PROCESS
        if exe_path.exists():
            return str(exe_path)

        for region in self._iter_maps():
            if not region.pathname:
                continue
            path = Path(region.pathname)
            if path.parent == module_path.parent and path.suffix.lower() == ".exe":
                return str(path)

        return str(exe_path)

    def module_info(self, module_name: str) -> tuple[int, int]:
        """Return the image base and SizeOfImage from its mapped PE header, as the Windows loader reports them.

        Wine can map another view of the same file far from the image, so the extent of every
        mapping named after the module is not the image span.
        """
        name = module_name.lower()
        try:
            headers = [r.start for r in self._iter_maps()
                       if r.offset == 0 and r.readable and os.path.basename(r.pathname).lower() == name]
        except (FileNotFoundError, ProcessLookupError) as error:
            raise LiveTargetNotReadyError(f"PID {self._pid} exited while its mappings were read") from error
        if not headers:
            raise LiveTargetNotReadyError(f"Module not found: {name}")
        if (size := self._pe_image_size(base := min(headers))) is None:
            raise LiveTargetNotReadyError(f"{module_name} PE header is not readable yet")
        return base, size

    def _pe_image_size(self, base: int) -> Optional[int]:
        """Read SizeOfImage from a mapped PE32+ header, or None when the view is not one."""
        try:
            dos = self._read_remote(base, 0x40)
            if len(dos) < 0x40 or dos[:2] != b"MZ":
                return None
            pe_offset, = struct.unpack_from("<I", dos, 0x3C)
            if not 0x40 <= pe_offset <= 0x1000:
                return None
            # Signature (4) and COFF file header (20), then the optional header through SizeOfImage (+56).
            header = self._read_remote(base + pe_offset, 24 + 60)
        except TransientMemoryReadError:
            return None
        if len(header) < 24 + 60 or header[:4] != b"PE\0\0":
            return None
        magic, = struct.unpack_from("<H", header, 24)
        size_of_image: int
        size_of_image, = struct.unpack_from("<I", header, 24 + 56)
        if magic != 0x20B or size_of_image < 0x1000:
            return None
        return size_of_image

    def _mapped_module_path(self, module_name: str) -> Path:
        module_name = module_name.lower()

        for region in self._iter_maps():
            if region.pathname and os.path.basename(region.pathname).lower() == module_name:
                return Path(region.pathname)

        raise RuntimeError(f"Module not found: {module_name}")

    def read(self, address: int, size: int) -> bytes:
        if size < 0:
            raise ValueError(f"size must be non-negative, got {size}")

        if size == 0:
            return b""

        cached = self._cache.read(address, size)
        if cached is not None:
            return cached

        out = bytearray()
        cursor = address
        end_addr = address + size

        while cursor < end_addr:
            if self._cache.lookup(cursor) is None:
                self._fetch_region_into_cache(cursor, end_addr - cursor)

            block = self._cache.lookup(cursor)
            if block is None:
                raise TransientMemoryReadError(f"Address 0x{cursor:X} not readable", address=cursor)

            block_start, block_end, block_data = block
            take = min(end_addr - cursor, block_end - cursor)
            offset = cursor - block_start
            out.extend(block_data[offset: offset + take])
            cursor += take

        return self._cache.record_read(address, size, bytes(out))

    def _read_remote(self, address: int, size: int) -> bytes:
        buf = create_string_buffer(size)
        local_iov = IOVec()
        local_iov.iov_base = c_void_p(addressof(buf))
        local_iov.iov_len = c_size_t(size)
        remote_iov = IOVec()
        remote_iov.iov_base = c_void_p(address)
        remote_iov.iov_len = c_size_t(size)

        nread = _libc.process_vm_readv(self._pid, byref(local_iov), 1, byref(remote_iov), 1, 0)

        if nread < 0:
            err = get_errno()
            if err in (errno.EPERM, errno.EACCES):
                # Access is denied for the whole process, not this address, so retrying cannot help.
                raise PermissionError(_LINUX_ACCESS_DENIED)

            raise TransientMemoryReadError(
                    f"process_vm_readv("
                    f"pid={self._pid}, "
                    f"addr=0x{address:X}, "
                    f"size={size}"
                    f") failed: "
                    f"{os.strerror(err)} "
                    f"(errno={err})",
                    address=address,
                    size=size)

        return bytes(buf.raw[:nread])

    def _fetch_region_into_cache(self, address: int, min_size: int) -> None:
        try:
            region = self._region_containing(address)
        except (FileNotFoundError, ProcessLookupError) as error:
            raise TransientMemoryReadError(str(error), address=address, size=min_size) from error

        if region is None:
            raise TransientMemoryReadError(f"Address 0x{address:X} is unmapped", address=address)

        if not region.readable:
            raise TransientMemoryReadError(f"Address 0x{address:X} is not readable", address=address)

        fetch_start, fetch_end = self._cache_fetch_bounds(region.start, region.end, address, min_size)
        fetch_size = fetch_end - fetch_start

        data = self._read_remote(fetch_start, fetch_size)
        if not data:
            raise TransientMemoryReadError(
                    f"Failed reading region window 0x{fetch_start:X}-0x{fetch_end:X}",
                    address=fetch_start,
                    size=fetch_size)
        if len(data) <= address - fetch_start:
            raise TransientMemoryReadError(
                    f"Read window 0x{fetch_start:X}-0x{fetch_end:X} did not cover 0x{address:X}",
                    address=fetch_start,
                    size=fetch_size)

        self._cache.insert(fetch_start, fetch_start + len(data), data)

    def _iter_scan_regions(self, start: int, end: int) -> Iterable[ScanRegion]:
        for seg_start, seg_end, region in self._iter_readable_regions(start, end - start):
            yield ScanRegion(start=seg_start, end=seg_end, read=self.read)

    def _iter_maps(self) -> Iterator[MemoryRegion]:
        try:
            maps = open(f"/proc/{self._pid}/maps")
        except PermissionError as error:
            raise PermissionError(_LINUX_ACCESS_DENIED) from error
        with maps as f:
            for line in f:
                parts = line.rstrip().split(maxsplit=5)

                addr_range = parts[0]
                perms = parts[1]
                pathname = (parts[5] if len(parts) >= 6 else "")
                start_s, end_s = addr_range.split("-")

                yield MemoryRegion(start=int(start_s, 16), end=int(end_s, 16), perms=perms, pathname=pathname,
                                   offset=int(parts[2], 16))

    def _region_containing(self, address: int) -> MemoryRegion | None:
        """Return the mapping holding ``address``, re-reading /proc maps when the kept copy has no readable one."""
        if self._map_view is not None and (region := self._kept_region(address, *self._map_view)) is not None \
                and region.readable:
            return region
        regions = list(self._iter_maps())
        self._map_view = [r.start for r in regions], regions
        self._cache.stats.map_scans += 1
        return self._kept_region(address, *self._map_view)

    @staticmethod
    def _kept_region(address: int, starts: list[int], regions: list[MemoryRegion]) -> MemoryRegion | None:
        index = bisect_right(starts, address) - 1
        return regions[index] if index >= 0 and address < regions[index].end else None

    def _iter_regions(self, base: int, size: int) -> Iterator[tuple[int, int, MemoryRegion]]:
        end = base + size

        for region in self._iter_maps():
            if region.end <= base:
                continue

            if region.start >= end:
                break

            yield max(base, region.start), min(end, region.end), region

    def _iter_readable_regions(self, base: int, size: int) -> Iterator[tuple[int, int, MemoryRegion]]:
        for seg_start, seg_end, region in self._iter_regions(base, size):
            if region.readable and seg_start < seg_end:
                yield seg_start, seg_end, region

    @staticmethod
    def _find_pid_by_name(process_name: str) -> int:
        """Select a running process by name, preferring one with the game module mapped, as on Windows.

        Denied access to a matching process is reported rather than treated as absence.
        """
        process_name = process_name.lower()
        pids: list[int] = []

        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(f"/proc/{entry}/comm") as f:
                    name = f.read().strip().lower()
            except OSError:
                continue  # An unrelated process may be inaccessible.
            if name != process_name:
                continue
            try:
                if _linux_process_stat(int(entry))[0] not in _LINUX_EXITED_STATES:
                    pids.append(int(entry))
            except (FileNotFoundError, ProcessLookupError, ValueError, IndexError):
                continue  # It exited after its name was read.

        if not pids:
            raise ProcessLookupError(f"Target process not found: {process_name}")
        if len(pids) > 1:
            # A launcher or helper can share the game's name; bootstrap diagnoses whichever is chosen.
            suffix = "/" + TARGET_MODULE.lower()
            for pid in pids:
                try:
                    with open(f"/proc/{pid}/maps") as f:
                        if any(line.rstrip().lower().endswith(suffix) for line in f):
                            return pid
                except OSError:
                    continue  # It exited, or its mappings are hidden.
        return pids[0]


# Zombie and dead tasks (x on older kernels) have no address space left to read.
_LINUX_EXITED_STATES = frozenset("ZXx")

_LINUX_ACCESS_DENIED = ("Linux did not let umadump read the game's memory. Run umadump as the same user as the "
                        "game, outside sandboxed apps such as Flatpak.")


def _linux_process_stat(pid: int) -> tuple[str, int]:
    """Return a process's state letter and start time (clock ticks after boot) from /proc/<pid>/stat."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            # The command name may contain spaces or parentheses; fields resume after the last ')'.
            fields = f.read().rsplit(")", 1)[1].split()
    except PermissionError as error:
        raise PermissionError(_LINUX_ACCESS_DENIED) from error
    return fields[0], int(fields[19])


ProcessMemory = WindowsProcessMemory if os.name == "nt" else LinuxProcessMemory
type LiveMemoryReader = WindowsProcessMemory | LinuxProcessMemory
"""Either live backend: one attached to a running process, unlike a minidump."""
