"""Command-line options and portable per-mode settings."""

import argparse
import json
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

from logger import logger
from update_check import CURRENT_VERSION, GITHUB_REPOSITORY

_LIVE_ONLY = {"rerun_mode", "poll_interval"}
_RERUN_MODES = ("once", "prompt", "daemon", "watch")


class ConfigError(ValueError):
    """The config could not be loaded or the effective settings are invalid."""


class _ExtractorOverride(argparse.Action):
    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: object,
                 option_string: str | None = None) -> None:
        assert isinstance(values, str)
        overrides = getattr(namespace, self.dest, [])
        overrides.append((values, self.const is True))
        setattr(namespace, self.dest, overrides)


def _config_path() -> Path:
    entry = sys.executable if getattr(sys, "frozen", False) else __file__
    return Path(entry).resolve().with_name("config.json")


def config_file_path() -> Path:
    return _config_path()


def log_file_path() -> Path:
    return _config_path().with_name("umadump.log")


def _read_config(path: Path) -> dict[str, object]:
    try:
        # Accept an optional editor-added BOM; write plain UTF-8.
        with path.open(encoding="utf-8-sig") as stream:
            config = json.load(stream)
    except FileNotFoundError:
        return {"generated_with": CURRENT_VERSION}

    if not isinstance(config, dict):
        raise ValueError("expected a JSON object")

    return config


def _write_config(path: Path, config: dict[str, object]) -> None:
    with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete_on_close=False) as stream:
        temporary = Path(stream.name)
        json.dump(config, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
        stream.close()
        temporary.replace(path)


def _setting_help(action: argparse.Action, default: object) -> str:
    description = (action.help or "").rstrip(".")
    if action.choices is not None:
        description += f". Values: {', '.join(action.choices)}"
    elif isinstance(default, bool):
        description += ". Values: true, false"
    elif action.dest == "metadata_path":
        description += ". Use null for automatic discovery"
    elif action.dest == "output_dir":
        description += ". Use null for the current working directory"
    elif action.dest == "poll_interval":
        description += ". Must be a positive finite number"

    return f"{description}. Default: {json.dumps(default)}."


def _config_help(config: dict[str, object], mode_settings: dict[str, dict[argparse.Action, object]]) -> dict[str, str]:
    help_text: dict[str, str] = {}
    for mode, settings in mode_settings.items():
        if mode in config:
            for action, default in settings.items():
                help_text[f"{mode}.{action.dest}"] = _setting_help(action, default)
            help_text[f"{mode}.extractors"] = "Set an extractor to false to disable it. New extractors default to true."
    return help_text


def _backfill_section(section: dict[str, object], settings: dict[argparse.Action, object],
                      extractor_names: tuple[str, ...]) -> bool:
    changed = False
    for action, default in settings.items():
        if action.dest not in section:
            section[action.dest] = default
            changed = True

    if "extractors" not in section:
        section["extractors"] = {}
        changed = True

    switches = section["extractors"]
    if isinstance(switches, dict):
        for name in extractor_names:
            if name not in switches:
                switches[name] = True
                changed = True
    return changed


def _validate_settings(values: dict[str, object], mode: str) -> None:
    for key in ("no_update_check", "validate_only", "verbose"):
        if not isinstance(values[key], bool):
            raise ValueError(f"{key} must be true or false")

    metadata = values["metadata_path"]
    if metadata is not None and not isinstance(metadata, str):
        raise ValueError("metadata_path must be a path string or null")

    output_dir = values["output_dir"]
    if output_dir is not None and (not isinstance(output_dir, str) or not output_dir or "\x00" in output_dir):
        raise ValueError("output_dir must be a nonempty path string or null")

    rerun = values["rerun_mode"]
    if rerun not in _RERUN_MODES:
        raise ValueError(f"rerun_mode must be one of: {', '.join(_RERUN_MODES)}")

    if mode == "minidump" and rerun != "once":
        raise ValueError("--minidump supports only --rerun-mode once mode")

    interval = values["poll_interval"]
    if (isinstance(interval, bool) or not isinstance(interval, (int, float))
            or not 0 < interval <= sys.float_info.max):
        raise ValueError("poll_interval must be a positive finite number")


def _enabled_extractors(switches: object, names: tuple[str, ...],
                        overrides: list[tuple[str, bool] | None]) -> frozenset[str]:
    if not isinstance(switches, dict):
        raise ValueError("extractors must be a JSON object")
    enabled: set[str] = set()
    for name in names:
        switch = switches[name]
        if not isinstance(switch, bool):
            raise ValueError(f"extractors.{name} must be true or false")
        if switch:
            enabled.add(name)

    for override in overrides:
        if override is None:
            enabled.update(names)
        else:
            name, enable = override
            if enable:
                enabled.add(name)
            else:
                enabled.discard(name)
    return frozenset(enabled)


def _print_licenses() -> None:
    print(f"umadump {CURRENT_VERSION} — Mozilla Public License 2.0")
    print(f"Official release source: https://github.com/{GITHUB_REPOSITORY}/tree/v{CURRENT_VERSION}")
    print("Local development builds may differ from the published release.")
    print(f"\n--- {"LICENSE"} ---\n")
    print(Path(__file__).with_name("LICENSE").read_text(encoding="utf-8"), end="")


def _build_parser(extractor_names: tuple[str, ...]) -> tuple[argparse.ArgumentParser, dict[argparse.Action, object]]:
    """The command line, and its options that config.json saves, each with its default."""
    parser = argparse.ArgumentParser(
            description="Run from a live process or an offline minidump",
            epilog=f"Extractor names: {', '.join(extractor_names)}",
            argument_default=argparse.SUPPRESS,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {CURRENT_VERSION}")
    parser.add_argument("--licenses", action="store_true", help="Show licenses and source availability, then exit")
    parser.add_argument("--minidump", help="Path to full-memory .dmp or .dmp.zst minidump (offline mode)")
    parser.add_argument("--compress-old-careers", action="store_true",
                        help="Compress each finished career in career_data that has no .jsonl.gz yet, then exit")
    settings: dict[argparse.Action, object] = {
        parser.add_argument("--metadata-path", help="global-metadata.dat path override"): None,
        parser.add_argument("--output-dir", help="Directory for exported files and archives"): None,
        parser.add_argument("--no-update-check", action="store_true",
                            help="Skip the startup GitHub release check"): False,
        parser.add_argument("--rerun-mode", choices=_RERUN_MODES,
                            help="Live rerun behavior; watch and daemon wait for the game, then watch waits for "
                                 "the next launch and daemon exits with it"): "watch",
        parser.add_argument("--poll-interval", type=float, help="Seconds between polls in daemon or watch mode"): 2.0,
        parser.add_argument("--validate-only", action=argparse.BooleanOptionalAction,
                            help="Only validate registered classes and exit"): False,
        parser.add_argument("-v", "--verbose", action=argparse.BooleanOptionalAction,
                            help="Enable debug logging"): False,
    }
    parser.add_argument("--auto-metadata", dest="metadata_path", action="store_const", const=None,
                        help="Use automatic metadata discovery instead of the saved override")
    parser.add_argument("--update-check", dest="no_update_check", action="store_false",
                        help="Run the startup GitHub release check even if disabled in config")
    parser.add_argument("--extractor", dest="extractor_overrides", action=_ExtractorOverride, const=True,
                        choices=extractor_names, metavar="NAME", help="Enable an extractor for this run (repeatable)")
    parser.add_argument("--no-extractor", dest="extractor_overrides", action=_ExtractorOverride, const=False,
                        choices=extractor_names, metavar="NAME", help="Disable an extractor for this run (repeatable)")
    parser.add_argument("--all-extractors", dest="extractor_overrides", action="append_const", const=None,
                        help="Enable all extractors for this run")
    return parser, settings


def _mode_settings(settings: dict[argparse.Action, object]) -> dict[str, dict[argparse.Action, object]]:
    return {
        "live": settings,
        "minidump": {action: default for action, default in settings.items() if action.dest not in _LIVE_ONLY},
    }


def _load_section(path: Path, mode: str, settings: dict[argparse.Action, object],
                  extractor_names: tuple[str, ...]) -> tuple[dict[str, object], dict[str, object], bool]:
    """Read the config and one mode's section with missing settings added; say whether the file needs saving."""
    config = _read_config(path)
    section = config.setdefault(mode, {})
    if not isinstance(section, dict):
        raise ValueError(f"{mode} must be a JSON object")

    mode_settings = _mode_settings(settings)
    changed = _backfill_section(section, mode_settings[mode], extractor_names)
    help_text = _config_help(config, mode_settings)
    if config.get("_help") != help_text:
        config["_help"] = help_text
        changed = True

    return config, section, changed


def _saved_values(section: dict[str, object], settings: dict[argparse.Action, object],
                  mode: str) -> dict[str, object]:
    """The settings a run of this mode starts from, before any command-line override."""
    values = {action.dest: default for action, default in settings.items()}
    if mode == "minidump":
        values["rerun_mode"] = "once"

    values.update({action.dest: section[action.dest] for action in _mode_settings(settings)[mode]})
    return values


def load_live_settings(path: Path, extractor_names: tuple[str, ...]) -> dict[str, object]:
    """The saved live settings with defaults added, checked as a run checks them; relative paths stay as saved."""
    _, settings = _build_parser(extractor_names)
    try:
        _, section, _ = _load_section(path, "live", settings, extractor_names)
        _validate_settings(_saved_values(section, settings, "live"), "live")
        _enabled_extractors(section["extractors"], extractor_names, [])
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{path} (live): {exc}") from exc

    return section


def _run_arguments(
        path: Path, mode: str, values: dict[str, object], switches: object, extractor_names: tuple[str, ...],
        cli: dict[str, object], overrides: list[tuple[str, bool] | None], *, allow_empty: bool = False,
) -> argparse.Namespace:
    """Apply CLI overrides and resolve saved paths relative to their config, not the working directory."""
    values.update(cli)
    _validate_settings(values, mode)
    enabled = _enabled_extractors(switches, extractor_names, overrides)
    if not enabled and not (values["validate_only"] or allow_empty):
        raise ValueError("no extractors enabled; use --extractor NAME or --all-extractors")

    for key in ("metadata_path", "output_dir"):
        if key not in cli and (saved_path := values[key]):
            assert isinstance(saved_path, str)
            values[key] = str(path.parent / saved_path)

    values["minidump"] = cli.get("minidump")
    values["enabled_extractors"] = enabled
    return argparse.Namespace(**values)


def save_live_settings(path: Path, extractor_names: tuple[str, ...], changes: dict[str, object], *,
                       start: bool = False) -> argparse.Namespace:
    """Validate the edited section once; Start can run unchanged settings even on read-only media."""
    _, settings = _build_parser(extractor_names)
    try:
        config, section, backfilled = _load_section(path, "live", settings, extractor_names)
        edited = any(section.get(key) != value for key, value in changes.items())
        section.update(changes)
        values = _saved_values(section, settings, "live")
        args = _run_arguments(path, "live", values, section["extractors"], extractor_names, {}, [], allow_empty=True)
        if start and not args.enabled_extractors:
            raise ValueError("no extractors enabled; select at least one to start")

        if edited or backfilled:
            try:
                _write_config(path, config)
            except OSError as exc:
                if edited or not start:
                    raise
                logger.warning("Could not save config defaults to %s: %s", path, exc)

    except (OSError, ValueError) as exc:
        raise ConfigError(f"{path} (live): {exc}") from exc
    return args


def parse_args(argv: list[str] | None = None, *, extractor_names: tuple[str, ...],
               config_path: Path | None = None) -> argparse.Namespace:
    parser, settings = _build_parser(extractor_names)
    cli = vars(parser.parse_args(argv))
    if cli.pop("licenses", False):
        _print_licenses()
        parser.exit()
    overrides = cli.pop("extractor_overrides", [])
    compress_old_careers = cli.pop("compress_old_careers", False)
    minidump = cli.get("minidump")
    mode = "minidump" if minidump else "live"

    path = _config_path() if config_path is None else config_path
    try:
        config, section, changed = _load_section(path, mode, settings, extractor_names)
        values = _saved_values(section, settings, mode)
        args = _run_arguments(path, mode, values, section["extractors"], extractor_names, cli, overrides,
                              allow_empty=compress_old_careers)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{path} ({mode}): {exc}") from exc
    args.compress_old_careers = compress_old_careers

    if changed:
        try:
            _write_config(path, config)
        except (OSError, UnicodeError) as exc:
            print(f"WARNING: Could not save config {path}: {exc}", file=sys.stderr)

    return args
