"""Optional desktop window for umadump: the live log beside the live settings."""
from __future__ import annotations

from startup import require_supported_python

require_supported_python()

import logging
import sys
import tkinter as tk
import webbrowser
from argparse import Namespace
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum
from functools import partial
from logging.handlers import QueueHandler
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Event, Thread
from tkinter import filedialog, messagebox, ttk
from types import TracebackType
from typing import cast

import main as umadump
from career_archive import CAREER_ARCHIVE_OUTPUT_FOLDER, seal_finished_careers
from cli_config import ConfigError, config_file_path, load_live_settings, log_file_path, save_live_settings
from gui_theme import WindowsTheme
from logger import close_log_file, configure_logging, logger
from update_check import CURRENT_VERSION, UpdateCheckResult

GUI_MODES = ("watch", "daemon", "once")
EXTRACTOR_NAMES = tuple(extractor.name for extractor in umadump.EXTRACTORS)
MAX_LOG_LINES = 1500
PUMP_MILLISECONDS = 70


class _Run(Enum):
    """The worker thread as the status line names it."""

    STOPPED = "Stopped"
    FAILED = "Stopped with an error"
    RUNNING = "Running ({mode})"
    STOPPING = "Stopping after the current pass…"
    COMPRESSING = "Compressing old careers…"
    STOPPING_COMPRESSION = "Stopping after the current career…"


_STOPPING = {_Run.RUNNING: _Run.STOPPING, _Run.COMPRESSING: _Run.STOPPING_COMPRESSION}


@dataclass(frozen=True)
class _Finished:
    """The worker thread's last message on the log queue."""

    failed: bool


class UmadumpWindow:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.config = config_file_path()
        self.directory = self.config.parent
        self.messages: SimpleQueue[logging.LogRecord | _Finished] = SimpleQueue()
        self.display = QueueHandler(self.messages)
        self.log_file: Path | None = None
        self.worker: Thread | None = None
        self.stop_requested = Event()
        self.run = _Run.STOPPED
        self.closing = False
        self.config_loaded = False
        self.announced: set[str] = set()  # update versions already alerted in this window
        self.status = tk.StringVar(value=_Run.STOPPED.value)
        self.settings_note = tk.StringVar(value="Changes apply the next time you start.")
        self.mode = tk.StringVar()
        self.interval = tk.StringVar()
        self.output = tk.StringVar()
        self.verbose = tk.BooleanVar()
        self.switches: dict[str, tk.BooleanVar] = {}
        self.switch_buttons: list[ttk.Checkbutton] = []
        self.root.title(f"umadump  •  {CURRENT_VERSION}")
        self.root.geometry("1070x665")
        self.root.minsize(870, 605)
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        # Tk prints callback errors to stderr, which a window started without a console does not have.
        self.root.report_callback_exception = self._report_callback_error
        self._build_view()
        self.reload_settings()
        self.log_file = configure_logging(self.verbose.get(), log_file_path(), display_handler=self.display)
        self.theme = WindowsTheme(self.root, self.log)
        self._pump()

    def _build_view(self) -> None:
        surface = ttk.Frame(self.root, padding=16)
        surface.pack(fill="both", expand=True)
        surface.columnconfigure(0, weight=1)
        surface.rowconfigure(1, weight=1)

        toolbar = ttk.Frame(surface)
        toolbar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 12))
        ttk.Label(toolbar, text="umadump", font=("TkDefaultFont", 17, "bold")).pack(side="left")
        ttk.Label(toolbar, textvariable=self.status, padding=(14, 0)).pack(side="left")
        self.start_button = ttk.Button(toolbar, text="Start", command=self.start)
        self.start_button.pack(side="right", padx=(6, 0))
        self.stop_button = ttk.Button(toolbar, text="Stop", command=self.stop)
        self.stop_button.pack(side="right", padx=(6, 0))
        ttk.Button(toolbar, text="Open output folder", command=self._open_output).pack(side="right")
        self.compress_button = ttk.Button(toolbar, text="Compress old careers", command=self.compress_old_careers)
        self.compress_button.pack(side="right", padx=(0, 6))

        log_panel = ttk.LabelFrame(surface, text="Live log", padding=8)
        log_panel.grid(row=1, column=0, sticky="nsew", padx=(0, 12))
        self.log = tk.Text(log_panel, width=52, height=12, wrap="word", state="disabled", font="TkFixedFont",
                           padx=7, pady=6)
        scrollbar = ttk.Scrollbar(log_panel, orient="vertical", command=self.log.yview)
        self.log.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self.log.pack(side="left", fill="both", expand=True)

        settings = ttk.LabelFrame(surface, text="Live settings", padding=9)
        settings.grid(row=1, column=1, sticky="nsew")
        ttk.Label(settings, text="Run mode").grid(row=0, column=0, sticky="w")
        self.mode_box = ttk.Combobox(settings, textvariable=self.mode, values=GUI_MODES, width=16, state="readonly")
        self.mode_box.grid(row=0, column=1, sticky="ew", pady=2)
        ttk.Label(settings, text="Poll interval (s)").grid(row=1, column=0, sticky="w")
        poll = ttk.Entry(settings, textvariable=self.interval, width=9)
        poll.grid(row=1, column=1, sticky="ew", pady=2)
        ttk.Label(settings, text="Output folder").grid(row=2, column=0, columnspan=2, sticky="w", pady=(6, 0))
        output = ttk.Entry(settings, textvariable=self.output, width=23)
        output.grid(row=3, column=0, sticky="ew", pady=2)
        browse = ttk.Button(settings, text="Browse…", command=self._browse)
        browse.grid(row=3, column=1, sticky="ew", padx=(5, 0))
        verbose = ttk.Checkbutton(settings, text="Show debug messages", variable=self.verbose)
        verbose.grid(row=4, column=0, columnspan=2, sticky="w", pady=(5, 3))
        self.extractor_panel = ttk.LabelFrame(settings, text="Extractors")
        self.extractor_panel.grid(row=5, column=0, columnspan=2, sticky="ew", pady=4)
        ttk.Label(settings, textvariable=self.settings_note, wraplength=300, justify="left").grid(
                row=6, column=0, columnspan=2, sticky="w", pady=4)
        self.reload_button = ttk.Button(settings, text="Reload", command=self.reload_settings)
        self.reload_button.grid(row=7, column=0, sticky="w")
        self.save_button = ttk.Button(settings, text="Save", command=self.save_settings)
        self.save_button.grid(row=7, column=1, sticky="e")
        self.edit_controls = (poll, output, browse, verbose, self.save_button)
        self.root.bind("<Control-s>", lambda _: self.save_settings())

    @property
    def _idle(self) -> bool:
        return self.run in (_Run.STOPPED, _Run.FAILED)

    def _set_run(self, run: _Run) -> None:
        self.run = run
        self.status.set(run.value.format(mode=self.mode.get()))
        self._update_controls()

    def _update_controls(self) -> None:
        editable = self._idle and self.config_loaded
        self.mode_box.configure(state="readonly" if editable else "disabled")
        for widget in (*self.edit_controls, *self.switch_buttons):
            widget.state(("!disabled",) if editable else ("disabled",))

        self.reload_button.configure(state="normal" if self._idle else "disabled")
        self.start_button.configure(state="normal" if editable else "disabled")
        self.compress_button.configure(state="normal" if editable else "disabled")
        self.stop_button.configure(state="normal" if self.run in _STOPPING else "disabled")

    def _show_extractors(self, switches: dict[str, bool]) -> None:
        for widget in self.extractor_panel.winfo_children():
            widget.destroy()

        self.switches.clear()
        self.switch_buttons.clear()
        for index, (name, enabled) in enumerate(switches.items()):
            value = tk.BooleanVar(value=enabled)
            self.switches[name] = value
            check = ttk.Checkbutton(self.extractor_panel, text=name.replace("_", " "), variable=value)
            check.grid(row=index // 2, column=index % 2, sticky="w", padx=3)
            self.switch_buttons.append(check)

    def reload_settings(self) -> None:
        if not self._idle:
            return

        try:
            live = load_live_settings(self.config, EXTRACTOR_NAMES)
        except ConfigError as error:
            self.config_loaded = False
            self.settings_note.set(str(error))
        else:
            self.mode.set(str(live["rerun_mode"]))
            self.interval.set(str(live["poll_interval"]))
            self.output.set(str(live["output_dir"] or ""))
            self.verbose.set(live["verbose"] is True)
            self._show_extractors(cast(dict[str, bool], live["extractors"]))  # checked by load_live_settings
            self.config_loaded = True
            self.settings_note.set("Blank output uses the app folder. Changes apply on the next start."
                                   if self.mode.get() != "prompt"
                                   else "Prompt runs only in the command line. Select a mode to start here.")
        self._update_controls()

    def save_settings(self, *, start: bool = False) -> Namespace | None:
        if not self._idle or not self.config_loaded:
            return None

        try:
            if self.mode.get() not in GUI_MODES:
                raise ValueError("Choose watch, daemon or once.")

            args = save_live_settings(self.config, EXTRACTOR_NAMES, {
                "rerun_mode": self.mode.get(),
                "poll_interval": float(self.interval.get()),
                "output_dir": self.output.get().strip() or None,
                "verbose": self.verbose.get(),
                "extractors": {name: value.get() for name, value in self.switches.items()},
            }, start=start)
        except ValueError as error:  # ConfigError, or a poll interval that is not a number
            self.settings_note.set(str(error))
            return None

        if not start:
            self.settings_note.set("Settings saved. They apply on the next start.")
        return args

    def _output_folder(self) -> Path:
        return self.directory / self.output.get().strip()

    def _browse(self) -> None:
        selected = filedialog.askdirectory(parent=self.root, initialdir=self._output_folder())
        if selected:
            self.output.set(selected)

    def _open_output(self) -> None:
        folder = self._output_folder()
        if not folder.is_dir():
            logger.info("The output folder does not exist yet: %s", folder)
        elif not webbrowser.open(folder.as_uri()):
            logger.warning("Could not open the output folder: %s", folder)

    def _append(self, text: str) -> None:
        if not text:
            return

        following = self.log.yview()[1] >= 0.999
        self.log.configure(state="normal")
        self.log.insert("end", text)
        line = int(self.log.index("end-1c").split(".")[0])
        if line > MAX_LOG_LINES:
            self.log.delete("1.0", f"{line - MAX_LOG_LINES + 1}.0")

        self.log.configure(state="disabled")
        if following:
            self.log.see("end")

    def start(self) -> None:
        args = self.save_settings(start=True)
        if args is None:
            return

        if args.output_dir is None:
            args.output_dir = str(self.directory)

        log_file = self.log_file = configure_logging(args.verbose, log_file_path(), display_handler=self.display)
        stop = self.stop_requested
        self._launch(_Run.RUNNING, "umadump-extraction", partial(umadump.run_session, args, log_file, stop))

    def compress_old_careers(self) -> None:
        """Compress the finished careers in the output folder shown, like --compress-old-careers."""
        if not self._idle or not self.config_loaded:
            return

        career_data = self._output_folder() / CAREER_ARCHIVE_OUTPUT_FOLDER
        stop = self.stop_requested
        self._launch(_Run.COMPRESSING, "umadump-compression",
                     lambda: seal_finished_careers(career_data, stop).failed > 0)

    def _launch(self, run: _Run, name: str, task: Callable[[], bool | None]) -> None:
        self.stop_requested.clear()  # the previous worker is joined before the window is idle again
        worker = self.worker = Thread(target=self._run_worker, args=(task,), name=name)
        self._set_run(run)
        worker.start()

    def _run_worker(self, task: Callable[[], bool | None]) -> None:
        """Only this thread touches the game's memory or the archives; Tk reads what it logs from the queue."""
        failed = False
        try:
            failed = task() is True
        except Exception as error:  # the thread's boundary: report the error instead of losing the thread
            failed = True
            logger.error("%s", umadump.describe_error(error))
            logger.debug("Exception details:", exc_info=True)
        finally:
            self.messages.put(_Finished(failed))

    def _pump(self) -> None:
        """Show what was logged, alert on a newer release, and settle a finished run."""
        self.pump_job = self.root.after(PUMP_MILLISECONDS, self._pump)  # first: an error below cannot stop it
        lines: list[str] = []
        finished: _Finished | None = None
        for _ in range(300):
            try:
                item = self.messages.get_nowait()
            except Empty:
                break

            if isinstance(item, _Finished):
                finished = item
                break

            lines.append(item.getMessage() + "\n")
            if isinstance(update := getattr(item, "update", None), UpdateCheckResult):
                self._alert(update)

        self._append("".join(lines))
        if finished is not None:
            self._finish(finished)

    def _alert(self, update: UpdateCheckResult) -> None:
        """Alert once per newer release, outside the pump, so the dialog cannot run inside it."""
        if update.latest_version not in self.announced:
            self.announced.add(update.latest_version)
            self.root.after_idle(self._show_update, update)

    def _show_update(self, update: UpdateCheckResult) -> None:
        question = (f"umadump {update.latest_version} is available; this is {update.current_version}.\n\n"
                    "Open the release page?")
        if messagebox.askyesno("umadump update available", question, parent=self.root):
            webbrowser.open(update.release_page_url)

    def _finish(self, finished: _Finished) -> None:
        assert self.worker is not None
        self.worker.join()
        self.worker = None
        extracting = self.run in (_Run.RUNNING, _Run.STOPPING)
        self._set_run(_Run.FAILED if finished.failed else _Run.STOPPED)
        if self.closing:
            self._destroy()
        elif extracting:  # only Start saves the settings
            self.reload_settings()

    def _report_callback_error(self, kind: type[BaseException], error: BaseException,
                               trace: TracebackType | None) -> None:
        logger.error("Window error: %s", error)
        logger.debug("Exception details:", exc_info=(kind, error, trace))

    def stop(self) -> None:
        if (stopping := _STOPPING.get(self.run)) is None:
            return

        self.stop_requested.set()
        self._set_run(stopping)

    def close(self) -> None:
        if self._idle:
            self._destroy()
        else:
            self.closing = True
            self.stop()

    def _destroy(self) -> None:
        self.root.after_cancel(self.pump_job)
        close_log_file()
        self.root.destroy()


def main() -> None:
    root = tk.Tk()
    icon = Path(__file__).with_name("umadump.ico")
    if sys.platform == "win32" and icon.is_file():
        root.iconbitmap(default=str(icon))  # type: ignore[no-untyped-call]

    UmadumpWindow(root)
    root.mainloop()


if __name__ == "__main__":
    main()
