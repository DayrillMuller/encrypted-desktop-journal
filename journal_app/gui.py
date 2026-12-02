"""Calm, modern dark/light desktop interface for the local encrypted journal.

Provides two views coordinated by ``JournalApp``:
1. ``LockScreenFrame``: Centered elevated card that detects ``vault.json`` and
   guides first-time setup (with a live non-blocking password strength meter) or
   vault unlock while running PBKDF2 off the UI thread.
2. ``JournalWorkspaceFrame``: Two-tone split workspace featuring:
   - 260px sidebar with instant in-memory search (plus empty-search Clear button),
     two-line note cards (gracefully flagging corrupted files), compact utility
     footer (Backup, Restore, Password, Light/Dark theme, Lock Vault, and ``ⓘ``
     Vault Security Info modal)
   - Document-style writing canvas with 32px margins, borderless title, 1px
     dividers, undo/redo, 4-space Tab indent, smart list continuation, Focus
     mode (Ctrl/Cmd+Shift+F), dirty-state guard, and 5-minute idle auto-lock
     with explicit ``after_cancel()`` lifecycle cleanup
"""

from __future__ import annotations

import json
import re
import sys
import threading
import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Callable

import customtkinter as ctk

from journal_app.crypto import (
    CryptoError,
    InvalidPasswordError,
    evaluate_password_strength,
)
from journal_app.storage import (
    JournalEntry,
    JournalStorage,
    StorageError,
    _format_backup_filename,
)

# Default inactivity auto-lock duration (5 minutes).
DEFAULT_IDLE_TIMEOUT_SECONDS: int = 5 * 60

# Regex patterns for smart list continuation in the prose editor.
_UNORDERED_LIST_RE = re.compile(r"^(?P<indent>[ \t]*)(?P<bullet>[-*]) (?P<content>.*)$")
_ORDERED_LIST_RE = re.compile(r"^(?P<indent>[ \t]*)(?P<num>\d+)\. (?P<content>.*)$")

# Cohesive dual-mode (Light, Dark) color palette for calm writing ergonomics.
SIDEBAR_BG = ("#F0F2F5", "#18191C")
CANVAS_BG = ("#FFFFFF", "#1E2024")
BORDER_COLOR = ("#DCDFE4", "#2E3138")
TEXT_PRIMARY = ("#111827", "#F3F4F6")
TEXT_MUTED = ("#6B7280", "#8E929B")

CARD_ACTIVE_BG = ("#E1E6ED", "#2A2D34")
CARD_HOVER_BG = ("#E6E9EF", "#22242A")

ACCENT_COLOR = ("#2563EB", "#3B82F6")
ACCENT_HOVER = ("#1D4ED8", "#2563EB")

UTILITY_BTN_BG = ("#E4E7EC", "#24262C")
UTILITY_BTN_HOVER = ("#D8DCE3", "#2E3138")
UTILITY_BTN_TEXT = ("#374151", "#D1D5DB")

DANGER_TEXT_COLOR = ("#DC2626", "#F87171")
DANGER_HOVER_BG = ("#FEE2E2", "#3B1D20")
DANGER_BORDER_COLOR = ("#E5C2C2", "#4B2B2F")

ERROR_TEXT_COLOR = ("#DC2626", "#F87171")
WARNING_TEXT_COLOR = ("#D97706", "#FBBF24")
SUCCESS_TEXT_COLOR = ("#16A34A", "#4ADE80")
INFO_TEXT_COLOR = ("#2563EB", "#60A5FA")


def format_timestamp(iso_timestamp: str) -> str:
    """Format an ISO-8601 UTC timestamp into a human-friendly local date/time."""
    if not iso_timestamp:
        return "Unknown date"
    try:
        dt = datetime.fromisoformat(iso_timestamp).astimezone()
        return dt.strftime("%b %d, %Y · %H:%M")
    except ValueError:
        return iso_timestamp


def format_local_clock(dt: datetime | None = None) -> str:
    """Return local ``HH:MM`` time for non-intrusive save confirmations."""
    current = (dt or datetime.now(timezone.utc)).astimezone()
    return current.strftime("%H:%M")


def truncate_title(title: str, max_length: int = 28) -> str:
    """Return a clean single-line sidebar title with a fallback for blank titles."""
    cleaned = " ".join(title.strip().split())
    if not cleaned:
        return "Untitled Note"
    if len(cleaned) <= max_length:
        return cleaned
    return f"{cleaned[: max_length - 1].rstrip()}…"


def format_word_char_count(text: str) -> str:
    """Return a formatted live word and character count for the status bar."""
    words = len(text.split())
    chars = len(text)
    word_label = "word" if words == 1 else "words"
    char_label = "character" if chars == 1 else "characters"
    return f"{words} {word_label} · {chars} {char_label}"


def compute_list_continuation(current_line: str) -> tuple[str, str | None]:
    """Determine smart ``Return`` behavior for Markdown-style bullet/numbered lines.

    Returns:
        - ``("clear", None)`` when the line contains only an empty bullet or
          number prefix (e.g., ``"- "`` or ``"1. "``), signaling the editor to
          clear the prefix cleanly instead of adding another empty item.
        - ``("continue", insertion_text)`` when the line has list content,
          returning ``"\\n<indent><next-prefix>"`` to insert at the cursor.
        - ``("none", None)`` for regular prose lines.
    """
    unordered = _UNORDERED_LIST_RE.match(current_line)
    if unordered:
        indent = unordered.group("indent")
        bullet = unordered.group("bullet")
        content = unordered.group("content")
        if not content.strip():
            return ("clear", None)
        return ("continue", f"\n{indent}{bullet} ")

    ordered = _ORDERED_LIST_RE.match(current_line)
    if ordered:
        indent = ordered.group("indent")
        next_num = int(ordered.group("num")) + 1
        content = ordered.group("content")
        if not content.strip():
            return ("clear", None)
        return ("continue", f"\n{indent}{next_num}. ")

    return ("none", None)


def _shortcut_sequences(key_letter: str, shift: bool = False) -> list[str]:
    """Return cross-platform Tk event sequences for Ctrl (and Cmd on macOS)."""
    lower = key_letter.lower()
    upper = key_letter.upper()
    if shift:
        sequences = [f"<Control-Shift-{upper}>", f"<Control-Shift-{lower}>"]
        if sys.platform == "darwin":
            sequences.extend([f"<Command-Shift-{upper}>", f"<Command-Shift-{lower}>"])
        return sequences

    sequences = [f"<Control-{lower}>", f"<Control-{upper}>"]
    if sys.platform == "darwin":
        sequences.extend([f"<Command-{lower}>", f"<Command-{upper}>"])
    return sequences


def _safe_after_cancel(widget: ctk.CTkBaseClass, after_id: str | None) -> None:
    """Cancel a scheduled Tk ``after()`` timer without raising if already fired."""
    if after_id is None:
        return
    try:
        widget.after_cancel(after_id)
    except Exception:
        pass


class _PasswordStrengthBar(ctk.CTkFrame):
    """Compact, non-blocking Weak / Fair / Strong visual meter for password fields."""

    _STRENGTH_COLORS: dict[str, tuple[str, str]] = {
        "Weak": ERROR_TEXT_COLOR,
        "Fair": WARNING_TEXT_COLOR,
        "Strong": SUCCESS_TEXT_COLOR,
    }

    def __init__(self, master: ctk.CTkBaseClass) -> None:
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)

        self._bar = ctk.CTkProgressBar(
            self,
            height=4,
            corner_radius=2,
            fg_color=BORDER_COLOR,
            progress_color=BORDER_COLOR,
        )
        self._bar.set(0.0)
        self._bar.grid(row=0, column=0, padx=(0, 8), sticky="ew")

        self._label = ctk.CTkLabel(
            self,
            text="",
            width=46,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=TEXT_MUTED,
            anchor="e",
        )
        self._label.grid(row=0, column=1, sticky="e")

    def update_password(self, password: str) -> None:
        label, progress = evaluate_password_strength(password)
        self._bar.set(progress)
        if not label:
            self._bar.configure(progress_color=BORDER_COLOR)
            self._label.configure(text="", text_color=TEXT_MUTED)
            return
        color = self._STRENGTH_COLORS.get(label, TEXT_MUTED)
        self._bar.configure(progress_color=color)
        self._label.configure(text=label, text_color=color)


class _NoteListCard(ctk.CTkFrame):
    """Two-line sidebar card displaying a bold decrypted title and muted date."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        entry: JournalEntry,
        is_active: bool,
        on_click: Callable[[JournalEntry], None],
    ) -> None:
        border_col = DANGER_BORDER_COLOR if entry.is_corrupted else BORDER_COLOR
        super().__init__(
            master,
            corner_radius=8,
            fg_color=CARD_ACTIVE_BG if is_active else "transparent",
            border_width=1 if (is_active or entry.is_corrupted) else 0,
            border_color=border_col,
            cursor="hand2",
        )
        self._entry = entry
        self._is_active = is_active
        self._on_click = on_click

        self.grid_columnconfigure(0, weight=1)

        title_text = (
            entry.title
            if entry.is_corrupted
            else truncate_title(entry.title)
        )
        subtitle_text = (
            truncate_title(entry.filename, max_length=28)
            if entry.is_corrupted
            else format_timestamp(entry.created_at)
        )

        self._title_label = ctk.CTkLabel(
            self,
            text=title_text,
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color=ERROR_TEXT_COLOR if entry.is_corrupted else TEXT_PRIMARY,
            anchor="w",
            cursor="hand2",
        )
        self._title_label.grid(row=0, column=0, padx=10, pady=(8, 1), sticky="ew")

        self._date_label = ctk.CTkLabel(
            self,
            text=subtitle_text,
            font=ctk.CTkFont(size=11),
            text_color=TEXT_MUTED,
            anchor="w",
            cursor="hand2",
        )
        self._date_label.grid(row=1, column=0, padx=10, pady=(0, 8), sticky="ew")

        for widget in (self, self._title_label, self._date_label):
            widget.bind("<Button-1>", self._handle_click)
            widget.bind("<Enter>", self._handle_enter)
            widget.bind("<Leave>", self._handle_leave)

    def set_active(self, active: bool) -> None:
        self._is_active = active
        self.configure(
            fg_color=CARD_ACTIVE_BG if active else "transparent",
            border_width=1 if (active or self._entry.is_corrupted) else 0,
        )

    def _handle_click(self, _event: object) -> None:
        self._on_click(self._entry)

    def _handle_enter(self, _event: object) -> None:
        if not self._is_active:
            self.configure(fg_color=CARD_HOVER_BG)

    def _handle_leave(self, _event: object) -> None:
        if self._is_active or not self.winfo_exists():
            return
        # Avoid hover flicker when moving between the card frame and child labels.
        px, py = self.winfo_pointerxy()
        rx, ry = self.winfo_rootx(), self.winfo_rooty()
        if rx <= px <= rx + self.winfo_width() and ry <= py <= ry + self.winfo_height():
            return
        self.configure(fg_color="transparent")


class LockScreenFrame(ctk.CTkFrame):
    """Centered elevated card for vault creation or master password unlock."""

    def __init__(
        self,
        master: ctk.CTk,
        storage: JournalStorage,
        on_unlock: Callable[[bytes], None],
        notice: str = "",
    ) -> None:
        super().__init__(master, fg_color=SIDEBAR_BG, corner_radius=0)
        self._storage = storage
        self._on_unlock = on_unlock
        self._is_setup_mode = not self._storage.vault_exists()
        self._busy = False
        self._cleaned_up = False
        self._focus_after_id: str | None = None

        # Centered 380px card with subtle border and two-tone elevation.
        card = ctk.CTkFrame(
            self,
            width=380,
            corner_radius=14,
            border_width=1,
            border_color=BORDER_COLOR,
            fg_color=CANVAS_BG,
        )
        card.place(relx=0.5, rely=0.5, anchor="center")

        # Inner wrapper ensures exact 28px padding and consistent 324px field width.
        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.grid(row=0, column=0, padx=28, pady=28, sticky="nsew")
        inner.grid_columnconfigure(0, minsize=324, weight=1)

        title_text = (
            "Create Encrypted Journal"
            if self._is_setup_mode
            else "Encrypted Journal"
        )
        subtitle_text = (
            "Local Encrypted Vault · Set your master password"
            if self._is_setup_mode
            else "Local Encrypted Vault"
        )

        ctk.CTkLabel(
            inner,
            text=title_text,
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, pady=(0, 4), sticky="w")

        ctk.CTkLabel(
            inner,
            text=subtitle_text,
            font=ctk.CTkFont(size=13),
            text_color=TEXT_MUTED,
            anchor="w",
        ).grid(row=1, column=0, pady=(0, 22), sticky="w")

        ctk.CTkLabel(
            inner,
            text="Master Password",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=2, column=0, pady=(0, 6), sticky="w")

        self._password_entry = ctk.CTkEntry(
            inner,
            width=324,
            height=38,
            corner_radius=8,
            border_width=1,
            border_color=BORDER_COLOR,
            show="*",
            placeholder_text="Enter master password",
        )
        self._password_entry.grid(
            row=3,
            column=0,
            pady=(0, 6 if self._is_setup_mode else 14),
            sticky="ew",
        )

        self._strength_bar: _PasswordStrengthBar | None = None
        self._confirm_entry: ctk.CTkEntry | None = None
        next_row = 4

        if self._is_setup_mode:
            self._strength_bar = _PasswordStrengthBar(inner)
            self._strength_bar.grid(row=next_row, column=0, pady=(0, 12), sticky="ew")
            self._password_entry.bind(
                "<KeyRelease>",
                lambda _e: self._strength_bar.update_password(  # type: ignore[union-attr]
                    self._password_entry.get()
                ),
            )
            next_row += 1

            ctk.CTkLabel(
                inner,
                text="Confirm Master Password",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color=TEXT_PRIMARY,
                anchor="w",
            ).grid(row=next_row, column=0, pady=(0, 6), sticky="w")
            next_row += 1

            self._confirm_entry = ctk.CTkEntry(
                inner,
                width=324,
                height=38,
                corner_radius=8,
                border_width=1,
                border_color=BORDER_COLOR,
                show="*",
                placeholder_text="Re-enter master password",
            )
            self._confirm_entry.grid(row=next_row, column=0, pady=(0, 14), sticky="ew")
            self._confirm_entry.bind("<Return>", lambda _event: self._handle_submit())
            self._password_entry.bind("<Return>", self._on_setup_password_return)
            next_row += 1
        else:
            self._password_entry.bind("<Return>", lambda _event: self._handle_submit())

        self._feedback_label = ctk.CTkLabel(
            inner,
            text=notice,
            font=ctk.CTkFont(size=12),
            text_color=INFO_TEXT_COLOR if notice else ERROR_TEXT_COLOR,
            justify="left",
            wraplength=324,
            anchor="w",
        )
        self._feedback_label.grid(row=next_row, column=0, pady=(0, 12), sticky="ew")
        next_row += 1

        self._action_text = "Create Vault" if self._is_setup_mode else "Unlock Vault"
        self._submit_button = ctk.CTkButton(
            inner,
            text=self._action_text,
            height=40,
            corner_radius=8,
            font=ctk.CTkFont(size=14, weight="bold"),
            fg_color=ACCENT_COLOR,
            hover_color=ACCENT_HOVER,
            command=self._handle_submit,
        )
        self._submit_button.grid(row=next_row, column=0, pady=(2, 16), sticky="ew")
        next_row += 1

        ctk.CTkLabel(
            inner,
            text=str(self._storage.base_dir),
            font=ctk.CTkFont(size=11),
            text_color=TEXT_MUTED,
            wraplength=324,
            justify="left",
            anchor="w",
        ).grid(row=next_row, column=0, sticky="w")

        self._focus_after_id = self.after(50, self._focus_password_input)

    def cleanup(self) -> None:
        """Cancel pending timers and scrub password fields before teardown."""
        self._cleaned_up = True
        _safe_after_cancel(self, self._focus_after_id)
        self._focus_after_id = None
        if self.winfo_exists():
            self._scrub_password_fields()

    def destroy(self) -> None:
        self.cleanup()
        super().destroy()

    def _focus_password_input(self) -> None:
        self._focus_after_id = None
        if not self._cleaned_up and self.winfo_exists():
            self._password_entry.focus_set()

    def _on_setup_password_return(self, _event: object) -> None:
        if self._confirm_entry is not None and not self._confirm_entry.get():
            self._confirm_entry.focus_set()
        else:
            self._handle_submit()

    def _set_feedback(
        self,
        message: str,
        color: tuple[str, str] | str = ERROR_TEXT_COLOR,
    ) -> None:
        self._feedback_label.configure(text=message, text_color=color)

    def _set_busy_state(self, busy: bool, status_text: str = "") -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self._password_entry.configure(state=state)
        if self._confirm_entry is not None:
            self._confirm_entry.configure(state=state)
        self._submit_button.configure(
            state=state,
            text=status_text if busy and status_text else self._action_text,
        )
        if busy and status_text:
            self._set_feedback(status_text, color=INFO_TEXT_COLOR)

    def _scrub_password_fields(self) -> None:
        """Explicitly wipe password entry widgets so plaintext never lingers."""
        try:
            self._password_entry.configure(state="normal")
            self._password_entry.delete(0, "end")
            if self._confirm_entry is not None:
                self._confirm_entry.configure(state="normal")
                self._confirm_entry.delete(0, "end")
            if self._strength_bar is not None:
                self._strength_bar.update_password("")
        except Exception:
            pass

    def _handle_submit(self) -> None:
        if self._busy:
            return

        self._set_feedback("")
        password = self._password_entry.get()

        if not password:
            self._set_feedback("Please enter a master password.")
            return

        if self._is_setup_mode:
            confirm = self._confirm_entry.get() if self._confirm_entry else ""
            if password != confirm:
                self._set_feedback("Passwords do not match. Please try again.")
                return
            busy_message = "Creating vault..."
        else:
            busy_message = "Unlocking vault..."

        # Show immediate feedback while PBKDF2 runs off the UI thread.
        self._set_busy_state(True, busy_message)

        def worker() -> None:
            key: bytes | None = None
            error_message: str | None = None
            clear_password = False
            try:
                if self._is_setup_mode:
                    key = self._storage.initialize_vault(password)
                else:
                    key = self._storage.unlock_vault(password)
            except InvalidPasswordError:
                error_message = "Incorrect master password. Please try again."
                clear_password = True
            except (
                ValueError,
                FileExistsError,
                FileNotFoundError,
                json.JSONDecodeError,
                OSError,
                CryptoError,
            ) as exc:
                prefix = (
                    "Could not initialize vault"
                    if self._is_setup_mode
                    else "Unable to open vault"
                )
                error_message = f"{prefix}: {exc}"

            if self._cleaned_up:
                return
            try:
                self.after(
                    0,
                    lambda: self._on_auth_complete(key, error_message, clear_password),
                )
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _on_auth_complete(
        self,
        key: bytes | None,
        error_message: str | None,
        clear_password: bool,
    ) -> None:
        if self._cleaned_up or not self.winfo_exists():
            return

        if error_message is not None or key is None:
            self._set_busy_state(False)
            self._set_feedback(error_message or "Authentication failed.")
            if clear_password:
                self._password_entry.delete(0, "end")
            self._password_entry.focus_set()
            return

        self._scrub_password_fields()
        self._on_unlock(key)


class ChangePasswordDialog(ctk.CTkToplevel):
    """Modal dialog for safely rotating the vault master password."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        storage: JournalStorage,
        on_rotated: Callable[[bytes], None],
    ) -> None:
        super().__init__(master, fg_color=CANVAS_BG)
        self._storage = storage
        self._on_rotated = on_rotated
        self._busy = False
        self._closed = False
        self._focus_after_id: str | None = None

        self.title("Change Master Password")
        self.geometry("420x430")
        self.resizable(False, False)
        self.transient(master.winfo_toplevel())
        self.grab_set()
        self.protocol("WM_DELETE_WINDOW", self._handle_cancel)

        self.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self,
            text="Change Master Password",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=TEXT_PRIMARY,
        ).grid(row=0, column=0, padx=26, pady=(24, 4), sticky="w")

        ctk.CTkLabel(
            self,
            text=(
                "Generates a fresh salt and atomically re-encrypts every entry.\n"
                "If interrupted, your existing vault remains unchanged."
            ),
            font=ctk.CTkFont(size=12),
            text_color=TEXT_MUTED,
            justify="left",
            wraplength=368,
        ).grid(row=1, column=0, padx=26, pady=(0, 14), sticky="w")

        ctk.CTkLabel(
            self,
            text="Current Password",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=TEXT_PRIMARY,
        ).grid(row=2, column=0, padx=26, pady=(0, 4), sticky="w")
        self._current_entry = ctk.CTkEntry(
            self,
            height=36,
            corner_radius=8,
            border_width=1,
            border_color=BORDER_COLOR,
            show="*",
            placeholder_text="Enter current password",
        )
        self._current_entry.grid(row=3, column=0, padx=26, pady=(0, 10), sticky="ew")

        ctk.CTkLabel(
            self,
            text="New Password",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=TEXT_PRIMARY,
        ).grid(row=4, column=0, padx=26, pady=(0, 4), sticky="w")
        self._new_entry = ctk.CTkEntry(
            self,
            height=36,
            corner_radius=8,
            border_width=1,
            border_color=BORDER_COLOR,
            show="*",
            placeholder_text="Enter new master password",
        )
        self._new_entry.grid(row=5, column=0, padx=26, pady=(0, 6), sticky="ew")

        self._strength_bar = _PasswordStrengthBar(self)
        self._strength_bar.grid(row=6, column=0, padx=26, pady=(0, 10), sticky="ew")
        self._new_entry.bind(
            "<KeyRelease>",
            lambda _e: self._strength_bar.update_password(self._new_entry.get()),
        )

        ctk.CTkLabel(
            self,
            text="Confirm New Password",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color=TEXT_PRIMARY,
        ).grid(row=7, column=0, padx=26, pady=(0, 4), sticky="w")
        self._confirm_entry = ctk.CTkEntry(
            self,
            height=36,
            corner_radius=8,
            border_width=1,
            border_color=BORDER_COLOR,
            show="*",
            placeholder_text="Re-enter new master password",
        )
        self._confirm_entry.grid(row=8, column=0, padx=26, pady=(0, 8), sticky="ew")

        self._feedback_label = ctk.CTkLabel(
            self,
            text="",
            font=ctk.CTkFont(size=12),
            text_color=ERROR_TEXT_COLOR,
            justify="left",
            wraplength=368,
        )
        self._feedback_label.grid(row=9, column=0, padx=26, pady=(2, 10), sticky="w")

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.grid(row=10, column=0, padx=26, pady=(0, 22), sticky="ew")
        btn_row.grid_columnconfigure(0, weight=1)

        self._cancel_btn = ctk.CTkButton(
            btn_row,
            text="Cancel",
            width=96,
            height=36,
            corner_radius=8,
            fg_color=UTILITY_BTN_BG,
            hover_color=UTILITY_BTN_HOVER,
            text_color=UTILITY_BTN_TEXT,
            command=self._handle_cancel,
        )
        self._cancel_btn.grid(row=0, column=1, padx=(0, 8))

        self._submit_btn = ctk.CTkButton(
            btn_row,
            text="Update Password",
            width=148,
            height=36,
            corner_radius=8,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=ACCENT_COLOR,
            hover_color=ACCENT_HOVER,
            command=self._handle_submit,
        )
        self._submit_btn.grid(row=0, column=2)

        self._confirm_entry.bind("<Return>", lambda _e: self._handle_submit())
        self.bind("<Escape>", lambda _e: self._handle_cancel())
        self._focus_after_id = self.after(50, self._focus_current)

    def _focus_current(self) -> None:
        self._focus_after_id = None
        if not self._closed and self.winfo_exists():
            self._current_entry.focus_set()

    def _scrub_password_fields(self) -> None:
        try:
            for entry in (self._current_entry, self._new_entry, self._confirm_entry):
                entry.configure(state="normal")
                entry.delete(0, "end")
            self._strength_bar.update_password("")
        except Exception:
            pass

    def cleanup(self) -> None:
        self._closed = True
        _safe_after_cancel(self, self._focus_after_id)
        self._focus_after_id = None
        if self.winfo_exists():
            self._scrub_password_fields()

    def destroy(self) -> None:
        self.cleanup()
        super().destroy()

    def _set_busy(self, busy: bool, message: str = "") -> None:
        self._busy = busy
        state = "disabled" if busy else "normal"
        self._current_entry.configure(state=state)
        self._new_entry.configure(state=state)
        self._confirm_entry.configure(state=state)
        self._cancel_btn.configure(state=state)
        self._submit_btn.configure(
            state=state,
            text="Re-encrypting..." if busy else "Update Password",
        )
        if busy and message:
            self._feedback_label.configure(text=message, text_color=INFO_TEXT_COLOR)

    def _handle_cancel(self) -> None:
        if not self._busy:
            self.cleanup()
            self.destroy()

    def _handle_submit(self) -> None:
        if self._busy:
            return

        current_pw = self._current_entry.get()
        new_pw = self._new_entry.get()
        confirm_pw = self._confirm_entry.get()

        if not current_pw:
            self._feedback_label.configure(
                text="Please enter your current master password.",
                text_color=ERROR_TEXT_COLOR,
            )
            return
        if not new_pw:
            self._feedback_label.configure(
                text="Please enter a new master password.",
                text_color=ERROR_TEXT_COLOR,
            )
            return
        if new_pw != confirm_pw:
            self._feedback_label.configure(
                text="New passwords do not match.",
                text_color=ERROR_TEXT_COLOR,
            )
            return

        self._set_busy(True, "Re-encrypting vault entries...")

        def worker() -> None:
            new_key: bytes | None = None
            error_msg: str | None = None
            try:
                new_key = self._storage.rotate_master_password(current_pw, new_pw)
            except InvalidPasswordError:
                error_msg = "Current master password is incorrect."
            except (
                ValueError,
                OSError,
                CryptoError,
                StorageError,
                json.JSONDecodeError,
            ) as exc:
                error_msg = f"Password rotation failed: {exc}"

            if self._closed:
                return
            try:
                self.after(0, lambda: self._on_complete(new_key, error_msg))
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def _on_complete(self, new_key: bytes | None, error_msg: str | None) -> None:
        if self._closed or not self.winfo_exists():
            return
        if error_msg is not None or new_key is None:
            self._set_busy(False)
            self._feedback_label.configure(
                text=error_msg or "Rotation failed.",
                text_color=ERROR_TEXT_COLOR,
            )
            return

        self._scrub_password_fields()
        self.cleanup()
        self.destroy()
        self._on_rotated(new_key)


class VaultInfoDialog(ctk.CTkToplevel):
    """Read-only modal displaying active vault path and cryptographic parameters."""

    def __init__(
        self,
        master: ctk.CTkBaseClass,
        storage: JournalStorage,
        corrupted_count: int = 0,
    ) -> None:
        super().__init__(master, fg_color=CANVAS_BG)
        self.title("Vault Security Info")
        self.geometry("440x330")
        self.resizable(False, False)
        self.transient(master.winfo_toplevel())
        self.grab_set()

        self.grid_columnconfigure(0, weight=1)

        info = storage.get_vault_security_info()
        total_notes = int(info["note_count"])
        note_summary = "1 encrypted note" if total_notes == 1 else f"{total_notes} encrypted notes"
        if corrupted_count:
            note_summary += f" ({corrupted_count} corrupted)"

        ctk.CTkLabel(
            self,
            text="Vault Security Info",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=TEXT_PRIMARY,
        ).grid(row=0, column=0, padx=24, pady=(22, 4), sticky="w")

        ctk.CTkLabel(
            self,
            text="All note titles and bodies are encrypted locally before writing to disk.",
            font=ctk.CTkFont(size=12),
            text_color=TEXT_MUTED,
            anchor="w",
        ).grid(row=1, column=0, padx=24, pady=(0, 14), sticky="w")

        details_card = ctk.CTkFrame(
            self,
            corner_radius=10,
            border_width=1,
            border_color=BORDER_COLOR,
            fg_color=SIDEBAR_BG,
        )
        details_card.grid(row=2, column=0, padx=24, pady=(0, 16), sticky="ew")
        details_card.grid_columnconfigure(1, weight=1)

        rows = [
            ("Vault Directory", str(info["vault_dir"])),
            ("Encrypted Notes", note_summary),
            ("Key Derivation", f"{info['kdf']} ({info['iterations']:,} iterations)"),
            ("Salt", f"{info['salt_bytes']} bytes (128-bit OS CSPRNG)"),
            ("Cipher", str(info["cipher"])),
        ]

        for idx, (label_text, value_text) in enumerate(rows):
            ctk.CTkLabel(
                details_card,
                text=label_text,
                font=ctk.CTkFont(size=11, weight="bold"),
                text_color=TEXT_MUTED,
                anchor="nw",
            ).grid(row=idx, column=0, padx=(14, 10), pady=6, sticky="nw")

            ctk.CTkLabel(
                details_card,
                text=value_text,
                font=ctk.CTkFont(size=11),
                text_color=TEXT_PRIMARY,
                justify="left",
                wraplength=255,
                anchor="w",
            ).grid(row=idx, column=1, padx=(0, 14), pady=6, sticky="ew")

        ctk.CTkButton(
            self,
            text="Close",
            width=96,
            height=34,
            corner_radius=8,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=ACCENT_COLOR,
            hover_color=ACCENT_HOVER,
            command=self.destroy,
        ).grid(row=3, column=0, padx=24, pady=(0, 20), sticky="e")

        self.bind("<Escape>", lambda _e: self.destroy())


class JournalWorkspaceFrame(ctk.CTkFrame):
    """Two-tone split workspace with 260px sidebar and document-style canvas."""

    def __init__(
        self,
        master: ctk.CTk,
        storage: JournalStorage,
        key: bytes,
        on_lock: Callable[[str], None],
        idle_timeout_seconds: int = DEFAULT_IDLE_TIMEOUT_SECONDS,
    ) -> None:
        super().__init__(master, fg_color=CANVAS_BG, corner_radius=0)
        self._storage = storage
        self._key: bytes | None = key
        self._on_lock = on_lock
        self._idle_timeout_seconds = max(1, idle_timeout_seconds)
        self._idle_timeout_ms = self._idle_timeout_seconds * 1000

        # Track every scheduled after() callback ID for deterministic cancellation.
        self._idle_after_id: str | None = None
        self._modify_after_id: str | None = None
        self._focus_after_id: str | None = None
        self._is_locked = False
        self._focus_mode = False
        self._viewing_corrupted = False

        self._entries: list[JournalEntry] = []
        self._current_entry: JournalEntry | None = None
        self._sidebar_cards: dict[str, _NoteListCard] = {}
        self._root_bindings: list[tuple[str, str]] = []

        # Baseline snapshot for dirty-state detection.
        self._saved_title: str = ""
        self._saved_body: str = ""
        self._last_saved_status: str = ""
        self._active_dialog: ChangePasswordDialog | None = None
        self._info_dialog: VaultInfoDialog | None = None

        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=0)  # Fixed 260px sidebar
        self.grid_columnconfigure(1, weight=0)  # 1px vertical divider
        self.grid_columnconfigure(2, weight=1)  # Fluid document canvas

        self._build_sidebar()
        self._build_vertical_divider()
        self._build_editor_canvas()
        self._bind_shortcuts_and_activity()

        self._refresh_entries(select_first=True)
        if not self._entries:
            # Immediate typing ergonomics when unlocking into an empty vault.
            self._focus_after_id = self.after(50, self._focus_title_input)
        self._reset_idle_timer()

    @property
    def has_unsaved_changes(self) -> bool:
        """Return ``True`` when the editor differs from the last saved snapshot."""
        if self._is_locked or self._viewing_corrupted or not self.winfo_exists():
            return False
        return (
            self._title_entry.get() != self._saved_title
            or self._body_textbox.get("1.0", "end-1c") != self._saved_body
        )

    def _build_sidebar(self) -> None:
        self._sidebar = ctk.CTkFrame(
            self,
            width=260,
            corner_radius=0,
            fg_color=SIDEBAR_BG,
        )
        self._sidebar.grid(row=0, column=0, sticky="nsew")
        self._sidebar.grid_propagate(False)
        self._sidebar.grid_rowconfigure(3, weight=1)
        self._sidebar.grid_columnconfigure(0, weight=1)

        # Header title & note counter.
        header = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        header.grid(row=0, column=0, padx=14, pady=(16, 10), sticky="ew")
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header,
            text="Journal",
            font=ctk.CTkFont(size=17, weight="bold"),
            text_color=TEXT_PRIMARY,
            anchor="w",
        ).grid(row=0, column=0, sticky="w")

        self._count_label = ctk.CTkLabel(
            header,
            text="0 notes",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_MUTED,
            anchor="e",
        )
        self._count_label.grid(row=0, column=1, sticky="e")

        # Instant in-memory search bar (never writes plaintext indexes to disk).
        self._search_var = ctk.StringVar(value="")
        self._search_entry = ctk.CTkEntry(
            self._sidebar,
            height=34,
            corner_radius=8,
            border_width=1,
            border_color=BORDER_COLOR,
            fg_color=CANVAS_BG,
            text_color=TEXT_PRIMARY,
            placeholder_text="Search notes...",
            placeholder_text_color=TEXT_MUTED,
            textvariable=self._search_var,
        )
        self._search_entry.grid(row=1, column=0, padx=14, pady=(0, 8), sticky="ew")
        self._search_var.trace_add("write", lambda *_args: self._render_sidebar_entries())

        # Prominent + New Entry button.
        self._new_entry_btn = ctk.CTkButton(
            self._sidebar,
            text="+ New Entry",
            height=36,
            corner_radius=8,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=ACCENT_COLOR,
            hover_color=ACCENT_HOVER,
            command=self._start_new_entry,
        )
        self._new_entry_btn.grid(row=2, column=0, padx=14, pady=(0, 10), sticky="ew")

        # Scrollable two-line note cards.
        self._entries_scroll = ctk.CTkScrollableFrame(
            self._sidebar,
            fg_color="transparent",
            corner_radius=0,
        )
        self._entries_scroll.grid(row=3, column=0, padx=6, pady=0, sticky="nsew")
        self._entries_scroll.grid_columnconfigure(0, weight=1)

        # Subtle divider separating notes list from the compact utility footer.
        ctk.CTkFrame(
            self._sidebar,
            height=1,
            fg_color=BORDER_COLOR,
            corner_radius=0,
        ).grid(row=4, column=0, padx=14, pady=(6, 0), sticky="ew")

        # Compact 2-row utility footer: (Backup / Restore / Password) + (Theme / Lock / ⓘ).
        footer = ctk.CTkFrame(self._sidebar, fg_color="transparent")
        footer.grid(row=5, column=0, padx=14, pady=(10, 14), sticky="ew")
        footer.grid_columnconfigure(0, weight=1)

        top_util = ctk.CTkFrame(footer, fg_color="transparent")
        top_util.grid(row=0, column=0, pady=(0, 8), sticky="ew")
        top_util.grid_columnconfigure((0, 1, 2), weight=1, uniform="utility")

        utility_font = ctk.CTkFont(size=11, weight="bold")
        self._export_btn = ctk.CTkButton(
            top_util,
            text="Backup",
            height=28,
            corner_radius=6,
            font=utility_font,
            fg_color=UTILITY_BTN_BG,
            hover_color=UTILITY_BTN_HOVER,
            text_color=UTILITY_BTN_TEXT,
            command=self._export_backup,
        )
        self._export_btn.grid(row=0, column=0, padx=(0, 3), sticky="ew")

        self._restore_btn = ctk.CTkButton(
            top_util,
            text="Restore",
            height=28,
            corner_radius=6,
            font=utility_font,
            fg_color=UTILITY_BTN_BG,
            hover_color=UTILITY_BTN_HOVER,
            text_color=UTILITY_BTN_TEXT,
            command=self._restore_backup,
        )
        self._restore_btn.grid(row=0, column=1, padx=3, sticky="ew")

        self._change_pw_btn = ctk.CTkButton(
            top_util,
            text="Password",
            height=28,
            corner_radius=6,
            font=utility_font,
            fg_color=UTILITY_BTN_BG,
            hover_color=UTILITY_BTN_HOVER,
            text_color=UTILITY_BTN_TEXT,
            command=self._open_change_password_dialog,
        )
        self._change_pw_btn.grid(row=0, column=2, padx=(3, 0), sticky="ew")

        bottom_util = ctk.CTkFrame(footer, fg_color="transparent")
        bottom_util.grid(row=1, column=0, sticky="ew")
        bottom_util.grid_columnconfigure(1, weight=1)

        self._theme_btn = ctk.CTkButton(
            bottom_util,
            text=self._theme_toggle_label(),
            width=52,
            height=34,
            corner_radius=8,
            font=utility_font,
            fg_color=UTILITY_BTN_BG,
            hover_color=UTILITY_BTN_HOVER,
            text_color=UTILITY_BTN_TEXT,
            command=self._toggle_theme,
        )
        self._theme_btn.grid(row=0, column=0, padx=(0, 6), sticky="w")

        self._lock_btn = ctk.CTkButton(
            bottom_util,
            text="Lock Vault",
            height=34,
            corner_radius=8,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=UTILITY_BTN_BG,
            hover_color=UTILITY_BTN_HOVER,
            text_color=TEXT_PRIMARY,
            command=lambda: self.lock_vault(force=False),
        )
        self._lock_btn.grid(row=0, column=1, sticky="ew")

        self._info_btn = ctk.CTkButton(
            bottom_util,
            text="ⓘ",
            width=34,
            height=34,
            corner_radius=8,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color=UTILITY_BTN_BG,
            hover_color=UTILITY_BTN_HOVER,
            text_color=UTILITY_BTN_TEXT,
            command=self._open_vault_info_dialog,
        )
        self._info_btn.grid(row=0, column=2, padx=(6, 0), sticky="e")

    def _build_vertical_divider(self) -> None:
        self._vertical_divider = ctk.CTkFrame(
            self,
            width=1,
            corner_radius=0,
            fg_color=BORDER_COLOR,
        )
        self._vertical_divider.grid(row=0, column=1, sticky="ns")

    def _build_editor_canvas(self) -> None:
        canvas = ctk.CTkFrame(self, fg_color=CANVAS_BG, corner_radius=0)
        canvas.grid(row=0, column=2, sticky="nsew")
        canvas.grid_rowconfigure(3, weight=1)
        canvas.grid_columnconfigure(0, weight=1)

        # Row 0: Top metadata bar (Created/Modified, unsaved badge, Focus toggle).
        top_bar = ctk.CTkFrame(canvas, fg_color="transparent")
        top_bar.grid(row=0, column=0, padx=32, pady=(18, 8), sticky="ew")
        top_bar.grid_columnconfigure(0, weight=1)

        self._timestamp_label = ctk.CTkLabel(
            top_bar,
            text="New unsaved note",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_MUTED,
            anchor="w",
        )
        self._timestamp_label.grid(row=0, column=0, sticky="w")

        self._dirty_badge_label = ctk.CTkLabel(
            top_bar,
            text="",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=WARNING_TEXT_COLOR,
            anchor="e",
        )
        self._dirty_badge_label.grid(row=0, column=1, padx=(12, 10), sticky="e")

        self._focus_btn = ctk.CTkButton(
            top_bar,
            text="Focus",
            width=68,
            height=26,
            corner_radius=6,
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color=UTILITY_BTN_BG,
            hover_color=UTILITY_BTN_HOVER,
            text_color=UTILITY_BTN_TEXT,
            command=self._toggle_focus_mode,
        )
        self._focus_btn.grid(row=0, column=2, sticky="e")

        # Row 1: Borderless document title aligned to the 32px document margin.
        self._title_entry = ctk.CTkEntry(
            canvas,
            height=42,
            border_width=0,
            fg_color="transparent",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color=TEXT_PRIMARY,
            placeholder_text="Untitled note...",
            placeholder_text_color=TEXT_MUTED,
        )
        self._title_entry.grid(row=1, column=0, padx=32, pady=(4, 8), sticky="ew")
        self._title_entry.bind("<KeyRelease>", self._on_editor_modified)
        self._title_entry.bind("<<Paste>>", self._on_editor_modified_async)
        self._title_entry.bind("<<Cut>>", self._on_editor_modified_async)

        # Row 2: 1px horizontal divider separating title from body prose.
        ctk.CTkFrame(
            canvas,
            height=1,
            fg_color=BORDER_COLOR,
            corner_radius=0,
        ).grid(row=2, column=0, padx=32, pady=(0, 12), sticky="ew")

        # Row 3: Borderless, spacious prose editor with undo/redo, 4-space Tab, & lists.
        self._body_textbox = ctk.CTkTextbox(
            canvas,
            border_width=0,
            fg_color="transparent",
            font=ctk.CTkFont(size=14),
            text_color=TEXT_PRIMARY,
            wrap="word",
            undo=True,
            activate_scrollbars=True,
        )
        self._body_textbox.grid(row=3, column=0, padx=28, pady=(0, 8), sticky="nsew")
        self._configure_body_editor_interactions()

        # Row 4: 1px divider above the bottom status & action bar.
        ctk.CTkFrame(
            canvas,
            height=1,
            fg_color=BORDER_COLOR,
            corner_radius=0,
        ).grid(row=4, column=0, padx=32, pady=(4, 0), sticky="ew")

        # Row 5: Bottom bar — metrics + save status on left; Delete + Save on right.
        bottom_bar = ctk.CTkFrame(canvas, fg_color="transparent")
        bottom_bar.grid(row=5, column=0, padx=32, pady=(10, 16), sticky="ew")
        bottom_bar.grid_columnconfigure(1, weight=1)

        self._metrics_label = ctk.CTkLabel(
            bottom_bar,
            text="0 words · 0 characters",
            font=ctk.CTkFont(size=11),
            text_color=TEXT_MUTED,
            anchor="w",
        )
        self._metrics_label.grid(row=0, column=0, sticky="w")

        self._status_label = ctk.CTkLabel(
            bottom_bar,
            text="",
            font=ctk.CTkFont(size=11),
            text_color=SUCCESS_TEXT_COLOR,
            anchor="w",
        )
        self._status_label.grid(row=0, column=1, padx=(14, 12), sticky="w")

        self._delete_btn = ctk.CTkButton(
            bottom_bar,
            text="Delete",
            width=82,
            height=32,
            corner_radius=8,
            border_width=1,
            border_color=DANGER_BORDER_COLOR,
            fg_color="transparent",
            hover_color=DANGER_HOVER_BG,
            text_color=DANGER_TEXT_COLOR,
            font=ctk.CTkFont(size=12, weight="bold"),
            command=self._delete_current_entry,
        )
        self._delete_btn.grid(row=0, column=2, padx=(0, 8))

        self._save_btn = ctk.CTkButton(
            bottom_bar,
            text="Save",
            width=92,
            height=32,
            corner_radius=8,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color=ACCENT_COLOR,
            hover_color=ACCENT_HOVER,
            command=self._save_current_entry,
        )
        self._save_btn.grid(row=0, column=3)

    def _configure_body_editor_interactions(self) -> None:
        """Wire undo/redo, 4-space Tab indent, smart lists, and prose spacing."""
        inner_text = getattr(self._body_textbox, "_textbox", self._body_textbox)
        try:
            inner_text.configure(
                undo=True,
                autoseparators=True,
                maxundo=-1,
                padx=4,
                pady=4,
                spacing1=2,
                spacing2=3,
                spacing3=2,
            )
        except Exception:
            pass

        self._body_textbox.bind("<KeyRelease>", self._on_editor_modified)
        self._body_textbox.bind("<<Paste>>", self._on_editor_modified_async)
        self._body_textbox.bind("<<Cut>>", self._on_editor_modified_async)

        # Insert 4 spaces on Tab instead of shifting focus out of the editor.
        inner_text.bind("<Tab>", self._on_body_tab)
        # Smart Markdown bullet & numbered list continuation on Return.
        inner_text.bind("<Return>", self._on_body_return)

        # Explicit cross-platform Undo / Redo bindings.
        for seq in _shortcut_sequences("z"):
            inner_text.bind(seq, self._on_body_undo)
        for seq in _shortcut_sequences("y"):
            inner_text.bind(seq, self._on_body_redo)
        for seq in _shortcut_sequences("z", shift=True):
            inner_text.bind(seq, self._on_body_redo)

    def _reset_body_undo_stack(self) -> None:
        inner_text = getattr(self._body_textbox, "_textbox", None)
        if inner_text is not None:
            try:
                inner_text.edit_reset()
            except Exception:
                pass

    def _on_body_undo(self, _event: object) -> str:
        if self._viewing_corrupted:
            return "break"
        inner_text = getattr(self._body_textbox, "_textbox", None)
        if inner_text is not None:
            try:
                inner_text.edit_undo()
            except tk.TclError:
                pass
        self._update_editor_indicators()
        return "break"

    def _on_body_redo(self, _event: object) -> str:
        if self._viewing_corrupted:
            return "break"
        inner_text = getattr(self._body_textbox, "_textbox", None)
        if inner_text is not None:
            try:
                inner_text.edit_redo()
            except tk.TclError:
                pass
        self._update_editor_indicators()
        return "break"

    def _on_body_tab(self, _event: object) -> str:
        if self._viewing_corrupted:
            return "break"
        inner_text = getattr(self._body_textbox, "_textbox", None)
        if inner_text is not None:
            inner_text.insert("insert", "    ")
            inner_text.see("insert")
        self._update_editor_indicators()
        return "break"

    def _on_body_return(self, _event: object) -> str | None:
        if self._viewing_corrupted:
            return "break"
        inner_text = getattr(self._body_textbox, "_textbox", None)
        if inner_text is None:
            return None

        line_start = inner_text.index("insert linestart")
        line_end = inner_text.index("insert lineend")
        cursor_pos = inner_text.index("insert")
        full_line = inner_text.get(line_start, line_end)
        text_before_cursor = inner_text.get(line_start, cursor_pos)

        action, insertion = compute_list_continuation(full_line)
        if action == "clear":
            # Only clear an empty bullet/numbered prefix when cursor is on that line.
            inner_text.delete(line_start, line_end)
            self._update_editor_indicators()
            return "break"

        if action == "continue" and insertion is not None:
            # Verify the cursor is past the prefix so pressing Return at col 0 behaves normally.
            prefix_action, _ = compute_list_continuation(text_before_cursor)
            if prefix_action != "none":
                inner_text.insert("insert", insertion)
                inner_text.see("insert")
                self._update_editor_indicators()
                return "break"

        return None

    def _set_editor_editable(self, editable: bool) -> None:
        state = "normal" if editable else "disabled"
        self._title_entry.configure(state=state)
        self._body_textbox.configure(state=state)
        self._save_btn.configure(state=state)

    def _focus_title_input(self) -> None:
        self._focus_after_id = None
        if not self._is_locked and not self._viewing_corrupted and self.winfo_exists():
            self._title_entry.focus_set()

    def _theme_toggle_label(self) -> str:
        current = ctk.get_appearance_mode().lower()
        return "Light" if current == "dark" else "Dark"

    def _toggle_theme(self) -> None:
        current = ctk.get_appearance_mode().lower()
        next_mode = "light" if current == "dark" else "dark"
        ctk.set_appearance_mode(next_mode)
        self._theme_btn.configure(text=self._theme_toggle_label())

    def _toggle_focus_mode(self) -> None:
        self._focus_mode = not self._focus_mode
        if self._focus_mode:
            self._sidebar.grid_remove()
            self._vertical_divider.grid_remove()
            self._focus_btn.configure(text="Exit Focus")
        else:
            self._sidebar.grid()
            self._vertical_divider.grid()
            self._focus_btn.configure(text="Focus")

    def _bind_root(self, sequence: str, handler: Callable[[object], object]) -> None:
        top = self.winfo_toplevel()
        func_id = top.bind(sequence, handler, add="+")
        if func_id:
            self._root_bindings.append((sequence, func_id))

    def _bind_shortcuts_and_activity(self) -> None:
        for seq in _shortcut_sequences("s"):
            self._bind_root(seq, self._on_shortcut_save)
        for seq in _shortcut_sequences("n"):
            self._bind_root(seq, self._on_shortcut_new)
        for seq in _shortcut_sequences("l"):
            self._bind_root(seq, self._on_shortcut_lock)
        for seq in _shortcut_sequences("f", shift=True):
            self._bind_root(seq, self._on_shortcut_focus)

        # Reset the idle auto-lock countdown on any keyboard or pointer activity.
        for activity_seq in ("<Key>", "<Motion>", "<Button>", "<MouseWheel>"):
            self._bind_root(activity_seq, self._on_user_activity)

    def _unbind_shortcuts_and_activity(self) -> None:
        self._cancel_all_timers()
        try:
            top = self.winfo_toplevel()
        except Exception:
            return
        for sequence, func_id in self._root_bindings:
            try:
                top.unbind(sequence, func_id)
            except Exception:
                pass
        self._root_bindings.clear()

    def _cancel_all_timers(self) -> None:
        """Explicitly cancel every scheduled Tk ``after()`` timer."""
        _safe_after_cancel(self, self._idle_after_id)
        self._idle_after_id = None
        _safe_after_cancel(self, self._modify_after_id)
        self._modify_after_id = None
        _safe_after_cancel(self, self._focus_after_id)
        self._focus_after_id = None

    def cleanup(self) -> None:
        """Tear down timers, bindings, and child dialogs cleanly."""
        self._is_locked = True
        self._unbind_shortcuts_and_activity()
        if self._active_dialog is not None:
            dialog = self._active_dialog
            self._active_dialog = None
            dialog.cleanup()
            if dialog.winfo_exists():
                dialog.destroy()
        if self._info_dialog is not None:
            info_dlg = self._info_dialog
            self._info_dialog = None
            if info_dlg.winfo_exists():
                info_dlg.destroy()

    def destroy(self) -> None:
        self.cleanup()
        super().destroy()

    def _reset_idle_timer(self) -> None:
        if self._is_locked or not self.winfo_exists():
            return
        _safe_after_cancel(self, self._idle_after_id)
        self._idle_after_id = self.after(self._idle_timeout_ms, self._on_idle_timeout)

    def _on_user_activity(self, _event: object) -> None:
        self._reset_idle_timer()

    def _on_idle_timeout(self) -> None:
        self._idle_after_id = None
        if self._is_locked:
            return
        minutes = max(1, self._idle_timeout_seconds // 60)
        unit = "minute" if minutes == 1 else "minutes"
        self.lock_vault(
            force=True,
            notice=f"Vault locked automatically after {minutes} {unit} of inactivity.",
        )

    def _on_shortcut_save(self, _event: object) -> str:
        self._reset_idle_timer()
        self._save_current_entry()
        return "break"

    def _on_shortcut_new(self, _event: object) -> str:
        self._reset_idle_timer()
        self._start_new_entry()
        return "break"

    def _on_shortcut_lock(self, _event: object) -> str:
        self.lock_vault(force=False)
        return "break"

    def _on_shortcut_focus(self, _event: object) -> str:
        self._reset_idle_timer()
        self._toggle_focus_mode()
        return "break"

    def _on_editor_modified_async(self, _event: object) -> None:
        _safe_after_cancel(self, self._modify_after_id)
        self._modify_after_id = self.after(1, self._run_deferred_modify_update)

    def _run_deferred_modify_update(self) -> None:
        self._modify_after_id = None
        self._update_editor_indicators()

    def _on_editor_modified(self, _event: object) -> None:
        self._update_editor_indicators()

    def _update_editor_indicators(self) -> None:
        if self._is_locked or not self.winfo_exists():
            return
        if self._viewing_corrupted:
            self._metrics_label.configure(text="Read-only warning")
            self._dirty_badge_label.configure(text="")
            return

        body_text = self._body_textbox.get("1.0", "end-1c")
        self._metrics_label.configure(text=format_word_char_count(body_text))

        if self.has_unsaved_changes:
            self._dirty_badge_label.configure(
                text="● Unsaved",
                text_color=WARNING_TEXT_COLOR,
            )
            self._status_label.configure(
                text="Unsaved changes",
                text_color=WARNING_TEXT_COLOR,
            )
        else:
            self._dirty_badge_label.configure(text="")
            if self._last_saved_status:
                self._status_label.configure(
                    text=self._last_saved_status,
                    text_color=SUCCESS_TEXT_COLOR,
                )
            else:
                self._status_label.configure(text="")

    def _capture_saved_snapshot(self, title: str, body: str) -> None:
        self._saved_title = title
        self._saved_body = body
        self._update_editor_indicators()

    def _set_status(
        self,
        message: str,
        color: tuple[str, str] | str = SUCCESS_TEXT_COLOR,
        remember_saved: bool = False,
    ) -> None:
        if remember_saved:
            self._last_saved_status = message
        self._status_label.configure(text=message, text_color=color)

    def _confirm_discard_unsaved(self, action_label: str) -> bool:
        """Prompt before losing dirty edits; return ``True`` to proceed."""
        if not self.has_unsaved_changes:
            return True
        return bool(
            messagebox.askyesno(
                title="Unsaved Changes",
                message=(
                    f"You have unsaved changes in the current note.\n\n"
                    f"Discard your changes and {action_label}?"
                ),
                icon="warning",
            )
        )

    def _clear_sidebar_widgets(self) -> None:
        for child in self._entries_scroll.winfo_children():
            child.destroy()
        self._sidebar_cards.clear()

    def _clear_search(self) -> None:
        self._search_var.set("")
        self._search_entry.focus_set()

    def _filtered_entries(self) -> list[JournalEntry]:
        """Filter decrypted entries in memory by title or body substring."""
        query = self._search_var.get().strip().lower()
        if not query:
            return list(self._entries)
        return [
            entry
            for entry in self._entries
            if query in entry.title.lower()
            or query in entry.body.lower()
            or (entry.is_corrupted and query in entry.filename.lower())
        ]

    def _render_sidebar_entries(self) -> None:
        if self._is_locked or not self.winfo_exists():
            return

        self._clear_sidebar_widgets()
        total = len(self._entries)
        visible = self._filtered_entries()
        query = self._search_var.get().strip()

        if query:
            self._count_label.configure(text=f"{len(visible)} of {total}")
        else:
            self._count_label.configure(
                text="1 note" if total == 1 else f"{total} notes"
            )

        if total == 0:
            ctk.CTkLabel(
                self._entries_scroll,
                text="No notes yet.\n\nClick '+ New Entry'\nto begin writing.",
                font=ctk.CTkFont(size=12),
                text_color=TEXT_MUTED,
                justify="center",
            ).grid(row=0, column=0, padx=12, pady=36, sticky="ew")
            return

        if not visible:
            empty_box = ctk.CTkFrame(self._entries_scroll, fg_color="transparent")
            empty_box.grid(row=0, column=0, padx=10, pady=28, sticky="ew")
            empty_box.grid_columnconfigure(0, weight=1)

            ctk.CTkLabel(
                empty_box,
                text="No notes match your search",
                font=ctk.CTkFont(size=12),
                text_color=TEXT_MUTED,
                justify="center",
                wraplength=200,
            ).grid(row=0, column=0, pady=(0, 10), sticky="ew")

            ctk.CTkButton(
                empty_box,
                text="Clear Search",
                width=110,
                height=28,
                corner_radius=6,
                font=ctk.CTkFont(size=11, weight="bold"),
                fg_color=UTILITY_BTN_BG,
                hover_color=UTILITY_BTN_HOVER,
                text_color=UTILITY_BTN_TEXT,
                command=self._clear_search,
            ).grid(row=1, column=0)
            return

        active_name = self._current_entry.filename if self._current_entry else None
        for idx, entry in enumerate(visible):
            card = _NoteListCard(
                master=self._entries_scroll,
                entry=entry,
                is_active=(entry.filename == active_name),
                on_click=self._request_select_entry,
            )
            card.grid(row=idx, column=0, padx=4, pady=3, sticky="ew")
            self._sidebar_cards[entry.filename] = card

    def _refresh_entries(
        self,
        select_filename: str | None = None,
        select_first: bool = False,
        preserve_editor: bool = False,
    ) -> None:
        if self._key is None:
            return

        try:
            self._entries = self._storage.load_entries(self._key, reverse=True)
        except OSError as exc:
            self._set_status(
                f"Failed to scan vault directory: {exc}",
                color=ERROR_TEXT_COLOR,
            )
            return

        self._render_sidebar_entries()

        if preserve_editor:
            return

        if not self._entries:
            self._load_new_draft(clear_status=False)
            return

        target: JournalEntry | None = None
        if select_filename is not None:
            target = next(
                (e for e in self._entries if e.filename == select_filename),
                None,
            )
        elif select_first:
            # Prefer selecting the first healthy note if any exist.
            target = next(
                (e for e in self._entries if not e.is_corrupted),
                self._entries[0],
            )

        if target is not None:
            self._load_entry_into_editor(target)
        else:
            self._update_sidebar_selection()

    def _update_sidebar_selection(self) -> None:
        active_name = self._current_entry.filename if self._current_entry else None
        for filename, card in self._sidebar_cards.items():
            card.set_active(filename == active_name)

    def _request_select_entry(self, entry: JournalEntry) -> None:
        if self._current_entry and self._current_entry.filename == entry.filename:
            return
        if not self._confirm_discard_unsaved("switch to another entry"):
            return
        self._load_entry_into_editor(entry)

    def _load_entry_into_editor(self, entry: JournalEntry) -> None:
        self._current_entry = entry
        self._last_saved_status = ""

        # Temporarily enable widgets so contents can be replaced cleanly.
        self._set_editor_editable(True)
        self._title_entry.delete(0, "end")
        self._body_textbox.delete("1.0", "end")

        if entry.is_corrupted:
            self._viewing_corrupted = True
            self._title_entry.insert(0, entry.title)
            self._body_textbox.insert(
                "1.0",
                (
                    "This entry file could not be authenticated or parsed.\n\n"
                    f"File: {entry.filename}\n"
                    f"Details: {entry.error_detail or 'Invalid ciphertext or malformed JSON.'}\n\n"
                    "Other entries in your vault remain unaffected. You may delete this "
                    "damaged file using the Delete button below, or restore a healthy copy "
                    "from an encrypted backup."
                ),
            )
            self._timestamp_label.configure(
                text=f"Corrupted file · {entry.filename}"
            )
            self._set_editor_editable(False)
            self._delete_btn.configure(state="normal")
            self._reset_body_undo_stack()
            self._update_editor_indicators()
            self._update_sidebar_selection()
            return

        self._viewing_corrupted = False
        self._title_entry.insert(0, entry.title)
        self._body_textbox.insert("1.0", entry.body)

        created = format_timestamp(entry.created_at)
        modified = format_timestamp(entry.updated_at)
        self._timestamp_label.configure(
            text=f"Created {created}   ·   Modified {modified}"
        )
        self._delete_btn.configure(state="normal")
        self._reset_body_undo_stack()
        self._capture_saved_snapshot(entry.title, entry.body)
        self._update_sidebar_selection()

    def _load_new_draft(self, clear_status: bool = True) -> None:
        self._current_entry = None
        self._viewing_corrupted = False
        if clear_status:
            self._last_saved_status = ""

        self._set_editor_editable(True)
        self._title_entry.delete(0, "end")
        self._body_textbox.delete("1.0", "end")
        self._timestamp_label.configure(text="New unsaved note")
        self._delete_btn.configure(state="disabled")
        self._reset_body_undo_stack()
        self._capture_saved_snapshot("", "")
        self._update_sidebar_selection()
        self._title_entry.focus_set()

    def _start_new_entry(self) -> None:
        if not self._confirm_discard_unsaved("create a new entry"):
            return
        self._load_new_draft(clear_status=True)

    def _save_current_entry(self) -> None:
        if self._key is None or self._viewing_corrupted:
            return

        title = self._title_entry.get().strip()
        # Use "end-1c" to omit the trailing newline Tkinter automatically appends.
        body = self._body_textbox.get("1.0", "end-1c")

        if not title and not body.strip():
            self._set_status(
                "Add a title or note content before saving.",
                color=ERROR_TEXT_COLOR,
            )
            return

        try:
            if self._current_entry is None:
                saved = self._storage.create_entry(
                    title=title,
                    body=body,
                    key=self._key,
                )
            else:
                saved = self._storage.update_entry(
                    filename=self._current_entry.filename,
                    title=title,
                    body=body,
                    key=self._key,
                )
        except (OSError, CryptoError, StorageError) as exc:
            self._set_status(
                f"Failed to save entry: {exc}",
                color=ERROR_TEXT_COLOR,
            )
            return

        self._refresh_entries(select_filename=saved.filename)
        saved_msg = f"Saved at {format_local_clock()}"
        self._set_status(saved_msg, color=SUCCESS_TEXT_COLOR, remember_saved=True)

    def _delete_current_entry(self) -> None:
        if self._current_entry is None:
            return

        display_title = (
            self._current_entry.filename
            if self._current_entry.is_corrupted
            else truncate_title(self._current_entry.title, max_length=50)
        )
        confirmed = messagebox.askyesno(
            title="Delete Entry",
            message=(
                f"Permanently delete '{display_title}'?\n\n"
                "This encrypted file will be removed from disk and cannot be recovered."
            ),
            icon="warning",
        )
        if not confirmed:
            return

        try:
            self._storage.delete_entry(self._current_entry.filename)
        except (OSError, StorageError) as exc:
            self._set_status(
                f"Failed to delete entry: {exc}",
                color=ERROR_TEXT_COLOR,
            )
            return

        self._current_entry = None
        self._viewing_corrupted = False
        self._last_saved_status = ""
        self._refresh_entries(select_first=True)
        self._set_status("Entry deleted", color=INFO_TEXT_COLOR)

    def _export_backup(self) -> None:
        default_name = _format_backup_filename(datetime.now(timezone.utc))
        chosen = filedialog.asksaveasfilename(
            title="Export Encrypted Backup",
            initialdir=str(Path.home()),
            initialfile=default_name,
            defaultextension=".zip",
            filetypes=[("Encrypted Zip Archive", "*.zip")],
        )
        if not chosen:
            return

        try:
            archive_path = self._storage.export_encrypted_backup(chosen)
        except (OSError, FileNotFoundError) as exc:
            self._set_status(
                f"Backup export failed: {exc}",
                color=ERROR_TEXT_COLOR,
            )
            return

        self._set_status(
            f"Backup saved: {archive_path.name}",
            color=SUCCESS_TEXT_COLOR,
        )

    def _restore_backup(self) -> None:
        chosen = filedialog.askopenfilename(
            title="Restore Encrypted Backup",
            initialdir=str(Path.home()),
            filetypes=[("Encrypted Zip Archive", "*.zip")],
        )
        if not chosen:
            return

        try:
            result = self._storage.restore_encrypted_backup(chosen)
        except (OSError, FileNotFoundError, StorageError) as exc:
            self._set_status(
                f"Restore failed: {exc}",
                color=ERROR_TEXT_COLOR,
            )
            return

        keep_editor = self.has_unsaved_changes
        selected = self._current_entry.filename if self._current_entry else None
        self._refresh_entries(
            select_filename=None if keep_editor else selected,
            select_first=(selected is None and not keep_editor),
            preserve_editor=keep_editor,
        )

        noun = "note" if result.restored == 1 else "notes"
        if result.restored == 0:
            msg = f"No new notes to restore ({result.skipped} already present)"
            color = INFO_TEXT_COLOR
        elif not result.salt_matches:
            msg = f"Restored {result.restored} {noun} (different vault salt)"
            color = WARNING_TEXT_COLOR
        else:
            msg = f"Restored {result.restored} {noun}"
            if result.skipped:
                msg += f" · {result.skipped} kept"
            color = SUCCESS_TEXT_COLOR
        self._set_status(msg, color=color)

    def _open_change_password_dialog(self) -> None:
        if self._active_dialog is not None and self._active_dialog.winfo_exists():
            self._active_dialog.focus_set()
            return
        self._active_dialog = ChangePasswordDialog(
            master=self,
            storage=self._storage,
            on_rotated=self._on_password_rotated,
        )

    def _open_vault_info_dialog(self) -> None:
        if self._info_dialog is not None and self._info_dialog.winfo_exists():
            self._info_dialog.focus_set()
            return
        corrupted_count = sum(1 for entry in self._entries if entry.is_corrupted)
        self._info_dialog = VaultInfoDialog(
            master=self,
            storage=self._storage,
            corrupted_count=corrupted_count,
        )

    def _on_password_rotated(self, new_key: bytes) -> None:
        self._key = new_key
        keep_editor = self.has_unsaved_changes
        selected = self._current_entry.filename if self._current_entry else None
        self._refresh_entries(
            select_filename=None if keep_editor else selected,
            preserve_editor=keep_editor,
        )
        self._set_status(
            f"Password updated at {format_local_clock()}",
            color=SUCCESS_TEXT_COLOR,
            remember_saved=not keep_editor,
        )

    def lock_vault(self, force: bool = False, notice: str = "") -> None:
        """Cancel timers, wipe derived key and editor widgets, then return to Lock Screen."""
        if self._is_locked:
            return
        if not force and not self._confirm_discard_unsaved("lock the vault"):
            return

        self.cleanup()

        # Drop all sensitive references from memory immediately.
        self._key = None
        self._entries.clear()
        self._current_entry = None
        self._viewing_corrupted = False
        self._saved_title = ""
        self._saved_body = ""
        self._last_saved_status = ""

        # Clear visible editor fields, search input, and sidebar cards.
        self._set_editor_editable(True)
        self._search_var.set("")
        self._title_entry.delete(0, "end")
        self._body_textbox.delete("1.0", "end")
        self._reset_body_undo_stack()
        self._timestamp_label.configure(text="")
        self._dirty_badge_label.configure(text="")
        self._metrics_label.configure(text="")
        self._status_label.configure(text="")
        self._clear_sidebar_widgets()

        self._on_lock(notice)


class JournalApp(ctk.CTk):
    """Top-level desktop window coordinating lock and unlocked journal views."""

    def __init__(
        self,
        storage: JournalStorage | None = None,
        idle_timeout_seconds: int = DEFAULT_IDLE_TIMEOUT_SECONDS,
    ) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("Encrypted Journal")
        self.geometry("1050x700")
        self.minsize(820, 560)

        self._storage = storage or JournalStorage()
        self._idle_timeout_seconds = idle_timeout_seconds
        self._active_view: ctk.CTkFrame | None = None

        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.protocol("WM_DELETE_WINDOW", self._on_window_close)

        self.show_lock_screen()

    def _cleanup_active_view(self) -> None:
        if self._active_view is None:
            return
        cleanup_fn = getattr(self._active_view, "cleanup", None)
        if callable(cleanup_fn):
            cleanup_fn()

    def _swap_view(self, new_view: ctk.CTkFrame) -> None:
        if self._active_view is not None:
            self._cleanup_active_view()
            self._active_view.destroy()
        self._active_view = new_view
        self._active_view.grid(row=0, column=0, sticky="nsew")

    def show_lock_screen(self, notice: str = "") -> None:
        """Display the centered vault setup or unlock card."""
        self._swap_view(
            LockScreenFrame(
                master=self,
                storage=self._storage,
                on_unlock=self.show_workspace,
                notice=notice,
            )
        )

    def show_workspace(self, key: bytes) -> None:
        """Display the unlocked journal workspace for the derived session key."""
        self._swap_view(
            JournalWorkspaceFrame(
                master=self,
                storage=self._storage,
                key=key,
                on_lock=self.show_lock_screen,
                idle_timeout_seconds=self._idle_timeout_seconds,
            )
        )

    def _on_window_close(self) -> None:
        if isinstance(self._active_view, JournalWorkspaceFrame):
            if self._active_view.has_unsaved_changes:
                discard = messagebox.askyesno(
                    title="Unsaved Changes",
                    message=(
                        "You have unsaved changes in the current note.\n\n"
                        "Discard your changes and exit?"
                    ),
                    icon="warning",
                )
                if not discard:
                    return
        self._cleanup_active_view()
        self.destroy()


def run_app() -> None:
    """Launch the CustomTkinter desktop application event loop."""
    app = JournalApp()
    app.mainloop()
