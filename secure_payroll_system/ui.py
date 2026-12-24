"""ui.py - console presentation helpers for the client.

Uses the ``rich`` library for tables and panels when it is installed and
falls back to plain ASCII output otherwise, so the client still works in a
minimal environment. No business logic lives here.
"""
from __future__ import annotations

import getpass
import sys

try:
    from rich import box
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    _RICH = True
except ImportError:   # pragma: no cover - exercised only without rich
    _RICH = False


class UI:
    def __init__(self, plain: bool = False):
        self.rich = _RICH and not plain
        self.console = Console(highlight=False) if self.rich else None

    # ---- output --------------------------------------------------------------
    def line(self, text: str = "") -> None:
        if self.rich:
            self.console.print(text, markup=False)
        else:
            print(text)

    def header(self, title: str, subtitle: str | None = None) -> None:
        if self.rich:
            self.console.print()
            self.console.print(Panel(subtitle or "", title=f"[bold]{title}[/bold]",
                                     border_style="cyan", box=box.ROUNDED, expand=True)
                               if subtitle else
                               Panel(f"[bold]{title}[/bold]", border_style="cyan",
                                     box=box.ROUNDED, expand=True))
        else:
            print("\n" + "=" * 72)
            print(f" {title}")
            if subtitle:
                print(f" {subtitle}")
            print("=" * 72)

    def section(self, title: str) -> None:
        if self.rich:
            self.console.print(f"\n[bold cyan]{title}[/bold cyan]")
        else:
            print(f"\n-- {title} --")

    def _status(self, label: str, style: str, message: str) -> None:
        if self.rich:
            self.console.print(f"[{style}]{label}[/{style}] ", end="")
            self.console.print(message, markup=False)
        else:
            print(f"{label} {message}")

    def success(self, message: str) -> None:
        self._status("[ OK ]", "bold green", message)

    def error(self, message: str) -> None:
        self._status("[FAIL]", "bold red", message)

    def warning(self, message: str) -> None:
        self._status("[WARN]", "bold yellow", message)

    def info(self, message: str) -> None:
        self._status("[INFO]", "bold blue", message)

    def table(self, title: str, columns: list[str], rows: list[list],
              keep_together: int = 0) -> None:
        """Print a table. The first ``keep_together`` columns are never wrapped."""
        if not rows:
            self.info(f"{title}: no records.")
            return
        if self.rich:
            table = Table(title=title, box=box.SIMPLE_HEAVY, title_justify="left",
                          header_style="bold", title_style="bold cyan")
            for index, column in enumerate(columns):
                table.add_column(column, overflow="fold", no_wrap=index < keep_together)
            for row in rows:
                table.add_row(*["" if cell is None else str(cell) for cell in row])
            self.console.print(table)
            return
        cells = [[("" if c is None else str(c)) for c in row] for row in rows]
        widths = [max(len(columns[i]), *(len(r[i]) for r in cells))
                  for i in range(len(columns))]
        print(f"\n{title}")
        print("  ".join(columns[i].ljust(widths[i]) for i in range(len(columns))))
        print("  ".join("-" * widths[i] for i in range(len(columns))))
        for row in cells:
            print("  ".join(row[i].ljust(widths[i]) for i in range(len(columns))))

    def key_values(self, title: str, pairs: list[tuple[str, object]]) -> None:
        if self.rich:
            table = Table(title=title, box=box.SIMPLE, show_header=False,
                          title_justify="left", title_style="bold cyan")
            table.add_column("field", style="bold")
            table.add_column("value", overflow="fold")
            for key, value in pairs:
                table.add_row(key, "" if value is None else str(value))
            self.console.print(table)
            return
        print(f"\n{title}")
        width = max(len(key) for key, _ in pairs)
        for key, value in pairs:
            print(f"  {key.ljust(width)} : {'' if value is None else value}")

    # ---- input ---------------------------------------------------------------
    def ask(self, prompt: str, *, default: str | None = None, validator=None,
            allow_empty: bool = False) -> str:
        """Prompt until the input passes ``validator`` (returns error text or None)."""
        suffix = f" [{default}]" if default else ""
        while True:
            try:
                value = input(f"{prompt}{suffix}: ").strip()
            except EOFError:
                raise KeyboardInterrupt from None
            if not value and default is not None:
                value = default
            if not value and not allow_empty:
                self.warning("A value is required.")
                continue
            if value and validator is not None:
                problem = validator(value)
                if problem:
                    self.warning(problem)
                    continue
            return value

    def ask_secret(self, prompt: str) -> str:
        """Read a password without echoing it to the terminal."""
        try:
            if sys.stdin.isatty():
                return getpass.getpass(f"{prompt}: ")
            return input(f"{prompt}: ")   # piped input (automated demos)
        except EOFError:
            raise KeyboardInterrupt from None

    def confirm(self, prompt: str) -> bool:
        answer = self.ask(f"{prompt} (yes/no)", default="no").lower()
        return answer in ("y", "yes")

    def pause(self) -> None:
        try:
            input("\nPress Enter to continue...")
        except EOFError:
            pass

    def menu(self, sections: list[tuple[str, list[tuple[str, str]]]]) -> str:
        """Show grouped options and return the chosen key."""
        valid = set()
        for title, options in sections:
            self.section(title)
            for key, label in options:
                valid.add(key)
                self.line(f"  {key:>2}  {label}")
        while True:
            choice = self.ask("\nSelect an option")
            if choice in valid:
                return choice
            self.warning("Please choose one of the listed option numbers.")
