"""Per-user command suggestion. Passive: records executed commands and
their outcome, serves the likely next command as prompt_toolkit ghost text.
No telemetry, no network, no model training. Data stays in ~/.chameleon_suggest.db.

The suggester never alters or runs a command; it only proposes text the user
may accept. Keeping it suggestion-only is deliberate: silently mutating or
executing a command would act without the operator knowing.
"""

import pathlib
import sqlite3
import threading

from prompt_toolkit.auto_suggest import AutoSuggest, Suggestion

# Transition weighting. A transition seen after a prior failure is tracked
# separately so that, right after a failure, the recovery command outranks
# the normal next command.
_DB_PATH = pathlib.Path.home() / ".chameleon_suggest.db"
_START = "\x02"  # context token for "first command of a session"


class CommandSuggester:
    def __init__(self, db_path=_DB_PATH):
        self._lock = threading.Lock()
        self._prev = _START
        self._prev_failed = False
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS trans ("
            "prev TEXT, cmd TEXT, after_fail INTEGER, n INTEGER, "
            "PRIMARY KEY (prev, cmd, after_fail))"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS freq (cmd TEXT PRIMARY KEY, n INTEGER)"
        )
        # hit-rate accounting for next-command prediction (not prefix completion)
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS stats (k TEXT PRIMARY KEY, v INTEGER)"
        )
        self._db.commit()

    def _bump(self, key):
        self._db.execute(
            "INSERT INTO stats (k, v) VALUES (?, 1) "
            "ON CONFLICT(k) DO UPDATE SET v = v + 1",
            (key,),
        )

    def record(self, fullname, ok):
        """Log one executed command and whether it succeeded."""
        if not fullname:
            return
        # score the prediction that would have been offered before this command
        predicted = self.predict_next()
        after_fail = 1 if self._prev_failed else 0
        with self._lock:
            self._bump("total")
            if predicted is not None:
                self._bump("predicted")
                if predicted == fullname:
                    self._bump("hit")
            self._db.execute(
                "INSERT INTO trans (prev, cmd, after_fail, n) VALUES (?, ?, ?, 1) "
                "ON CONFLICT(prev, cmd, after_fail) DO UPDATE SET n = n + 1",
                (self._prev, fullname, after_fail),
            )
            self._db.execute(
                "INSERT INTO freq (cmd, n) VALUES (?, 1) "
                "ON CONFLICT(cmd) DO UPDATE SET n = n + 1",
                (fullname,),
            )
            self._db.commit()
        self._prev = fullname
        self._prev_failed = not ok

    def predict_next(self):
        """Most likely next full command given the last one, or None."""
        after_fail = 1 if self._prev_failed else 0
        with self._lock:
            row = self._db.execute(
                "SELECT cmd FROM trans WHERE prev = ? AND after_fail = ? "
                "ORDER BY n DESC LIMIT 1",
                (self._prev, after_fail),
            ).fetchone()
            if row is None and after_fail:
                row = self._db.execute(
                    "SELECT cmd FROM trans WHERE prev = ? AND after_fail = 0 "
                    "ORDER BY n DESC LIMIT 1",
                    (self._prev,),
                ).fetchone()
        return row[0] if row else None

    def seed_from_history(self, fullnames):
        """One-time seed of the normal transition and frequency tables from
        prior command history (resolved names, oldest first). Outcomes are
        unknown, so the failure-aware distribution and the hit-rate counters
        are left to live use. Returns the number of commands seeded."""
        with self._lock:
            if self._db.execute(
                "SELECT v FROM stats WHERE k = 'seeded'"
            ).fetchone():
                return 0
            prev = _START
            count = 0
            for cmd in fullnames:
                if not cmd:
                    continue
                self._db.execute(
                    "INSERT INTO trans (prev, cmd, after_fail, n) VALUES (?, ?, 0, 1) "
                    "ON CONFLICT(prev, cmd, after_fail) DO UPDATE SET n = n + 1",
                    (prev, cmd),
                )
                self._db.execute(
                    "INSERT INTO freq (cmd, n) VALUES (?, 1) "
                    "ON CONFLICT(cmd) DO UPDATE SET n = n + 1",
                    (cmd,),
                )
                prev = cmd
                count += 1
            self._bump("seeded")
            self._db.commit()
        return count

    def stats(self):
        """Next-command prediction accuracy so far."""
        with self._lock:
            rows = dict(self._db.execute("SELECT k, v FROM stats").fetchall())
        total = rows.get("total", 0)
        predicted = rows.get("predicted", 0)
        hit = rows.get("hit", 0)
        return {
            "total": total,
            "predicted": predicted,
            "hit": hit,
            "coverage": predicted / total if total else 0.0,
            "hit_rate": hit / predicted if predicted else 0.0,
        }

    def best_with_prefix(self, prefix):
        """Highest-frequency command starting with prefix, or None."""
        with self._lock:
            row = self._db.execute(
                "SELECT cmd FROM freq WHERE cmd LIKE ? ORDER BY n DESC LIMIT 1",
                (prefix.replace("%", "").replace("_", "") + "%",),
            ).fetchone()
        return row[0] if row else None


class FrequencyAutoSuggest(AutoSuggest):
    """Ghost text from the frequency model. Empty line -> predicted next
    command; a typed prefix -> likeliest command extending it."""

    def __init__(self, suggester):
        self._s = suggester

    def get_suggestion(self, buffer, document):
        text = document.text_before_cursor
        if text.strip() == "":
            cmd = self._s.predict_next()
            return Suggestion(cmd) if cmd else None
        cmd = self._s.best_with_prefix(text)
        if cmd and cmd.startswith(text) and len(cmd) > len(text):
            return Suggestion(cmd[len(text):])
        return None
