"""Per-user command suggestion. Passive: records executed commands and
their outcome, serves ghost text via prompt_toolkit. No telemetry, no
network, no model training. Data stays in ~/.chameleon_suggest.db.

Two layers: a path-level Markov model predicts the next command on an empty
line; a full-line recall table completes a typed prefix to the user's last
matching command (arguments and keys included), to recover from mistypes.

The suggester never alters or runs a command; it only proposes text the user
may accept. Keeping it suggestion-only is deliberate: silently mutating or
executing a command would act without the operator knowing. Full lines live
in the db in plaintext, exactly as they already do in ~/.chameleon_history.
"""

import pathlib
import sqlite3
import threading

from prompt_toolkit.auto_suggest import AutoSuggest, Suggestion

_DB_PATH = pathlib.Path.home() / ".chameleon_suggest.db"
_START = "\x02"  # context token for "first command of a session"


class CommandSuggester:
    def __init__(self, db_path=_DB_PATH):
        self._lock = threading.Lock()
        self._prev = _START
        self._prev_failed = False
        self._db = sqlite3.connect(str(db_path), check_same_thread=False)
        # Transition counts, tracked separately after a failure so the
        # recovery command outranks the normal next command.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS trans ( "
            "prev TEXT, cmd TEXT, after_fail INTEGER, n INTEGER, "
            "PRIMARY KEY ( prev, cmd, after_fail ) )"
        )
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS freq ( cmd TEXT PRIMARY KEY, n INTEGER )"
        )
        # Full command lines for prefix recall; seq orders by recency.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS lines ( "
            "line TEXT PRIMARY KEY, n INTEGER, seq INTEGER )"
        )
        # Counters: hit-rate accounting (next-command only) plus the seq clock.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS stats ( k TEXT PRIMARY KEY, v INTEGER )"
        )
        self._db.commit()

    @staticmethod
    def _like_escape(s):
        return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    def _bump(self, key):
        self._db.execute(
            "INSERT INTO stats (k, v) VALUES (?, 1) "
            "ON CONFLICT(k) DO UPDATE SET v = v + 1",
            (key,),
        )

    def _next_seq(self):
        """Monotonic recency clock. Caller holds the lock."""
        row = self._db.execute("SELECT v FROM stats WHERE k = 'seq'").fetchone()
        seq = (row[0] if row else 0) + 1
        self._db.execute(
            "INSERT INTO stats ( k, v ) VALUES ( 'seq', ? ) "
            "ON CONFLICT(k) DO UPDATE SET v = ?",
            (seq, seq),
        )
        return seq

    def _store_line(self, line):
        """Record a full command line for prefix recall. Caller holds the lock."""
        if not line:
            return
        self._db.execute(
            "INSERT INTO lines (line, n, seq) VALUES (?, 1, ?) "
            "ON CONFLICT(line) DO UPDATE SET n = n + 1, seq = excluded.seq",
            (line, self._next_seq()),
        )

    def record(self, fullname, ok, line=None):
        """Log one executed command: its path, outcome, and raw line."""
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
            self._store_line(line)
            self._db.commit()
        self._prev = fullname
        self._prev_failed = not ok

    def predict_next(self):
        """Most likely next command path given the last one, or None."""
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

    def seed_from_history(self, entries):
        """One-time seed from prior history (oldest first). Each entry is
        (fullname, raw_line): fullname feeds the path model, raw_line feeds
        full-line recall. Outcomes are unknown, so the failure-aware
        distribution and hit-rate counters stay live-only. Returns the count."""
        with self._lock:
            if self._db.execute(
                "SELECT v FROM stats WHERE k = 'seeded'"
            ).fetchone():
                return 0
            prev = _START
            count = 0
            for fullname, line in entries:
                if not fullname:
                    continue
                self._db.execute(
                    "INSERT INTO trans (prev, cmd, after_fail, n) VALUES (?, ?, 0, 1) "
                    "ON CONFLICT(prev, cmd, after_fail) DO UPDATE SET n = n + 1",
                    (prev, fullname),
                )
                self._db.execute(
                    "INSERT INTO freq (cmd, n) VALUES (?, 1) "
                    "ON CONFLICT(cmd) DO UPDATE SET n = n + 1",
                    (fullname,),
                )
                self._store_line(line)
                prev = fullname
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

    def best_line_with_prefix(self, prefix):
        """Most recent full command line starting with prefix, or None.
        Recalls arguments and keys as previously typed."""
        pat = self._like_escape(prefix) + "%"
        with self._lock:
            row = self._db.execute(
                "SELECT line FROM lines WHERE line LIKE ? ESCAPE '\\' "
                "ORDER BY seq DESC LIMIT 1",
                (pat,),
            ).fetchone()
        return row[0] if row else None

    def best_with_prefix(self, prefix):
        """Highest-frequency command path starting with prefix, or None."""
        pat = self._like_escape(prefix) + "%"
        with self._lock:
            row = self._db.execute(
                "SELECT cmd FROM freq WHERE cmd LIKE ? ESCAPE '\\' "
                "ORDER BY n DESC LIMIT 1",
                (pat,),
            ).fetchone()
        return row[0] if row else None


class FrequencyAutoSuggest(AutoSuggest):
    """Ghost text. Empty line -> predicted next command path. Typed prefix ->
    the user's last matching full line (keys included), else the likeliest
    command path extending it."""

    def __init__(self, suggester):
        self._s = suggester

    def get_suggestion(self, buffer, document):
        text = document.text_before_cursor
        if text.strip() == "":
            cmd = self._s.predict_next()
            return Suggestion(cmd) if cmd else None
        line = self._s.best_line_with_prefix(text)
        if line and line.startswith(text) and len(line) > len(text):
            return Suggestion(line[len(text):])
        cmd = self._s.best_with_prefix(text)
        if cmd and cmd.startswith(text) and len(cmd) > len(text):
            return Suggestion(cmd[len(text):])
        return None
