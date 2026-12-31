"""runner.py — run one command, stream its output, and be able to stop it for real.

No UI imports: the TUI and the tests both drive this directly.

What it guarantees (each is covered by tests/test_tui_stress.py):
  * the command is an argv LIST, never a shell string, so a value can't inject;
  * stdin is /dev/null, so a script that asks a question fails instead of hanging;
  * output is read in chunks, not lines: one huge line with no newline cannot
    raise asyncio's LimitOverrunError or eat memory (lines are capped);
  * invalid UTF-8 is replaced, never raised;
  * output reaches the caller in BATCHES, and the next read waits for the caller,
    so a slow UI slows the reader down instead of buffering without bound;
  * cancel()/timeout kill the whole process GROUP (children and grandchildren),
    TERM first, KILL after a grace period; nothing is left running;
  * a grandchild that keeps the pipe open after the command exited cannot make
    the job hang: the group is cleaned up and the read is abandoned.
"""
from __future__ import annotations

import asyncio
import atexit
import codecs
import os
import re
import signal
import time
import weakref
from dataclasses import dataclass, field
from typing import Any, Callable, List, Mapping, Optional, Sequence

MAX_LINE = 4096          # characters kept per line; the rest of that line is dropped
BATCH_LINES = 200        # flush to the caller at least this often (lines) ...
BATCH_SECONDS = 0.03     # ... or this often (seconds)
BATCH_PAUSE = 0.001      # pause after each full batch so a flooding command cannot starve the UI
READ_CHUNK = 65536
TERM_GRACE = 2.0         # seconds between SIGTERM and SIGKILL
PIPE_GRACE = 0.5         # after the command exits: give up on the pipe after this long WITHOUT new output
MAX_DRAIN = 120.0        # ... and never wait longer than this in total for output to be delivered
TAIL_KEEP = 200          # last lines kept for the result summary

# Jobs whose process group is still alive. If the interpreter exits (an exception in the UI, a crash,
# the event loop closing before a cancelled task got a turn) nothing else would stop a running command,
# so an atexit hook kills whatever is left. Weak: a finished Job is simply gone.
_LIVE: "weakref.WeakSet[Job]" = weakref.WeakSet()


def _kill_all_live() -> None:
    for job in list(_LIVE):
        job.kill_now()


atexit.register(_kill_all_live)

_EOL = re.compile(r"\r\n|\r|\n")
OnLines = Callable[[List[str]], Any]       # typing.List: builtin generics at MODULE level need Python 3.9+


@dataclass
class JobResult:
    argv: list[str]
    returncode: int | None = None      # None when it never started
    elapsed: float = 0.0
    cancelled: bool = False
    timed_out: bool = False
    error: str = ""                    # "could not start: ..." etc.
    handler_error: str = ""            # the output callback raised; output display stopped, the command still ran
    total_lines: int = 0
    truncated_lines: int = 0           # lines that exceeded MAX_LINE
    tail: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.cancelled and not self.timed_out and not self.error

    def summary(self) -> str:
        t = f"{self.elapsed:.1f}s"
        note = f"  (output display failed: {self.handler_error})" if self.handler_error else ""
        if self.error:
            return f"✘ {self.error}"
        if self.timed_out:
            return f"⏱ timed out after {t}{note}"
        if self.cancelled:
            return f"■ cancelled after {t}{note}"
        if self.returncode == 0:
            return f"✔ done in {t}{note}"
        return f"✘ exit {self.returncode} after {t}{note}"


class Job:
    def __init__(self, argv: Sequence[str], cwd: str, *, env: Mapping[str, str] | None = None,
                 timeout: float | None = None, on_lines: OnLines | None = None) -> None:
        self.argv = [str(a) for a in argv]
        self.cwd = cwd
        self.timeout = timeout
        self.on_lines = on_lines
        base = dict(os.environ)
        # Scripts honour NO_COLOR; a dumb TERM stops tools drawing progress bars.
        base.update({"NO_COLOR": "1", "TERM": "dumb", "PYTHONUNBUFFERED": "1"})
        if env:
            base.update(env)
        self.env = base
        self.proc: asyncio.subprocess.Process | None = None
        # NOT an asyncio.Event here: on Python 3.8 an Event binds to the current loop when constructed, and
        # callers (the plain menu) build a Job BEFORE asyncio.run() starts the loop. Create it in run().
        self._cancel_requested = False
        self._cancel_event: Optional[asyncio.Event] = None
        self._killing = False
        self._progress = time.monotonic()   # last time the reader made progress (read data or finished a delivery)
        self._delivering = False            # the output callback is running: that is the consumer's time, not a stall

    # ------------------------------------------------------------------ control
    def cancel(self) -> None:
        """Ask the job to stop. Safe to call any number of times, from any state."""
        self._cancel_requested = True
        if self._cancel_event is not None:
            self._cancel_event.set()

    def kill_now(self) -> None:
        """Synchronous SIGKILL of the whole group. For shutdown paths that cannot await."""
        self._signal_group(signal.SIGKILL)

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    def _signal_group(self, sig: int) -> None:
        proc = self.proc
        if proc is None:
            return
        try:
            os.killpg(proc.pid, sig)          # start_new_session made pid the group id
        except (ProcessLookupError, PermissionError):
            pass

    async def _exited(self) -> int:
        """Resolve when the command itself has exited.

        NOT `proc.wait()`. On Python 3.12 that does not return until every pipe is closed, so one
        background child still holding stdout open hangs the job until THAT child dies (which can be
        hours); Python 3.13 changed it to return at process exit. The transport records the return code
        the moment the child is reaped, on every version, so watch that instead."""
        proc = self.proc
        assert proc is not None
        delay = 0.002
        while proc.returncode is None:
            await asyncio.sleep(delay)
            delay = min(delay * 2, 0.05)
        return proc.returncode

    async def _terminate(self) -> None:
        if self._killing:
            return
        self._killing = True
        self._signal_group(signal.SIGTERM)
        proc = self.proc
        if proc is not None:
            try:
                await asyncio.wait_for(self._exited(), TERM_GRACE)
            except asyncio.TimeoutError:
                pass
        self._signal_group(signal.SIGKILL)    # also reaps anything that ignored TERM

    # --------------------------------------------------------------------- run
    async def run(self) -> JobResult:
        res = JobResult(argv=list(self.argv))
        started = time.monotonic()
        try:
            self.proc = await asyncio.create_subprocess_exec(
                *self.argv, cwd=self.cwd, env=self.env,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                start_new_session=True)
        except (OSError, ValueError) as exc:     # missing file, not executable, bad cwd, NUL in argv
            res.error = f"could not start: {exc}"
            res.elapsed = time.monotonic() - started
            return res

        _LIVE.add(self)
        reader = asyncio.create_task(self._pump(res))
        waiter = asyncio.create_task(self._exited())
        self._cancel_event = asyncio.Event()
        if self._cancel_requested:                  # cancelled before it ever started
            self._cancel_event.set()
        stopper = asyncio.create_task(self._cancel_event.wait())
        try:
            done, _ = await asyncio.wait({waiter, stopper}, timeout=self.timeout,
                                         return_when=asyncio.FIRST_COMPLETED)
            if waiter not in done:
                if stopper in done:
                    res.cancelled = True
                else:
                    res.timed_out = True
                await self._terminate()
                await waiter
        finally:
            _LIVE.discard(self)
            stopper.cancel()
            # The command has exited. Anything still in its group (a background child
            # holding the pipe) is cleaned up so the reader can finish.
            self._signal_group(signal.SIGKILL)
            # Drain what the command already wrote. Wait while the reader is making progress (a slow
            # consumer must not lose output); give up only when nothing arrives for PIPE_GRACE, which
            # means a process that escaped the group is holding the pipe open.
            drain_started = time.monotonic()
            self._progress = drain_started
            while not reader.done():
                await asyncio.wait({reader}, timeout=0.05)
                now = time.monotonic()
                stalled = not self._delivering and now - self._progress > PIPE_GRACE
                if stalled or now - drain_started > MAX_DRAIN:
                    reader.cancel()
                    break
            try:
                await reader
            except (asyncio.CancelledError, Exception):
                pass
        res.returncode = self.proc.returncode
        res.elapsed = time.monotonic() - started
        return res

    async def _emit(self, batch: list[str], res: JobResult) -> None:
        if batch and self.on_lines is not None:
            self._delivering = True
            try:
                out = self.on_lines(list(batch))
                if asyncio.iscoroutine(out) or isinstance(out, asyncio.Future):
                    await out
            except Exception as exc:          # a broken display must not abandon a live process:
                res.handler_error = repr(exc)  # remember it, stop calling the handler, keep draining
                self.on_lines = None           # the pipe so the command is never blocked on a full buffer
            finally:
                self._delivering = False
                self._progress = time.monotonic()
        batch.clear()

    async def _pump(self, res: JobResult) -> None:
        """Read chunks, split into capped lines, hand them to the caller in batches."""
        assert self.proc is not None and self.proc.stdout is not None
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        cur: list[str] = []          # pieces of the line being built
        cur_len = 0
        dropping = False             # inside an over-long line: discard until newline
        skip_lf = False              # the previous chunk ended in \r: swallow a leading \n
        batch: list[str] = []
        last_flush = time.monotonic()

        def add(seg: str) -> None:
            nonlocal cur_len, dropping
            if dropping or not seg:
                return
            room = MAX_LINE - cur_len
            cur.append(seg[:room])
            cur_len += min(len(seg), room)
            if len(seg) > room:
                dropping = True

        def finish_line() -> None:
            nonlocal cur, cur_len, dropping
            line = "".join(cur)
            if dropping:
                line += " …[line truncated]"
                res.truncated_lines += 1
            batch.append(line)
            res.total_lines += 1
            res.tail.append(line)
            if len(res.tail) > TAIL_KEEP * 2:
                del res.tail[:-TAIL_KEEP]
            cur, cur_len, dropping = [], 0, False

        while True:
            if batch:
                # Lines are waiting to be delivered. If the command goes quiet (prints a progress line, then
                # works for a minute) the NEXT read would not return, so those lines would sit here unseen
                # until it spoke again or exited. Wait only as long as the batch window, then deliver.
                wait = max(0.0, BATCH_SECONDS - (time.monotonic() - last_flush))
                try:
                    chunk = await asyncio.wait_for(self.proc.stdout.read(READ_CHUNK), wait)
                except asyncio.TimeoutError:      # cancelling a StreamReader.read loses no data
                    await self._emit(batch, res)
                    last_flush = time.monotonic()
                    continue
            else:
                chunk = await self.proc.stdout.read(READ_CHUNK)
            self._progress = time.monotonic()
            if not chunk:
                break
            text = decoder.decode(chunk)
            if skip_lf and text.startswith("\n"):
                text = text[1:]
            if text:
                skip_lf = text.endswith("\r")
                # \r\n, \n and a lone \r (progress bars) each end a line
                parts = _EOL.split(text)
                for seg in parts[:-1]:
                    add(seg)
                    finish_line()
                    if len(batch) >= BATCH_LINES:
                        # One 64 KB read can hold ~9000 short lines. Flushing only after the whole
                        # chunk handed the UI giant batches and froze it; flush in small slices and
                        # give the event loop a turn between them.
                        await self._emit(batch, res)
                        # A real (tiny) sleep, not sleep(0): with a producer that never stops, a bare
                        # yield leaves the UI fighting the reader for every loop turn. 1 ms per 200
                        # lines still moves ~200k lines/s and always leaves the UI room to breathe.
                        await asyncio.sleep(BATCH_PAUSE)
                        last_flush = time.monotonic()
                add(parts[-1])           # trailing partial line: carried to the next chunk
            now = time.monotonic()
            if len(batch) >= BATCH_LINES or (batch and now - last_flush >= BATCH_SECONDS):
                await self._emit(batch, res)
                last_flush = time.monotonic()
        add(decoder.decode(b"", final=True))
        if cur or dropping:
            finish_line()
        await self._emit(batch, res)


async def run_job(argv: Sequence[str], cwd: str, **kw) -> JobResult:
    """Convenience for tests and scripts: run to completion."""
    return await Job(argv, cwd, **kw).run()
