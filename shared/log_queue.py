"""Background writers that keep disk logging and stdout/stderr off the event-loop thread.

A synchronous ``RotatingFileHandler`` (or a ``sys.stderr`` redirected into a file by the launcher) is written ON the
thread that logs. In the server that is the event-loop thread, so one slow disk write froze every request (the
2026-10-25 freeze). Two pieces fix it, both with bounded waits so a hung disk can never hang shutdown or a flush:

* ``defer_handler(logger, handler)`` puts a handler behind a queue and one listener thread.
* ``install_queued_std_streams()`` swaps ``sys.stdout``/``sys.stderr`` for streams whose writes go to one writer
  thread, so ``print()``, tracebacks and uvicorn's own stream handlers never touch the inherited file handle on the loop.
"""
from __future__ import annotations

import atexit
import copy
import io
import logging
import logging.handlers
import queue
import threading
import time

# (logger, queue handler, listener) for every deferred handler. Mutated in place under _LOCK.
_LISTENERS: list = []
_LOCK = threading.Lock()                # created once, never rebound
_ATEXIT_REGISTERED = False              # once-flag for the stop_all atexit hook
_STREAM_WRITER = None                   # the process-wide StdStreamWriter, built by install_queued_std_streams
_INSTALLED = False                      # True once sys.stdout/sys.stderr were swapped


class PassThroughQueueHandler(logging.handlers.QueueHandler):
    """A QueueHandler that hands the listener a COPY of the record, untouched.

    The stock ``prepare`` formats the message and nulls ``args``/``exc_info``, which would change what the target
    handler writes. A copy also means a filter that rewrites the record on the listener thread (RedactingFilter)
    never races another handler reading the original on the loop thread.
    """

    def prepare(self, record):
        return copy.copy(record)


class _FlushMarker(logging.LogRecord):
    """Queue item that asks the listener thread to flush its targets and set ``event``."""

    def __init__(self) -> None:
        super().__init__("flush", logging.INFO, "", 0, "", (), None)
        self.event = threading.Event()


class _BoundedListener(logging.handlers.QueueListener):
    """A QueueListener whose ``stop`` and ``flush`` take timeouts and whose thread survives a raising handler."""

    def __init__(self, q, *handlers, respect_handler_level: bool = False) -> None:
        super().__init__(q, *handlers, respect_handler_level=respect_handler_level)
        self.errors = 0

    def handle(self, record) -> None:
        if isinstance(record, _FlushMarker):
            try:
                for handler in self.handlers:
                    try:
                        handler.flush()
                    except Exception:
                        self.errors += 1
            finally:
                record.event.set()
            return
        try:
            super().handle(record)
        except Exception:
            self.errors += 1             # stdlib _monitor catches only queue.Empty: never let this end the thread

    def stop(self, timeout_s: float = 5.0) -> bool:
        thread = self._thread
        if thread is None:
            return True                  # already stopped: idempotent (the same guard as stdlib gh-114706)
        self.enqueue_sentinel()
        thread.join(timeout_s)
        if thread.is_alive():
            return False                 # abandon the daemon thread
        self._thread = None
        return True

    def _post_flush(self):
        thread = self._thread
        if thread is None or not thread.is_alive():
            return None
        marker = _FlushMarker()
        self.queue.put_nowait(marker)
        return marker

    def flush(self, timeout_s: float = 2.0) -> bool:
        marker = self._post_flush()
        return marker is not None and marker.event.wait(max(0.0, timeout_s))


def _forget_for_logging_shutdown(handlers) -> None:
    """Drop ``handlers`` from the list ``logging.shutdown`` walks at exit.

    ``logging.shutdown`` calls ``handler.acquire()`` with no timeout, and a target stuck in ``emit`` holds that lock,
    so an abandoned target would hang process exit. Removing its weak reference is safe if the handler is collected
    later: the weakref callback (``logging._removeHandlerRef``) ignores a reference that is already gone.
    """
    try:
        wanted = {id(h) for h in handlers}
        for wr in list(logging._handlerList):
            if id(wr()) in wanted:
                logging._removeHandlerRef(wr)
    except Exception:
        pass


def _snapshot() -> list:
    with _LOCK:
        return list(_LISTENERS)


def defer_handler(logger: logging.Logger, handler: logging.Handler) -> _BoundedListener:
    """Move ``handler`` behind a queue and one listener thread; returns the listener.

    Calling it again with the same ``(logger, handler)`` returns the existing listener. The queue is unbounded on
    purpose: a full queue would call ``handleError``, which writes to stderr.
    """
    global _ATEXIT_REGISTERED
    with _LOCK:
        for lg, qh, listener in _LISTENERS:
            if lg is logger and handler in listener.handlers:
                if qh not in logger.handlers:
                    logger.addHandler(qh)
                return listener
        if handler in logger.handlers:
            logger.removeHandler(handler)
        q = queue.SimpleQueue()
        qh = PassThroughQueueHandler(q)
        logger.addHandler(qh)
        listener = _BoundedListener(q, handler, respect_handler_level=True)
        listener.start()
        _LISTENERS.append((logger, qh, listener))
        if not _ATEXIT_REGISTERED:
            _ATEXIT_REGISTERED = True
            atexit.register(stop_all)
        return listener


def deferred_targets(logger: logging.Logger) -> list:
    """Target handlers of the listeners whose queue handler is currently attached to ``logger``."""
    out: list = []
    for lg, qh, listener in _snapshot():
        if lg is logger and qh in logger.handlers:
            out.extend(listener.handlers)
    return out


def flush_deferred(timeout_s: float = 2.0) -> bool:
    """Flush every listener within one shared budget; True only when all of them flushed."""
    deadline = time.monotonic() + timeout_s
    markers = [listener._post_flush() for _lg, _qh, listener in _snapshot()]
    ok = True
    for marker in markers:
        if marker is None or not marker.event.wait(max(0.0, deadline - time.monotonic())):
            ok = False
    return ok


def detach_deferred(logger: logging.Logger, queue_handler: logging.Handler, timeout_s: float = 2.0) -> None:
    """Remove ``queue_handler`` from ``logger``, stop its listener (processing what is queued) and close the targets."""
    logger.removeHandler(queue_handler)
    record = None
    with _LOCK:
        for item in _LISTENERS:
            if item[1] is queue_handler:
                record = item
                break
    if record is None:
        return
    listener = record[2]
    stopped = listener.stop(timeout_s)
    if not stopped:
        _forget_for_logging_shutdown(listener.handlers)
    if stopped:
        for handler in listener.handlers:      # a target stuck in emit() would hang close(): only close after a clean stop
            try:
                handler.close()
            except Exception:
                pass
    with _LOCK:
        if record in _LISTENERS:
            _LISTENERS.remove(record)


def stop_all(timeout_s: float = 5.0) -> None:
    """Stop every listener within ``timeout_s`` (+0.1 s at most): sentinels first, then joins. Never raises."""
    try:
        deadline = time.monotonic() + timeout_s
        records = _snapshot()
        for _lg, _qh, listener in records:
            try:
                if listener._thread is not None:
                    listener.enqueue_sentinel()
            except Exception:
                pass
        for _lg, _qh, listener in records:
            try:
                thread = listener._thread
                if thread is not None:
                    thread.join(max(0.0, deadline - time.monotonic()))
                    if thread.is_alive():
                        _forget_for_logging_shutdown(listener.handlers)     # abandoned: logging.shutdown must not block on it
                    listener._thread = None        # joined or abandoned: either way nothing may wait on it again
            except Exception:
                pass
        for record in records:
            try:
                record[0].removeHandler(record[1])
            except Exception:
                pass
            with _LOCK:
                if record in _LISTENERS:
                    _LISTENERS.remove(record)
    except Exception:
        pass


class StdStreamWriter:
    """One daemon thread that performs every write and flush on the real stdout/stderr handles, in order."""

    def __init__(self, name: str = "forge-std-writer") -> None:
        self._q: queue.SimpleQueue = queue.SimpleQueue()
        self._thread = threading.Thread(target=self._run, name=name, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while True:
            item = self._q.get()
            if item is None:
                return
            kind, target, payload = item
            if kind == "drain":
                payload.set()
                continue
            try:
                if kind == "write":
                    target.write(payload)
                target.flush()
            except Exception:
                pass                     # never write to sys.stdout/sys.stderr from here: that would recurse

    def put(self, target, text: str) -> None:
        self._q.put(("write", target, text))

    def put_flush(self, target) -> None:
        self._q.put(("flush", target, None))

    def drain(self, timeout_s: float = 5.0) -> bool:
        event = threading.Event()
        self._q.put(("drain", None, event))
        return event.wait(max(0.0, timeout_s))

    def shutdown(self, timeout_s: float = 2.0) -> bool:
        self._q.put(None)
        self._thread.join(max(0.0, timeout_s))
        return not self._thread.is_alive()


class QueuedTextStream(io.TextIOBase):
    """A text stream whose writes are queued to a StdStreamWriter; the file surface comes from the target."""

    def __init__(self, target, writer: StdStreamWriter) -> None:
        super().__init__()
        self._target = target
        self._writer = writer

    def write(self, s) -> int:
        self._writer.put(self._target, s)
        return len(s)

    def flush(self) -> None:
        self._writer.put_flush(self._target)

    def writable(self) -> bool:
        return True

    def fileno(self) -> int:
        return self._target.fileno()

    def isatty(self) -> bool:
        return self._target.isatty()

    @property
    def encoding(self):
        return getattr(self._target, "encoding", None)

    @property
    def errors(self):
        return getattr(self._target, "errors", None)

    @property
    def buffer(self):
        return self._target.buffer


def install_queued_std_streams() -> bool:
    """Replace sys.stdout/sys.stderr with queued streams (once). Returns False when already installed."""
    global _STREAM_WRITER, _INSTALLED
    import sys

    if _INSTALLED:
        return False
    if _STREAM_WRITER is None:
        _STREAM_WRITER = StdStreamWriter()
    if sys.stdout is not None:
        sys.stdout = QueuedTextStream(sys.stdout, _STREAM_WRITER)
    if sys.stderr is not None:
        sys.stderr = QueuedTextStream(sys.stderr, _STREAM_WRITER)
    _INSTALLED = True
    atexit.register(drain_std_streams)
    return True


def drain_std_streams(timeout_s: float = 5.0) -> bool:
    """Wait (bounded) until everything queued so far has been written; True when there is nothing pending."""
    writer = _STREAM_WRITER
    return True if writer is None else writer.drain(timeout_s)
