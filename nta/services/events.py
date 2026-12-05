"""Server-Sent Events broker.

SSE was chosen over WebSockets/Socket.IO because the traffic is
one-way (server to browser), it works through plain HTTP, reconnects
automatically in the browser, and needs no extra dependency.
Each subscriber gets a bounded queue; a slow browser drops events
instead of applying back-pressure to packet processing.
"""
from __future__ import annotations

import json
import queue
import threading


class EventBroker:
    def __init__(self, max_queue: int = 100):
        self._lock = threading.Lock()
        self._subscribers: set[queue.Queue] = set()
        self._max_queue = max_queue

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=self._max_queue)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            self._subscribers.discard(q)

    def publish(self, event: str, data) -> None:
        message = f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"
        with self._lock:
            subscribers = list(self._subscribers)
        for q in subscribers:
            try:
                q.put_nowait(message)
            except queue.Full:
                pass  # slow consumer: drop, never block the pipeline

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)
