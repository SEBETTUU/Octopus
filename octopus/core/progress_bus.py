import queue
import threading

_queues = {}
_lock = threading.Lock()


def _get_or_create(job_id):
    with _lock:
        q = _queues.get(job_id)
        if q is None:
            q = queue.Queue()
            _queues[job_id] = q
        return q


def publish(job_id, event):
    if not job_id:
        return
    q = _get_or_create(job_id)
    try:
        q.put(event, timeout=0.5)
    except Exception:
        pass


def finish(job_id):
    if not job_id:
        return
    q = _get_or_create(job_id)
    try:
        q.put(None, timeout=0.5)
    except Exception:
        pass


def get_queue(job_id):
    return _get_or_create(job_id)


def cleanup(job_id, delay=120):
    def _rm():
        with _lock:
            _queues.pop(job_id, None)
    try:
        t = threading.Timer(delay, _rm)
        t.daemon = True
        t.start()
    except Exception:
        pass
