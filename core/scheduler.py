"""Single-process admission control and cooperative cancellation for runs."""
import logging
from collections import OrderedDict
from threading import Condition, Event, Thread

from sqlalchemy import update

from . import config
from .db import SessionLocal
from .models import Run, utc_now

LIVE = ("queued", "running", "stopping")
log = logging.getLogger(__name__)


class QueueFull(Exception):
    pass


class Scheduler:
    def __init__(self, execute):
        self.execute = execute
        self.condition = Condition()
        self.pending = OrderedDict()
        self.active = {}
        self.workers = []
        self.closed = True

    def start(self):
        with self.condition:
            if any(w.is_alive() for w in self.workers):
                raise RuntimeError("Previous workers have not stopped")
            with SessionLocal.begin() as db:
                db.execute(update(Run).where(Run.status.in_(LIVE)).values(
                    status="stopped", finished_at=utc_now()))
            self.closed = False
            self.workers = [Thread(target=self._worker, daemon=True, name=f"run-worker-{i}")
                            for i in range(config.MAX_CONCURRENT_RUNS)]
            for worker in self.workers:
                worker.start()

    def submit(self, db, campaign_id, lang, target_snapshot):
        with self.condition:
            capacity = len(self.workers) + config.MAX_QUEUED_RUNS
            if self.closed or len(self.pending) + len(self.active) >= capacity:
                raise QueueFull()
            run = Run(campaign_id=campaign_id, status="queued", target_snapshot=target_snapshot)
            db.add(run)
            db.commit()
            self.pending[run.id] = lang
            self.condition.notify()
            return run.id

    def stop(self, rid):
        with self.condition, SessionLocal() as db:
            run = db.get(Run, rid)
            if not run:
                return None
            if run.status in LIVE:
                if rid in self.active:
                    run.status = "stopping"
                    db.commit()
                    self.active[rid].set()
                else:
                    run.status = "stopped"
                    run.finished_at = utc_now()
                    db.commit()
                    self.pending.pop(rid, None)
            return run.status

    def shutdown(self):
        with self.condition:
            self.closed = True
            for cancel in self.active.values():
                cancel.set()
            self.condition.notify_all()
            with SessionLocal.begin() as db:
                if self.pending:
                    db.execute(update(Run).where(Run.id.in_(self.pending.keys())).values(
                        status="stopped", finished_at=utc_now()))
                if self.active:
                    db.execute(update(Run).where(Run.id.in_(self.active.keys())).values(
                        status="stopping"))
            self.pending.clear()
        for worker in self.workers:
            worker.join(timeout=1)

    def _worker(self):
        while True:
            with self.condition:
                self.condition.wait_for(lambda: self.closed or self.pending)
                if self.closed:
                    return
                rid, lang = self.pending.popitem(last=False)
                cancel = self.active[rid] = Event()
            error = ""
            try:
                with SessionLocal.begin() as db:
                    claimed = db.execute(update(Run).where(
                        Run.id == rid, Run.status == "queued").values(status="running"))
                if claimed.rowcount and not cancel.is_set():
                    self.execute(rid, lang, cancel)
            except Exception as exc:
                error = type(exc).__name__
                log.warning("Run %s failed (%s)", rid, error)
            finally:
                with self.condition:
                    try:
                        with SessionLocal.begin() as db:
                            run = db.get(Run, rid)
                            if run and run.status in LIVE:
                                run.status = "stopped" if cancel.is_set() else ("error" if error else "done")
                                run.error = "" if cancel.is_set() else error
                                run.finished_at = utc_now()
                    except Exception:
                        log.exception("Could not finalize run %s", rid)
                    finally:
                        del self.active[rid]
                        self.condition.notify_all()
