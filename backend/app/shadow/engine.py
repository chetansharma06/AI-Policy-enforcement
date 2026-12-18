"""Non-blocking sampled shadow evaluator and persistent result worker."""

import asyncio
import logging
import queue
import random
import threading
import time
from collections import Counter
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from sqlalchemy import select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from backend.app.config import get_settings
from backend.app.models import Decision, PolicyVersion, ShadowResult, ShadowRun
from backend.app.pdp.evaluator import PythonEvaluator

logger = logging.getLogger(__name__)
_STOP = object()


@dataclass(frozen=True)
class _RunConfig:
    run_id: str
    policy_version_id: str
    version: str
    content: str
    checksum: str
    sample_rate: float
    engine: Engine
    live_enabled: bool = True


@dataclass(frozen=True)
class _EvaluationTask:
    config: _RunConfig
    decision_id: str
    active_effect: str
    active_reason: str
    active_rule_ids: list[str]
    context: dict[str, Any]
    request_hash: str
    content_hash: str
    replay: bool = False


class ShadowEngine:
    """Run candidate evaluations off the request path with bounded task storage."""

    def __init__(self) -> None:
        self._queue: queue.Queue[_EvaluationTask | object] = queue.Queue(
            maxsize=get_settings().shadow_queue_size
        )
        self._condition = threading.Condition()
        self._configs: dict[str, _RunConfig] = {}
        self._pending: Counter[str] = Counter()
        self._dropped: Counter[str] = Counter()
        self._errors: list[tuple[_EvaluationTask, Exception]] = []
        self._thread: threading.Thread | None = None
        self._accepting = False
        self._last_enqueue_ms = 0.0
        self._max_enqueue_ms = 0.0

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and self._accepting

    @property
    def max_enqueue_ms(self) -> float:
        return self._max_enqueue_ms

    def start(self, engine: Engine) -> None:
        """Start the worker and restore any persisted running shadow runs."""
        with self._condition:
            if self._thread is not None and self._thread.is_alive():
                self._accepting = True
                return
            self._accepting = True
            self._thread = threading.Thread(
                target=self._run,
                name="shadow-evaluation-worker",
                daemon=True,
            )
            self._thread.start()
        with Session(engine) as session:
            runs = session.scalars(
                select(ShadowRun).where(ShadowRun.status == "RUNNING")
            ).all()
            for run in runs:
                version = session.get(PolicyVersion, run.policy_version_id)
                if version is not None:
                    self.register_run(run, version, engine)

    def stop(self) -> None:
        """Drain queued evaluations before stopping the worker."""
        with self._condition:
            thread = self._thread
            self._accepting = False
        if thread is None or not thread.is_alive():
            return
        flush_error: Exception | None = None
        try:
            self.flush()
        except Exception as exc:
            flush_error = exc
        finally:
            self._queue.put(_STOP)
            thread.join()
        with self._condition:
            self._thread = None
        if flush_error is not None:
            raise flush_error

    def register_run(
        self,
        run: ShadowRun,
        version: PolicyVersion,
        engine: Engine,
        *,
        live_enabled: bool = True,
    ) -> None:
        config = _RunConfig(
            run_id=run.id,
            policy_version_id=version.id,
            version=version.version,
            content=version.content,
            checksum=version.checksum,
            sample_rate=run.sample_rate,
            engine=engine,
            live_enabled=live_enabled,
        )
        with self._condition:
            self._configs[run.id] = config
            self._pending.setdefault(run.id, 0)

    def enqueue_live_decision(
        self,
        *,
        engine: Engine,
        decision_id: str,
        active_effect: str,
        active_reason: str,
        active_rule_ids: list[str],
        context: dict[str, Any],
        request_hash: str,
        content_hash: str,
    ) -> float:
        """Queue a mirror without database I/O or waiting on the request thread."""
        started = time.perf_counter()
        with self._condition:
            if not self._accepting:
                return 0.0
            for config in tuple(self._configs.values()):
                if not config.live_enabled or random.random() >= config.sample_rate:
                    continue
                if config.engine is not engine:
                    config = _RunConfig(
                        config.run_id,
                        config.policy_version_id,
                        config.version,
                        config.content,
                        config.checksum,
                        config.sample_rate,
                        engine,
                        config.live_enabled,
                    )
                task = _EvaluationTask(
                    config=config,
                    decision_id=decision_id,
                    active_effect=active_effect,
                    active_reason=active_reason,
                    active_rule_ids=list(active_rule_ids),
                    context=dict(context),
                    request_hash=request_hash,
                    content_hash=content_hash,
                )
                self._pending[config.run_id] += 1
                try:
                    self._queue.put_nowait(task)
                except queue.Full:
                    self._pending[config.run_id] -= 1
                    self._dropped[config.run_id] += 1
                    logger.error(
                        "shadow queue full; sampled evaluation dropped",
                        extra={"shadow_run_id": config.run_id},
                    )
                    self._condition.notify_all()
        elapsed_ms = (time.perf_counter() - started) * 1000
        self._last_enqueue_ms = elapsed_ms
        self._max_enqueue_ms = max(self._max_enqueue_ms, elapsed_ms)
        return elapsed_ms

    def enqueue_replay(self, task: _EvaluationTask) -> bool:
        """Queue a historical sanitized request without applying the live sample rate."""
        with self._condition:
            if not self._accepting:
                raise RuntimeError("Shadow worker is not running")
            self._pending[task.config.run_id] += 1
            try:
                self._queue.put_nowait(task)
            except queue.Full:
                self._pending[task.config.run_id] -= 1
                self._dropped[task.config.run_id] += 1
                self._condition.notify_all()
                return False
        return True

    def enqueue_replay_decision(
        self,
        *,
        run_id: str,
        version: PolicyVersion,
        engine: Engine,
        decision_id: str,
        active_effect: str,
        active_reason: str,
        active_rule_ids: list[str],
        context: dict[str, Any],
        request_hash: str,
        content_hash: str,
    ) -> bool:
        """Create a full-rate replay task from sanitized historical decision data."""
        with self._condition:
            config = self._configs.get(run_id)
        if config is None:
            config = _RunConfig(
                run_id=run_id,
                policy_version_id=version.id,
                version=version.version,
                content=version.content,
                checksum=version.checksum,
                sample_rate=1.0,
                engine=engine,
                live_enabled=False,
            )
            with self._condition:
                self._configs[run_id] = config
        task = _EvaluationTask(
            config=config,
            decision_id=decision_id,
            active_effect=active_effect,
            active_reason=active_reason,
            active_rule_ids=active_rule_ids,
            context=context,
            request_hash=request_hash,
            content_hash=content_hash,
            replay=True,
        )
        return self.enqueue_replay(task)

    def unregister_run(self, run_id: str) -> int:
        """Stop new live mirrors and return queue-overflow count for the run."""
        with self._condition:
            config = self._configs.get(run_id)
            if config is not None:
                self._configs[run_id] = _RunConfig(
                    config.run_id,
                    config.policy_version_id,
                    config.version,
                    config.content,
                    config.checksum,
                    config.sample_rate,
                    config.engine,
                    False,
                )
            return self._dropped[run_id]

    def dropped_for_run(self, run_id: str) -> int:
        """Return the number of tasks skipped because the bounded queue was full."""
        with self._condition:
            return self._dropped[run_id]

    def wait_for_run(self, run_id: str, timeout: float = 30.0) -> bool:
        """Wait for all currently queued evaluations for one run."""
        with self._condition:
            return self._condition.wait_for(
                lambda: self._pending[run_id] == 0,
                timeout=timeout,
            )

    def pending_for_run(self, run_id: str) -> int:
        with self._condition:
            return self._pending[run_id]

    def flush(self) -> None:
        """Wait for queued work and raise when a shadow result failed to persist."""
        self._queue.join()
        with self._condition:
            errors, self._errors = self._errors, []
        retry_errors: list[tuple[_EvaluationTask, Exception]] = []
        evaluator = PythonEvaluator()
        for task, _ in errors:
            try:
                self._evaluate_and_store(task, evaluator)
            except Exception as exc:
                retry_errors.append((task, exc))
        if retry_errors:
            with self._condition:
                self._errors.extend(retry_errors)
            raise RuntimeError(
                f"Failed to persist {len(retry_errors)} shadow result(s)"
            ) from retry_errors[0][1]

    def _run(self) -> None:
        evaluator = PythonEvaluator()
        while True:
            task = self._queue.get()
            try:
                if task is _STOP:
                    return
                if isinstance(task, _EvaluationTask):
                    try:
                        self._evaluate_and_store(task, evaluator)
                    except Exception as exc:
                        with self._condition:
                            self._errors.append((task, exc))
                        logger.exception(
                            "shadow evaluation failed",
                            extra={"shadow_run_id": task.config.run_id},
                        )
                    finally:
                        with self._condition:
                            self._pending[task.config.run_id] -= 1
                            self._condition.notify_all()
            finally:
                self._queue.task_done()

    @staticmethod
    def _wait_for_decision(engine: Engine, decision_id: str) -> None:
        for _ in range(100):
            with Session(engine) as session:
                if session.get(Decision, decision_id) is not None:
                    return
            time.sleep(0.01)
        raise RuntimeError("Live decision was not persisted before shadow result")

    @classmethod
    def _evaluate_and_store(
        cls, task: _EvaluationTask, evaluator: PythonEvaluator
    ) -> None:
        cls._wait_for_decision(task.config.engine, task.decision_id)
        candidate_version = SimpleNamespace(
            id=task.config.policy_version_id,
            version=task.config.version,
            content=task.config.content,
            checksum=task.config.checksum,
        )
        candidate = asyncio.run(evaluator.evaluate(task.context, candidate_version))
        candidate_effect = candidate.effect.value
        differs_effect = candidate_effect != task.active_effect
        if differs_effect:
            diff_type = f"{task.active_effect}->{candidate_effect}"
        elif candidate.reason != task.active_reason:
            diff_type = "REASON_ONLY"
        elif set(candidate.matched_rule_ids) != set(task.active_rule_ids):
            diff_type = "RULES_CHANGED"
        else:
            diff_type = None
        details = {
            "active_reason": task.active_reason,
            "candidate_reason": candidate.reason,
            "context": task.context,
            "request_hash": task.request_hash,
            "content_hash": task.content_hash,
            "replay": task.replay,
        }
        with Session(task.config.engine, expire_on_commit=False) as session:
            session.add(
                ShadowResult(
                    shadow_run_id=task.config.run_id,
                    decision_id=task.decision_id,
                    candidate_effect=candidate_effect,
                    baseline_effect=task.active_effect,
                    matched=diff_type is None,
                    differs=diff_type is not None,
                    diff_type=diff_type,
                    candidate_rule_ids=candidate.matched_rule_ids,
                    active_rule_ids=task.active_rule_ids,
                    decision_request_hash=task.request_hash,
                    details=details,
                )
            )
            session.commit()


_shadow_engine = ShadowEngine()


def get_shadow_engine() -> ShadowEngine:
    """Return the process-wide shadow worker."""
    return _shadow_engine
