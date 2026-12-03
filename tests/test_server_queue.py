"""The queue and the scheduler, through real RQ on an in-memory Redis (fakeredis).

Skipped without `zues-scan[server,server-test]`. The worker used here runs jobs in
this process (SimpleWorker, timed by a thread), so the test's fake scanner and fake
DNS apply inside the job too — and it is the worker Windows uses for real.
"""

from __future__ import annotations

import json
import logging
import signal
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

pytest.importorskip("rq")
fakeredis = pytest.importorskip("fakeredis")

from conftest import FakePlugin, lab_asset, lab_resolver  # noqa: E402
from rq import Queue, SimpleWorker, Worker  # noqa: E402
from rq.executions import Execution  # noqa: E402
from rq.job import JobStatus  # noqa: E402

from zues_scan.cli import main  # noqa: E402
from zues_scan.schema import Service  # noqa: E402
from zues_scan.server import queue as rkqueue  # noqa: E402
from zues_scan.server import scheduler  # noqa: E402
from zues_scan.server.config import (  # noqa: E402
    ConfigError,
    ServiceConfig,
    Target,
    load_config,
    parse_every,
)
from zues_scan.storage import Storage  # noqa: E402

NOW = datetime(2026, 11, 23, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def _lab(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("zues_scan.scope.resolve_ipv4", lab_resolver)
    monkeypatch.setattr("zues_scan.scope.resolve_addresses", lab_resolver)
    fake = FakePlugin([lab_asset(Service(port=22, name="ssh", product="OpenSSH", version="7.4"))])
    monkeypatch.setattr("zues_scan.plugins.registry.NmapPlugin", lambda **_: fake)


def write_service(tmp_path: Path) -> ServiceConfig:
    (tmp_path / "scope.txt").write_text("scanme.lab\n10.0.0.0/24\n", encoding="utf-8")
    d = tmp_path.as_posix()
    target = f'target = "scanme.lab"\nscope = "{d}/scope.txt"\n'
    (tmp_path / "service.toml").write_text(
        f'[service]\ndb = "{d}/zues.db"\nqueue = "test"\n\n'
        f'[[targets]]\nname = "hourly"\n{target}profile = "quick"\nevery = "1h"\n\n'
        f'[[targets]]\nname = "daily"\n{target}profile = "standard"\nevery = "1d"\n\n'
        f'[[targets]]\nname = "manual"\n{target}profile = "full"\n',
        encoding="utf-8",
    )
    return load_config(tmp_path / "service.toml")


@pytest.fixture
def service(tmp_path: Path) -> ServiceConfig:
    return write_service(tmp_path)


@pytest.fixture
def q(service: ServiceConfig) -> Queue:
    return rkqueue.queue(service, connection=fakeredis.FakeRedis())


def taken(q: Queue) -> None:
    """The queued jobs are gone, as when a worker has run them (Queue.empty needs Lua)."""
    for job in q.jobs:
        job.delete()


def work(q: Queue) -> None:
    """Run every queued job in this process, then return."""
    rkqueue.make_worker(q, fork=False).work(burst=True)


# --- the queue ---------------------------------------------------------------------------------


def test_a_queued_scan_carries_names_only(q: Queue, service: ServiceConfig) -> None:
    job = rkqueue.enqueue_scan(q, service, "hourly", "alice")

    assert job.func_name == "zues_scan.server.jobs.scan_target"
    assert job.args == (service.path, "hourly", "alice")  # no address, scope or options
    assert job.description == "scan hourly for alice"
    assert job.timeout == 300 + 600  # the quick profile's limit + a margin
    info = rkqueue.info(job)
    assert (info.target, info.operator, info.status) == ("hourly", "alice", "queued")
    assert info.result is None and info.enqueued_at is not None


def test_an_unknown_target_is_never_queued(q: Queue, service: ServiceConfig) -> None:
    with pytest.raises(ConfigError, match="no target named"):
        rkqueue.enqueue_scan(q, service, "10.0.0.9", "alice")
    assert q.count == 0


def test_a_worker_runs_the_scan_and_keeps_its_summary(
    q: Queue, service: ServiceConfig, tmp_path: Path
) -> None:
    job = rkqueue.enqueue_scan(q, service, "hourly", "alice")

    work(q)

    info = rkqueue.info(q.fetch_job(job.id) or job)
    assert info.status == "finished"
    assert info.result is not None
    assert (info.result["code"], info.result["run_id"], info.result["status"]) == (
        0,
        1,
        "completed",
    )
    with Storage(tmp_path / "zues.db") as store:
        run = store.load_run(1)
    assert run is not None and run.operator == "alice" and run.profile == "quick"


def started(q: Queue, job_id: str) -> None:
    """A worker has taken the job and runs it now (as RQ marks it)."""
    job = q.fetch_job(job_id)
    assert job is not None
    q.remove(job)
    with q.connection.pipeline() as pipe:
        job.set_status(JobStatus.STARTED, pipeline=pipe)
        Execution.create(job, 600, pipe)
        pipe.execute()


def test_active_jobs_are_the_running_then_the_waiting(q: Queue, service: ServiceConfig) -> None:
    assert rkqueue.active_jobs(q) == []
    first = rkqueue.enqueue_scan(q, service, "hourly", "alice")
    second = rkqueue.enqueue_scan(q, service, "daily", "bob")
    started(q, second.id)

    active = rkqueue.active_jobs(q)
    assert [(j.id, j.status, j.target, j.operator) for j in active] == [
        (second.id, "started", "daily", "bob"),
        (first.id, "queued", "hourly", "alice"),
    ]


def test_finished_jobs_are_not_active(q: Queue, service: ServiceConfig) -> None:
    rkqueue.enqueue_scan(q, service, "hourly", "alice")
    work(q)
    assert rkqueue.active_jobs(q) == []
    assert [j.status for j in rkqueue.recent_jobs(q)] == ["finished"]


def test_the_jobs_command(
    q: Queue,
    service: ServiceConfig,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(rkqueue, "connect", lambda config: q.connection)
    command = ["jobs", "--config", str(service.path)]

    assert main([*command, "--active"]) == 0
    assert capsys.readouterr().out == "no scan running or waiting\n"
    assert main([*command, "--active", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []

    job = rkqueue.enqueue_scan(q, service, "hourly", "alice")
    started(q, job.id)
    assert main([*command, "--active"]) == 0
    head, row = capsys.readouterr().out.splitlines()
    assert head.split() == ["JOB", "STATUS", "QUEUED", "(UTC)", "OPERATOR", "TARGET"]
    assert row.split()[:2] == [job.id, "started"] and row.split()[-2:] == ["alice", "hourly"]
    assert main([*command, "--active", "--json"]) == 0
    (listed,) = json.loads(capsys.readouterr().out)
    assert listed == rkqueue.info(q.fetch_job(job.id) or job).as_dict()

    rkqueue.enqueue_scan(q, service, "daily", "bob")
    assert main([*command, "--limit", "1"]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2


def test_the_jobs_command_without_redis(
    service: ServiceConfig, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import redis

    def down(config: ServiceConfig) -> object:
        raise redis.ConnectionError("Connection refused")

    monkeypatch.setattr(rkqueue, "connect", down)
    assert main(["jobs", "--config", str(service.path)]) == 1
    assert "cannot reach Redis" in capsys.readouterr().err


def test_a_failing_job_is_kept_as_failed(q: Queue, service: ServiceConfig, tmp_path: Path) -> None:
    job = rkqueue.enqueue_scan(q, service, "hourly", "alice")
    # Taken out of the config after it was queued: the worker re-reads it and refuses.
    (tmp_path / "service.toml").write_text(
        f'[service]\ndb = "{tmp_path.as_posix()}/zues.db"\n', encoding="utf-8"
    )

    work(q)

    info = rkqueue.info(q.fetch_job(job.id) or job)
    assert info.status == "failed" and info.result is None
    assert not (tmp_path / "zues.db").exists()


def test_the_worker_suits_the_platform(q: Queue, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    windows = rkqueue.make_worker(q)
    assert isinstance(windows, SimpleWorker)  # no fork() on Windows
    assert windows.death_penalty_class.__name__ == "TimerDeathPenalty"  # no SIGALRM either

    monkeypatch.setattr(sys, "platform", "linux")
    unix = rkqueue.make_worker(q)
    assert isinstance(unix, Worker) and not isinstance(unix, SimpleWorker)  # a process per job


# --- the scheduler -----------------------------------------------------------------------------


def target(every: str | None) -> Target:
    return Target(
        name="t", target="10.0.0.5", scope="scope.txt", every=parse_every(every) if every else None
    )


@pytest.mark.parametrize(
    ("every", "last_run", "last_enqueued", "expected"),
    [
        (None, None, None, False),  # no schedule: only scanned on request
        ("1h", None, None, True),  # never scanned
        ("1h", NOW - timedelta(minutes=30), None, False),
        ("1h", NOW - timedelta(hours=1), None, True),
        ("1h", NOW - timedelta(hours=3), NOW - timedelta(minutes=5), False),  # still queued
        ("1h", None, NOW - timedelta(hours=2), True),
    ],
)
def test_due(
    every: str | None,
    last_run: datetime | None,
    last_enqueued: datetime | None,
    expected: bool,
) -> None:
    assert scheduler.due(target(every), last_run, last_enqueued, NOW) is expected


def test_a_tick_queues_each_due_target_once(q: Queue, service: ServiceConfig) -> None:
    assert scheduler.tick(service, q, now=NOW) == ["hourly", "daily"]  # not "manual"
    assert scheduler.tick(service, q, now=NOW + timedelta(minutes=1)) == []  # queued already
    assert q.count == 2
    assert {job.meta["operator"] for job in q.jobs} == {"scheduler"}

    # Its next slot comes while the first hourly scan still waits: skipped, not a second one.
    assert scheduler.tick(service, q, now=NOW + timedelta(hours=1)) == []
    assert q.count == 2
    taken(q)  # a worker took them
    assert scheduler.tick(service, q, now=NOW + timedelta(hours=2)) == ["hourly"]
    taken(q)
    assert scheduler.tick(service, q, now=NOW + timedelta(days=1)) == ["hourly", "daily"]


def test_the_run_history_is_read_per_profile(q: Queue, service: ServiceConfig) -> None:
    # Only the quick hourly scan of scanme.lab has run; then Redis lost its keys.
    rkqueue.enqueue_scan(q, service, "hourly", "alice")
    work(q)
    q.connection.flushall()

    soon = datetime.now(UTC) + timedelta(minutes=30)
    # The database still says the hourly scan ran recently, but that quick scan must not
    # make the daily standard scan of the same target look done: matched on the profile.
    assert scheduler.tick(service, q, now=soon) == ["daily"]
    assert scheduler.tick(service, q, now=soon + timedelta(hours=1)) == ["hourly"]


def test_a_missing_database_is_not_created(service: ServiceConfig, tmp_path: Path) -> None:
    assert scheduler.last_runs(service.db) == {}
    assert not (tmp_path / "zues.db").exists()


def test_a_failing_round_does_not_stop_the_scheduler(
    service: ServiceConfig,
    q: Queue,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    rounds: list[int] = []

    def tick(config: ServiceConfig, queue: Queue) -> list[str]:
        rounds.append(1)
        if len(rounds) == 1:
            raise ConnectionError("redis is restarting")
        return []

    naps: list[float] = []
    monkeypatch.setattr(scheduler, "tick", tick)
    with caplog.at_level(logging.ERROR, logger="zues_scan.server.scheduler"):
        scheduler.run_forever(service, q, sleep=naps.append, rounds=3)

    assert len(rounds) == 3
    assert naps == [60.0, 60.0]  # no nap after the last round
    assert "scheduler round failed" in caplog.text


def test_stop_ends_the_loop_after_the_round_in_progress(
    service: ServiceConfig, q: Queue, monkeypatch: pytest.MonkeyPatch
) -> None:
    stop = threading.Event()
    rounds: list[int] = []

    def tick(config: ServiceConfig, queue: Queue) -> list[str]:
        rounds.append(1)
        if len(rounds) == 2:
            stop.set()  # as SIGTERM would, in the middle of the second round
        return []

    naps: list[float] = []
    monkeypatch.setattr(scheduler, "tick", tick)
    scheduler.run_forever(service, q, sleep=naps.append, stop=stop)

    assert len(rounds) == 2  # the second round was finished, no third one began
    assert naps == [60.0]  # and no nap after it


def test_stop_cuts_the_wait_between_two_rounds_short(
    service: ServiceConfig, q: Queue, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(scheduler, "tick", lambda config, queue: [])
    stop = threading.Event()
    threading.Timer(0.2, stop.set).start()
    started = time.monotonic()
    scheduler.run_forever(service, q, interval=timedelta(minutes=10), stop=stop)
    assert time.monotonic() - started < 5  # not ten minutes


def test_sigterm_stops_the_scheduler() -> None:
    # docker stop: SIGTERM, which PID 1 would otherwise ignore (killed 10 s later).
    stop = threading.Event()
    before = signal.getsignal(signal.SIGTERM)
    try:
        scheduler.stop_on_sigterm(stop)
        signal.raise_signal(signal.SIGTERM)
        assert stop.wait(5)
    finally:
        signal.signal(signal.SIGTERM, before)


# --- the CLI -----------------------------------------------------------------------------------


@pytest.fixture
def redis(monkeypatch: pytest.MonkeyPatch) -> object:
    """One in-memory Redis for every `zues` command of a test."""
    server = fakeredis.FakeRedis()
    monkeypatch.setattr(rkqueue, "connect", lambda config: server)
    return server


def test_cli_enqueue_then_worker_then_scheduler(
    service: ServiceConfig,
    tmp_path: Path,
    redis: object,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from zues_scan import cli

    # The CLI's worker is the platform's; the in-process one keeps the fakes in effect.
    make = rkqueue.make_worker
    monkeypatch.setattr(rkqueue, "make_worker", lambda q: make(q, fork=False))
    config = service.path

    assert cli.main(["enqueue", "manual", "--config", config, "--operator", "alice"]) == 0
    assert "scan of manual enqueued as job " in capsys.readouterr().out

    assert cli.main(["worker", "--config", config, "--burst"]) == 0
    with Storage(tmp_path / "zues.db") as store:
        [summary] = store.list_runs()
        run = store.load_run(summary.id)
    assert run is not None and run.operator == "alice"

    assert cli.main(["scheduler", "--config", config, "--once"]) == 0
    assert capsys.readouterr().out == "enqueued: hourly, daily\n"
    assert cli.main(["scheduler", "--config", config, "--once"]) == 0
    assert capsys.readouterr().out == "enqueued: nothing due\n"


def test_cli_refuses_an_unknown_target_or_a_bad_config(
    service: ServiceConfig, tmp_path: Path, redis: object, capsys: pytest.CaptureFixture[str]
) -> None:
    from zues_scan import cli

    assert cli.main(["enqueue", "10.0.0.9", "--config", service.path]) == 1
    assert "no target named '10.0.0.9'" in capsys.readouterr().err

    bad = tmp_path / "bad.toml"
    bad.write_text("[service]\n", encoding="utf-8")
    assert cli.main(["worker", "--config", str(bad)]) == 2
    assert "needs db" in capsys.readouterr().err


def test_an_unreachable_redis_is_one_line_without_the_password(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from zues_scan import cli

    d = tmp_path.as_posix()
    (tmp_path / "scope.txt").write_text("10.0.0.0/24\n", encoding="utf-8")
    (tmp_path / "service.toml").write_text(
        # Port 1: nothing listens there; the password must not reach the terminal or logs.
        f'[service]\ndb = "{d}/zues.db"\nredis_url = "redis://:s3cret@127.0.0.1:1/0"\n'
        f'[[targets]]\nname = "x"\ntarget = "10.0.0.5"\nscope = "{d}/scope.txt"\nevery = "1h"\n',
        encoding="utf-8",
    )
    config = str(tmp_path / "service.toml")

    for command in (["scheduler", "--once"], ["worker", "--burst"], ["enqueue", "x"]):
        assert cli.main([*command, "--config", config]) == 1, command
        err = capsys.readouterr().err
        assert err.startswith("error: cannot reach Redis at redis://:***@127.0.0.1:1/0: "), err
        assert "s3cret" not in err and "Traceback" not in err


@pytest.mark.parametrize(
    ("url", "shown"),
    [
        ("redis://localhost:6379/0", "redis://localhost:6379/0"),
        ("redis://:pw@redis:6379/0", "redis://:***@redis:6379/0"),
        ("rediss://user:pw@cache.example.com/1", "rediss://user:***@cache.example.com/1"),
    ],
)
def test_safe_url_hides_the_password(url: str, shown: str) -> None:
    assert rkqueue.safe_url(url) == shown


def test_two_schedulers_never_run_a_round_at_once(q: Queue, service: ServiceConfig) -> None:
    # Another scheduler holds the round's lock: this one must not enqueue anything.
    q.connection.set("zues:scheduler:lock:test", "someone-else", ex=30)
    assert scheduler.tick(service, q, now=NOW) == []
    assert q.count == 0
    assert q.connection.get("zues:scheduler:lock:test") == b"someone-else"  # not ours

    q.connection.delete("zues:scheduler:lock:test")
    assert scheduler.tick(service, q, now=NOW) == ["hourly", "daily"]
    assert q.connection.get("zues:scheduler:lock:test") is None  # freed after the round


def test_the_scheduler_picks_up_a_target_added_while_it_runs(
    service: ServiceConfig, q: Queue, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A target added in the dashboard (or service.toml) is scheduled without a restart."""
    from zues_scan.server import managed

    rounds: list[list[str]] = []
    real_tick = scheduler.tick
    monkeypatch.setattr(
        scheduler, "tick", lambda config, queue: rounds.append(real_tick(config, queue, NOW))
    )

    def nap(seconds: float) -> None:  # between round 1 and 2, an admin adds a target
        if len(rounds) == 1:
            with Storage(service.db) as store:
                config = load_config(tmp_path / "service.toml")
                managed.save_scope(store, config, "lab", "scanme.lab\n10.0.0.0/24\n", "root")
                config = load_config(tmp_path / "service.toml")
                settings = {"target": "scanme.lab", "scope": "lab", "every": "6h"}
                managed.save_target(store, config, "added", settings, "root")

    scheduler.run_forever(
        service, q, sleep=nap, rounds=2, reload=lambda: load_config(tmp_path / "service.toml")
    )

    assert rounds == [["hourly", "daily"], ["added"]]


def test_an_invalid_configuration_stops_the_scheduling(
    service: ServiceConfig,
    q: Queue,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    (tmp_path / "service.toml").write_text("[service\n", encoding="utf-8")  # a broken edit

    with caplog.at_level(logging.ERROR, logger="zues_scan.server.scheduler"):
        scheduler.run_forever(
            service,
            q,
            sleep=lambda _: None,
            rounds=1,
            reload=lambda: load_config(tmp_path / "service.toml"),
        )

    assert q.count == 0  # not the old targets: nothing until the file is fixed
    assert "scheduling nothing until it is fixed" in caplog.text


def test_a_job_that_raises_alerts_through_rq(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_service(tmp_path)
    with (tmp_path / "service.toml").open("a", encoding="utf-8") as handle:
        handle.write('\n[notify]\nwebhook = "https://hooks.example.com/T1"\n')
    service = load_config(tmp_path / "service.toml")
    q = rkqueue.queue(service, connection=fakeredis.FakeRedis())
    posted: list[bytes] = []
    monkeypatch.setattr(
        "zues_scan.server.notify.http_post", lambda url, body, headers: posted.append(body)
    )

    def crash(spec: object) -> None:
        raise MemoryError("the scanner ate the worker")

    monkeypatch.setattr("zues_scan.server.jobs.execute", crash)
    rkqueue.enqueue_scan(q, service, "manual", "alice")
    work(q)

    [body] = posted
    assert b"the scan job of manual failed without saving a run: MemoryError" in body


def test_each_scheduler_round_sends_the_waiting_alerts(
    service: ServiceConfig, q: Queue, monkeypatch: pytest.MonkeyPatch
) -> None:
    flushed: list[str] = []
    monkeypatch.setattr("zues_scan.server.notify.flush", lambda config: flushed.append(config.db))

    scheduler.run_forever(service, q, sleep=lambda _: None, rounds=2)

    assert flushed == [service.db, service.db]


def test_a_cron_target_is_queued_at_its_times(tmp_path: Path) -> None:
    write_service(tmp_path)
    with (tmp_path / "service.toml").open("a", encoding="utf-8") as handle:
        d = tmp_path.as_posix()
        handle.write(
            f'\n[[targets]]\nname = "weekly"\ntarget = "scanme.lab"\nscope = "{d}/scope.txt"\n'
            'profile = "full"\ncron = "0 2 * * sat +07:00"\n'
        )
    service = load_config(tmp_path / "service.toml")
    q = rkqueue.queue(service, connection=fakeredis.FakeRedis())
    tuesday = datetime(2026, 11, 24, 3, 0, tzinfo=UTC)
    saturday_2am = datetime(2026, 11, 27, 19, 0, tzinfo=UTC)  # 02:00 +07:00

    assert "weekly" not in scheduler.tick(service, q, now=tuesday)  # added after its time
    assert "weekly" not in scheduler.tick(service, q, now=saturday_2am - timedelta(minutes=1))
    assert "weekly" in scheduler.tick(service, q, now=saturday_2am + timedelta(seconds=30))
    assert "weekly" not in scheduler.tick(service, q, now=saturday_2am + timedelta(minutes=1))


def test_cron_and_every_are_checked(tmp_path: Path) -> None:
    write_service(tmp_path)
    d = tmp_path.as_posix()
    base = (tmp_path / "service.toml").read_text(encoding="utf-8")
    for extra, message in (
        ('every = "1h"\ncron = "0 2 * * *"\n', "every or cron, not both"),
        ('cron = "* * * * *"\n', "at least 5 minutes"),
        ('cron = "0 2 * * sat Mars/Base"\n', "time zone 'Mars/Base'"),
    ):
        (tmp_path / "service.toml").write_text(
            base
            + f'\n[[targets]]\nname = "x"\ntarget = "scanme.lab"\nscope = "{d}/scope.txt"\n'
            + extra,
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match=message):
            load_config(tmp_path / "service.toml")


def test_old_alerts_are_pruned_on_the_first_round_then_hourly(
    q: Queue, service: ServiceConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    from zues_scan.server import notify

    pruned: list[ServiceConfig] = []

    def prune(config: ServiceConfig) -> int:
        pruned.append(config)
        return 0

    monkeypatch.setattr(notify, "prune", prune)
    scheduler.run_forever(
        service, q, interval=timedelta(minutes=20), sleep=lambda _: None, rounds=7
    )
    assert len(pruned) == 3  # rounds 0, 3 and 6: once an hour


def test_a_single_scheduler_round_prunes_old_alerts_too(
    service: ServiceConfig,
    tmp_path: Path,
    redis: object,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from zues_scan import cli
    from zues_scan.server import notify

    with Storage(tmp_path / "zues.db") as store:
        store.queue_alert(notify.delivery_test("old"), "2020-01-01T00:00:00+00:00")
        store.queue_alert(notify.delivery_test("new"), datetime.now(UTC).isoformat())

    assert cli.main(["scheduler", "--config", service.path, "--once"]) == 0
    assert "alerts: 1 older than 90 days deleted" in capsys.readouterr().out
    with Storage(tmp_path / "zues.db") as store:
        assert len(store.alert_rows()) == 1
