"""Real multi-process lab for the sealed snapshot handoff boundary.

A broker process/thread speaks the same JSON + SCM_RIGHTS protocol used by
the cache control plane.  Independent Python worker processes act as
producers and consumers.  The lab proves on real Linux objects that:

* a sealed memfd handoff survives producer process exit;
* FD number reuse across tenants is caught by the on-image envelope;
* a restarted consumer cannot recover a snapshot from a bare FD number, and
  a reused number in the fresh process would alias another tenant (the safe
  binding check fails closed);
* invalidation push reaches a watching worker well within 1 second;
* concurrent tenants stay isolated.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import memfd_core as core
from .envelope import verify_fd
from .handoff import issue_ticket
from .hashing import new_hmac_key

REPO_ROOT = Path(__file__).resolve().parent.parent


class LabBroker:
    """Threaded Unix-seqpacket broker that validates and relays snapshots."""

    def __init__(self, path: str, hmac_key: bytes) -> None:
        self.path = path
        self.hmac_key = hmac_key
        self.listen_sock = core.listen_unix(path, seqpacket=True)
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._accept_loop, name="memfd-lab-broker", daemon=True
        )
        self._lock = threading.RLock()
        self._store: dict[tuple[str, str], dict[str, Any]] = {}
        self._subscribers: list[dict[str, Any]] = []
        self._conns: list[Any] = []

    def start(self) -> None:
        self._thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _addr = self.listen_sock.accept()
            except OSError:
                return
            conn_lock = threading.Lock()
            with self._lock:
                self._conns.append(conn)
            thread = threading.Thread(
                target=self._handle,
                args=(conn, conn_lock),
                name="memfd-lab-conn",
                daemon=True,
            )
            thread.start()

    def _send(self, conn: Any, lock: threading.Lock, obj: dict[str, Any],
              fd: int | None = None) -> None:
        with lock:
            core.send_json_message(conn, obj, fd=fd)

    def _handle(self, conn: Any, send_lock: threading.Lock) -> None:
        try:
            while not self._stop.is_set():
                message, fd = core.recv_json_message(conn)
                self._dispatch(conn, send_lock, message, fd)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            with self._lock:
                if conn in self._conns:
                    self._conns.remove(conn)
                self._subscribers = [
                    sub for sub in self._subscribers if sub["conn"] is not conn
                ]

    def _dispatch(self, conn: Any, send_lock: threading.Lock,
                   message: dict[str, Any], fd: int | None) -> None:
        mtype = message.get("type")
        if mtype == "hello":
            return
        if mtype == "publish":
            if fd is None:
                self._send(conn, send_lock,
                           {"type": "publish-ack", "ok": False, "error": "missing FD"})
                return
            try:
                envelope = verify_fd(fd, self.hmac_key)
            except Exception as exc:  # noqa: BLE001
                core.close_fd(fd)
                self._send(conn, send_lock,
                           {"type": "publish-ack", "ok": False,
                            "error": f"verification failed: {exc}"})
                return
            tenant = str(message["tenant"])
            key = str(message["key"])
            with self._lock:
                old = self._store.get((tenant, key))
                if old is not None:
                    core.close_fd(old["fd"])
                self._store[(tenant, key)] = {
                    "fd": fd,
                    "envelope": envelope,
                    "tenant": tenant,
                    "key": key,
                    "generation": envelope.generation,
                    "snapshot_id": envelope.snapshot_id,
                }
            self._send(conn, send_lock, {
                "type": "publish-ack", "ok": True,
                "snapshot_id": envelope.snapshot_id.hex(),
                "seals": core.get_seals(fd),
            })
            return
        if mtype in ("subscribe", "reacquire"):
            tenant = str(message["tenant"])
            key = str(message["key"])
            with self._lock:
                entry = self._store.get((tenant, key))
                if entry is None and mtype == "reacquire":
                    wanted = str(message.get("snapshot_id", ""))
                    entry = next(
                        (e for e in self._store.values()
                         if e["tenant"] == tenant and e["key"] == key
                         and e["snapshot_id"].hex() == wanted),
                        None,
                    )
                if entry is None:
                    self._send(conn, send_lock,
                               {"type": "handoff-error", "error": "no snapshot"})
                    return
                ticket = issue_ticket(
                    self.hmac_key,
                    tenant_id=entry["tenant"], key=entry["key"],
                    generation=entry["generation"],
                    snapshot_id=entry["snapshot_id"], ttl_s=30.0,
                )
                if message.get("watch"):
                    self._subscribers.append(
                        {"conn": conn, "lock": send_lock,
                         "tenant": tenant, "key": key}
                    )
                master_fd = entry["fd"]
            self._send(conn, send_lock, {"type": "handoff", "ticket": ticket},
                       fd=master_fd)
            return
        # Unknown messages are ignored by the lab broker.

    def invalidate(self, tenant: str, key: str) -> int:
        sent = 0
        frame = {
            "type": "invalidate",
            "tenant": tenant,
            "key": key,
            "generation": self._store.get((tenant, key), {}).get("generation"),
            "sent_perf_ns": time.perf_counter_ns(),
        }
        with self._lock:
            subscribers = [
                sub for sub in self._subscribers
                if sub["tenant"] == tenant and sub["key"] == key
            ]
            for sub in subscribers:
                try:
                    self._send(sub["conn"], sub["lock"], frame)
                    sent += 1
                except OSError:
                    pass
        return sent

    def stop(self) -> None:
        self._stop.set()
        try:
            self.listen_sock.close()
        except OSError:
            pass
        with self._lock:
            for conn in list(self._conns):
                try:
                    conn.close()
                except OSError:
                    pass
            for entry in self._store.values():
                core.close_fd(entry["fd"])
            self._store.clear()
            self._subscribers.clear()


class LabRunner:
    def __init__(self, tmpdir: Path, broker: LabBroker, key_hex: str,
                 profile: str) -> None:
        self.tmpdir = tmpdir
        self.broker = broker
        self.key_hex = key_hex
        self.profile = profile
        self.env = os.environ.copy()
        python_path = str(REPO_ROOT)
        if self.env.get("PYTHONPATH"):
            python_path += os.pathsep + self.env["PYTHONPATH"]
        self.env["PYTHONPATH"] = python_path
        self.env["PYTHONUNBUFFERED"] = "1"

    def _base_cmd(self, role: str, result_name: str, *extra: str) -> list[str]:
        result_path = self.tmpdir / result_name
        return [
            sys.executable, "-m", "memfd_snapshot_validator.lab_worker",
            "--broker", self.broker.path,
            "--key-hex", self.key_hex,
            "--role", role,
            "--result-file", str(result_path),
            *extra,
        ]

    def run(self, role: str, result_name: str, *extra: str,
            timeout: int = 60) -> tuple[subprocess.CompletedProcess, dict[str, Any] | None]:
        cmd = self._base_cmd(role, result_name, *extra)
        log_path = self.tmpdir / f"{result_name}.log"
        with open(log_path, "wb") as log_handle:
            try:
                proc = subprocess.run(
                    cmd, cwd=str(REPO_ROOT), env=self.env,
                    stdout=log_handle, stderr=subprocess.STDOUT,
                    timeout=timeout, check=False,
                )
            except subprocess.TimeoutExpired as exc:
                return (
                    subprocess.CompletedProcess(cmd, 124,
                                                stdout=exc.stdout or b"",
                                                stderr=exc.stderr or b""),
                    {"ok": False, "error": f"worker timed out after {timeout}s"},
                )
        result_path = self.tmpdir / result_name
        data = None
        if result_path.exists():
            try:
                data = json.loads(result_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                data = None
        if data is None:
            log_tail = ""
            try:
                log_tail = log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            except OSError:
                pass
            data = {"ok": False, "error": "worker wrote no result JSON",
                    "returncode": proc.returncode, "log_tail": log_tail}
        return proc, data

    def spawn_watch(self, result_name: str, ready_name: str,
                    *extra: str) -> subprocess.Popen:
        cmd = self._base_cmd("watch", result_name,
                             "--ready-file", str(self.tmpdir / ready_name),
                             *extra)
        log_handle = open(self.tmpdir / f"{result_name}.log", "wb")
        proc = subprocess.Popen(
            cmd, cwd=str(REPO_ROOT), env=self.env,
            stdout=log_handle, stderr=subprocess.STDOUT,
        )
        # The child inherited the descriptor; the parent's file object can
        # be released immediately.
        log_handle.close()
        return proc


def _check(checks: list[dict[str, Any]], group: str, name: str, passed: bool,
           detail: str = "", **evidence: Any) -> None:
    checks.append({
        "group": group, "id": name, "name": name,
        "passed": bool(passed), "detail": detail, "evidence": evidence,
    })


def run_process_lab(profile: str = "standard", keep_dir: bool | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    if keep_dir is None:
        keep_dir = os.environ.get("MEMFD_LAB_KEEP") == "1"
    tmpdir = Path(tempfile.mkdtemp(prefix="memfd-snapshot-lab-"))
    key = new_hmac_key()
    key_hex = key.hex()
    broker = LabBroker(str(tmpdir / "broker.sock"), key)
    broker.start()
    checks: list[dict[str, Any]] = []
    drills: dict[str, Any] = {}
    runner = LabRunner(tmpdir, broker, key_hex, profile)
    size_big = 131072 if profile == "standard" else 32768
    size_small = 65536 if profile == "standard" else 16384
    try:
        # Wait for the broker socket file.
        for _ in range(100):
            if (tmpdir / "broker.sock").exists():
                break
            time.sleep(0.02)

        # ---- Drill 1: real SCM_RIGHTS handoff survives producer exit -----
        _proc_p, prod = runner.run(
            "publish", "producer-a.json",
            "--tenant", "lab-a", "--key", "cfg", "--generation", "1",
            "--payload-size", str(size_big),
        )
        drills["handoff_producer"] = {
            "producer_pid": prod.get("pid"), "producer_ok": prod.get("ok"),
            "seals": prod.get("seals"), "write_denied": prod.get("write_denied_after_seal"),
        }
        _check(checks, "process-handoff", "producer seals memfd and sends FD via SCM_RIGHTS",
               prod.get("ok") is True and prod.get("seals", 0) & core.SEAL_WRITE
               and prod.get("write_denied_after_seal") is True,
               f"pid={prod.get('pid')} seals={hex(prod.get('seals', 0))}",
               result=prod)

        _proc_c, cons = runner.run(
            "consume", "consumer-a.json",
            "--tenant", "lab-a", "--key", "cfg", "--generation", "1",
            "--payload-size", str(size_big),
        )
        drills["handoff_consumer"] = cons
        _check(checks, "process-handoff",
               "independent consumer validates envelope and reads identical content after producer exit",
               cons.get("ok") is True and cons.get("marker_ok") is True
               and cons.get("length_ok") is True
               and cons.get("envelope_tenant") == "lab-a",
               f"consumer_pid={cons.get('pid')} fd={cons.get('fd_number')} bytes={cons.get('bytes_read')} "
               f"prefix={cons.get('prefix')!r}",
               result=cons)

        # ---- Drill 2: FD number reuse across tenants in one worker -------
        for tenant in ("reuse-a", "reuse-b"):
            _p, r = runner.run(
                "publish", f"producer-{tenant}.json",
                "--tenant", tenant, "--key", "reuse", "--generation", "1",
                "--payload-size", str(size_small),
            )
            _check(checks, "fd-reuse", f"publish {tenant} for reuse drill",
                   r.get("ok") is True, str(r.get("error", "")))
        _p, reuse = runner.run("reuse-drill", "reuse-drill.json", timeout=60)
        drills["fd_reuse"] = reuse
        _check(checks, "fd-reuse",
               "reused FD number aliases tenant B; envelope+ticket binding rejects stale A",
               reuse.get("ok") is True and reuse.get("reused") is True
               and reuse.get("cross_tenant") is True
               and reuse.get("safe_rejected") is True,
               f"numbers {reuse.get('number_a')}->{reuse.get('number_b')} "
               f"naive_alias={reuse.get('naive_alias_tenant')} safe_error={reuse.get('safe_error')}",
               result=reuse)

        # ---- Drill 3: worker restart / recovery and number reuse ----------
        _p, seed_pub = runner.run(
            "publish", "producer-rec.json",
            "--tenant", "rec", "--key", "seed", "--generation", "1",
            "--payload-size", str(size_small),
        )
        _check(checks, "restart-recovery", "publish rec/seed for restart drill",
               seed_pub.get("ok") is True, str(seed_pub.get("error", "")))
        manifest = str(tmpdir / "manifest.json")
        _p, seed = runner.run(
            "recover-seed", "recover-seed.json", "--manifest", manifest,
            "--tenant", "rec", "--key", "seed", "--generation", "1",
        )
        drills["restart_seed"] = seed
        _check(checks, "restart-recovery",
               "seed consumer records capability manifest with local FD number",
               seed.get("ok") is True and seed.get("manifest", {}).get("naive_fd_number") == 4,
               f"manifest={seed.get('manifest')}", result=seed)
        _p, safe_rec = runner.run(
            "recover-safe", "recover-safe.json", "--manifest", manifest,
        )
        drills["restart_safe"] = safe_rec
        _check(checks, "restart-recovery",
               "restarted consumer re-acquires fresh validated FD via snapshot id/ticket",
               safe_rec.get("ok") is True and safe_rec.get("uses_capability_not_number") is True,
               f"fresh_fd={safe_rec.get('fresh_fd_number')} sid={safe_rec.get('snapshot_id')}",
               result=safe_rec)
        _p, naive_rec = runner.run(
            "recover-naive", "recover-naive.json", "--manifest", manifest,
        )
        drills["restart_naive"] = naive_rec
        _check(checks, "restart-recovery",
               "bare persisted FD number is invalid after process exit (EBADF)",
               naive_rec.get("ok") is True and naive_rec.get("fstat_errno") == 9,
               f"persisted={naive_rec.get('persisted_fd_number')} errno={naive_rec.get('fstat_errno')}",
               result=naive_rec)

        _p, rb_pub = runner.run(
            "publish", "producer-restart-b.json",
            "--tenant", "restart-b", "--key", "reuse", "--generation", "1",
            "--payload-size", str(size_small),
        )
        _check(checks, "restart-recovery", "publish restart-b/reuse for number-reuse drill",
               rb_pub.get("ok") is True, str(rb_pub.get("error", "")))
        _p, reuse_restart = runner.run(
            "naive-reuse-restart", "naive-reuse-restart.json",
            "--persisted-fd", "4",
            "--query-tenant", "restart-b", "--query-key", "reuse",
            "--expected-old-tenant", "restart-a",
        )
        drills["restart_number_reuse"] = reuse_restart
        _check(checks, "restart-recovery",
               "fresh process reuses persisted number 4 for tenant B; envelope exposes cross-tenant alias and safe binding validates B",
               reuse_restart.get("ok") is True
               and reuse_restart.get("number_reused") is True
               and reuse_restart.get("cross_tenant") is True
               and reuse_restart.get("safe_binding_ok") is True,
               f"persisted=4 received={reuse_restart.get('received_fd')} "
               f"naive_resolved={reuse_restart.get('naive_resolved_tenant')} "
               f"safe={reuse_restart.get('safe_binding_ok')}",
               result=reuse_restart)

        # ---- Drill 4: invalidation push within 1 second ------------------
        _p, inv_pub = runner.run(
            "publish", "producer-inv.json",
            "--tenant", "inv", "--key", "watch", "--generation", "1",
            "--payload-size", str(size_small),
        )
        _check(checks, "invalidation-lab", "publish inv/watch for watcher",
               inv_pub.get("ok") is True, str(inv_pub.get("error", "")))
        watch_proc = runner.spawn_watch(
            "watch-result.json", "watch-ready.json",
            "--tenant", "inv", "--key", "watch", "--generation", "1",
        )
        watch_result_path = tmpdir / "watch-result.json"
        ready_path = tmpdir / "watch-ready.json"
        ready = False
        for _ in range(250):  # up to 10s
            if ready_path.exists():
                ready = True
                break
            if watch_proc.poll() is not None:
                break
            time.sleep(0.04)
        _check(checks, "invalidation-lab", "watcher subscribed and ready",
               ready and watch_proc.poll() is None,
               f"ready={ready} rc={watch_proc.poll()}")
        time.sleep(0.1)
        invalidate_started = time.perf_counter()
        sent = broker.invalidate("inv", "watch")
        watch_data = None
        for _ in range(250):  # up to 10s
            if watch_result_path.exists():
                try:
                    watch_data = json.loads(
                        watch_result_path.read_text(encoding="utf-8"))
                    break
                except json.JSONDecodeError:
                    pass
            if watch_proc.poll() is not None and not watch_result_path.exists():
                break
            time.sleep(0.04)
        invalidate_wall_ms = (time.perf_counter() - invalidate_started) * 1000
        try:
            watch_proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            watch_proc.kill()
        drills["invalidation_watch"] = watch_data or {"sent": sent}
        if watch_data is not None:
            drills["invalidation_watch"]["parent_wall_ms"] = round(invalidate_wall_ms, 3)
        prop_ms = (watch_data or {}).get("propagation_ms", -1)
        _check(checks, "invalidation-lab",
               "broker invalidation frame reaches worker in under 1 second",
               watch_data is not None and watch_data.get("ok") is True
               and sent == 1 and prop_ms <= 1000.0,
               f"sent={sent} propagation_ms={prop_ms} parent_wall_ms={invalidate_wall_ms:.2f}",
               result=watch_data, parent_wall_ms=round(invalidate_wall_ms, 3))

        # ---- Drill 5: concurrent tenant isolation across processes --------
        iso_tenants = ["iso-1", "iso-2", "iso-3"]

        def publish_iso(tenant: str) -> tuple[str, dict[str, Any] | None]:
            _p, data = runner.run(
                "publish", f"producer-{tenant}.json",
                "--tenant", tenant, "--key", "hot", "--generation", "1",
                "--payload-size", str(size_small), timeout=90,
            )
            return tenant, data

        with ThreadPoolExecutor(max_workers=3) as pool:
            pub_results = dict(pool.map(publish_iso, iso_tenants))
        for tenant, data in pub_results.items():
            _check(checks, "tenant-isolation-lab", f"concurrent publish {tenant}",
                   bool(data and data.get("ok")),
                   str((data or {}).get("error", "")))

        def consume_iso(tenant: str) -> tuple[str, dict[str, Any] | None]:
            _p, data = runner.run(
                "consume", f"consumer-{tenant}.json",
                "--tenant", tenant, "--key", "hot", "--generation", "1",
                "--payload-size", str(size_small), timeout=90,
            )
            return tenant, data

        with ThreadPoolExecutor(max_workers=3) as pool:
            con_results = dict(pool.map(consume_iso, iso_tenants))
        for tenant in iso_tenants:
            data = con_results[tenant]
            ok = bool(data and data.get("ok") and data.get("envelope_tenant") == tenant
                      and data.get("prefix", "").startswith(f"{tenant}/hot/g1/"))
            _check(checks, "tenant-isolation-lab",
                   f"concurrent consumer {tenant} reads only its own content",
                   ok, f"prefix={data.get('prefix') if data else None}",
                   result=data)
        drills["tenant_isolation"] = {
            tenant: con_results[tenant] for tenant in iso_tenants
        }

        passed = all(check["passed"] for check in checks)
        report = {
            "schema": "memfd-process-lab/v1",
            "status": "passed" if passed else "failed",
            "passed": passed,
            "elapsed_seconds": round(time.perf_counter() - started, 3),
            "profile": profile,
            "platform": {
                "python": sys.version.split()[0],
                "platform": sys.platform,
                "kernel": os.uname().release,
                "memfd_sealing": True,
                "seqpacket": True,
            },
            "checks": checks,
            "drills": drills,
            "tmpdir": str(tmpdir) if keep_dir else None,
        }
        return report
    except Exception as exc:  # noqa: BLE001 - lab reports failures as data
        return {
            "schema": "memfd-process-lab/v1",
            "status": "error",
            "passed": False,
            "elapsed_seconds": round(time.perf_counter() - started, 3),
            "error": f"{type(exc).__name__}: {exc}",
            "checks": checks,
            "drills": drills,
        }
    finally:
        broker.stop()
        if not keep_dir:
            shutil.rmtree(tmpdir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run the memfd snapshot process lab")
    parser.add_argument("--profile", choices=["quick", "standard", "full"],
                        default="standard")
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    report = run_process_lab(profile=args.profile)
    text = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0 if report.get("passed") else 1


if __name__ == "__main__":
    sys.exit(main())
