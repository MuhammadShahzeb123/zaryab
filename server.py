"""Zaryab operator service: the worker service + operator UI from BRIEF §1.

A single aiohttp process that:
  * serves the operator dashboard (web/) at /
  * manages collection runs: start / pause / resume / stop / status / records / logs,
    by spawning `run.py` (the existing, tested entry point) with a one-word control
    file - so every account-safety rule the CLI enforces applies unchanged.
  * manages live validation probes (dummy creds, testing/pco_probe.py) in-process,
    with a persisted history (data/probes.jsonl).
  * manages the baseline watcher (testing/baseline_watch.py) as a subprocess.

Everything runs against the on-disk state the engine already maintains:
  output/<label>.progress.jsonl   (crash-safe resume source + final output)
  output/<label>.status.json      (rolling live status written by run.py)
  data/runs.json                  (run registry, persisted across restarts)
  data/probes.jsonl               (probe history)
  data/controls/<label>.ctl       (run|pause|stop control word)

Local-only by design (binds 127.0.0.1): it can read account files, so it must not be
exposed without an auth proxy. Run:  python server.py   (or the systemd unit).
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import re
import signal
import sys
import time
from pathlib import Path
from urllib.parse import unquote

from aiohttp import web

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
if str(ROOT / "testing") not in sys.path:
    sys.path.insert(0, str(ROOT / "testing"))

# State directories are relocatable via env (tests, deployments that want the data
# elsewhere): ZARYAB_DATA_DIR (run registry / controls / probe history), ZARYAB_OUT_DIR
# (output/ - kept in sync with core.output / core.checkpoint, which honour the same var).
DATA = Path(os.environ.get("ZARYAB_DATA_DIR") or (ROOT / "data"))
CONTROLS = DATA / "controls"
RUNS_JSON = DATA / "runs.json"
PROBES_JSONL = DATA / "probes.jsonl"
WEB = ROOT / "web"
OUT = Path(os.environ.get("ZARYAB_OUT_DIR") or (ROOT / "output"))
ACCOUNTS = ROOT / "accounts"
LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

for d in (DATA, CONTROLS, OUT):
    d.mkdir(parents=True, exist_ok=True)

VERSION = "1.0.0"


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


# --- config ---------------------------------------------------------------

def load_settings() -> dict:
    p = ROOT / "config" / "settings.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def load_proxies() -> dict:
    for name in ("proxies.json", "proxies.example.json"):
        p = ROOT / "config" / name
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                return {"_error": "config/proxies.json is not valid JSON"}
    return {}


def mask_secret(s: str) -> str:
    """Mask the password inside a proxy URL (and any other user:pass@host string)."""
    m = re.match(r"(https?://[^:]+):([^@]+)@", s)
    if m:
        pw = m.group(2)
        keep = pw[:2] + "…" + pw[-2:] if len(pw) > 6 else "…"
        return f"{m.group(1)}{keep}@" + s[m.end():]
    return s


# --- run registry ---------------------------------------------------------

class RunManager:
    """Owns the run registry (data/runs.json) and the run.py subprocesses it spawns."""

    def __init__(self) -> None:
        self._procs: dict[str, asyncio.subprocess.Process] = {}
        self._tasks: dict[str, "asyncio.Task"] = {}
        self._lock = asyncio.Lock()
        self.runs: dict[str, dict] = self._load()

    def _load(self) -> dict[str, dict]:
        if RUNS_JSON.exists():
            try:
                d = json.loads(RUNS_JSON.read_text(encoding="utf-8"))
                # a restart means any previously-"running" run is now finished/failed
                for r in d.values():
                    if r.get("state") in ("running", "starting", "paused"):
                        r["state"] = "interrupted"
                        r.setdefault("finished_at", utcnow())
                return d
            except Exception:
                return {}
        return {}

    def _save(self) -> None:
        tmp = RUNS_JSON.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.runs, indent=1), encoding="utf-8")
        tmp.replace(RUNS_JSON)

    @staticmethod
    def _control_file(label: str) -> Path:
        return CONTROLS / f"{label}.ctl"

    def _control_state(self, label: str) -> str:
        try:
            return self._control_file(label).read_text(encoding="utf-8").strip() or "run"
        except Exception:
            return "run"

    def _refresh(self, r: dict) -> dict:
        """Derive live state from the process + control file + status.json."""
        if r.get("state") in ("running", "starting", "paused"):
            alive = r["label"] in self._procs and self._procs[r["label"]].returncode is None
            ctl = self._control_state(r["label"])
            if not alive:
                r["state"] = "finished" if ctl != "stop" else "stopped"
                r["finished_at"] = utcnow()
            elif ctl == "pause":
                r["state"] = "paused"
            elif ctl == "stop":
                r["state"] = "stopping"
            else:
                r["state"] = "running"
        return r

    def status(self, label: str) -> dict | None:
        r = self.runs.get(label)
        if not r:
            return None
        self._refresh(r)
        self._save()
        out = dict(r)
        out["control"] = self._control_state(label)
        sp = OUT / f"{label}.status.json"
        if sp.exists():
            try:
                out["progress"] = json.loads(sp.read_text(encoding="utf-8"))
            except Exception:
                pass
        return out

    def all(self) -> list[dict]:
        for r in self.runs.values():
            self._refresh(r)
        self._save()
        return sorted(self.runs.values(),
                      key=lambda r: r.get("started_at", ""), reverse=True)

    def start(self, body: dict) -> dict:
        label = str(body.get("label") or "").strip()
        if not LABEL_RE.match(label):
            raise ValueError("label must match [A-Za-z0-9._-], max 64 chars")
        if label in self._procs:
            raise ValueError(f"run '{label}' is already in flight")
        acc_rel = str(body.get("accounts") or "accounts/accounts.jsonl")
        acc = (ROOT / acc_rel) if not os.path.isabs(acc_rel) else Path(acc_rel)
        acc = acc.resolve()
        if not str(acc).startswith(str(ROOT)):
            raise ValueError("accounts path must be inside the project")
        if not acc.exists():
            raise ValueError(f"accounts file not found: {acc}")
        solver = str(body.get("solver") or load_settings().get("solver") or "btrimmed")

        cmd = [sys.executable, str(ROOT / "run.py"),
               "--accounts", str(acc), "--label", label, "--solver", solver]
        if body.get("concurrency"):
            cmd += ["--concurrency", str(int(body["concurrency"]))]
        if body.get("limit"):
            cmd += ["--limit", str(int(body["limit"]))]
        if body.get("no_resume"):
            cmd += ["--no-resume"]
        if body.get("mock_verdict") and solver == "mock":
            cmd += ["--mock-verdict", str(body["mock_verdict"])]
        if body.get("dry_run"):
            cmd += ["--dry-run"]

        def _rel(p: Path) -> str:
            """Path relative to the project root, or absolute when the data dir is
            relocated via ZARYAB_DATA_DIR (tests, deployments)."""
            try:
                return str(p.relative_to(ROOT))
            except ValueError:
                return str(p)

        rec = {
            "label": label, "accounts": str(acc.relative_to(ROOT)), "solver": solver,
            "concurrency": body.get("concurrency"), "limit": body.get("limit"),
            "dry_run": bool(body.get("dry_run")), "no_resume": bool(body.get("no_resume")),
            "mock_verdict": body.get("mock_verdict"),
            "state": "starting", "started_at": utcnow(), "finished_at": None,
            "exit_code": None, "pid": None,
            "control_file": _rel(self._control_file(label)),
            "log_file": _rel(DATA / "runs" / f"{label}.log"),
        }
        (DATA / "runs").mkdir(exist_ok=True)
        self._control_file(label).write_text("run", encoding="utf-8")
        self.runs[label] = rec
        self._save()
        self._spawn(rec)
        return self.status(label)

    def _spawn(self, rec: dict) -> None:
        """Start run.py for this rec, wiring stdout/stderr to the per-run log file.

        Called from an async handler (a running loop is guaranteed), so create_subprocess_exec
        is available. The process handle is tracked so state can be derived and pause/stop
        applied via the control file."""
        (DATA / "runs").mkdir(exist_ok=True)
        logf = (DATA / "runs" / f"{rec['label']}.log").open("w", encoding="utf-8")

        async def _go():
            proc = await asyncio.create_subprocess_exec(
                sys.executable, *_cmd_of(rec),
                stdout=logf, stderr=asyncio.subprocess.STDOUT)
            self._procs[rec["label"]] = proc
            rec["pid"] = proc.pid
            rec["state"] = "running"
            self._save()
            await proc.wait()
            rec["exit_code"] = proc.returncode
            rec["finished_at"] = utcnow()
            # stop -> "stopped", clean exit 0 -> "finished", otherwise "failed"
            ctl = self._control_state(rec["label"])
            rec["state"] = "stopped" if ctl == "stop" else (
                "finished" if proc.returncode == 0 else "failed")
            self._procs.pop(rec["label"], None)
            self._save()
            try:
                logf.close()
            except Exception:
                pass

        task = asyncio.ensure_future(_go())
        # keep a strong reference (avoids GC of a running task) and never
        # swallow an exception: if spawning itself fails, surface it on the rec.
        self._tasks[rec["label"]] = task
        def _done(t: "asyncio.Task") -> None:
            self._tasks.pop(rec["label"], None)
            try:
                exc = t.exception()
            except asyncio.CancelledError:
                exc = None
            if exc is not None:
                rec["state"] = "failed"
                rec["exit_code"] = -1
                rec.setdefault("error", f"{type(exc).__name__}: {exc}")
                self._save()
        task.add_done_callback(_done)

    async def start_async(self, body: dict) -> dict:
        return self.start(body)

    async def control(self, label: str, word: str) -> dict:
        if word not in ("run", "pause", "stop"):
            raise ValueError("word must be run|pause|stop")
        if label not in self.runs:
            raise KeyError(label)
        self._control_file(label).write_text(word, encoding="utf-8")
        r = self.status(label)
        return r

    def log_tail(self, label: str, lines: int = 200) -> str:
        p = DATA / "runs" / f"{label}.log"
        if not p.exists():
            return ""
        try:
            data = p.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return ""
        return "\n".join(data[-max(1, lines):])


# `start()` is called from async handlers; it needs a running loop for _start_proc.
def _cmd_of(rec: dict) -> list[str]:
    cmd = [str(ROOT / "run.py"), "--accounts", rec["accounts"], "--label", rec["label"],
           "--solver", rec["solver"]]
    if rec.get("concurrency"):
        cmd += ["--concurrency", str(rec["concurrency"])]
    if rec.get("limit"):
        cmd += ["--limit", str(rec["limit"])]
    if rec.get("no_resume"):
        cmd += ["--no-resume"]
    if rec.get("mock_verdict") and rec["solver"] == "mock":
        cmd += ["--mock-verdict", str(rec["mock_verdict"])]
    if rec.get("dry_run"):
        cmd += ["--dry-run"]
    return cmd


class ProbeManager:
    """In-process dummy-cred probes (testing/pco_probe.py) with persisted history."""

    def __init__(self) -> None:
        self._active: dict[str, dict] = {}   # one slot per mode
        self._tasks: dict[str, asyncio.Task] = {}

    def history(self, limit: int = 100) -> list[dict]:
        """Probe history, newest first. The file is append-only (a probe writes its start
        entry and its final entry); the LAST line per probe id wins."""
        by_id: dict[str, dict] = {}
        if PROBES_JSONL.exists():
            for line in PROBES_JSONL.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except Exception:
                    continue
                if d.get("id"):
                    by_id[d["id"]] = d
        out = sorted(by_id.values(), key=lambda d: d.get("id", ""))
        return out[-max(1, limit):][::-1]

    def _append(self, d: dict) -> None:
        with PROBES_JSONL.open("a", encoding="utf-8") as f:
            f.write(json.dumps(d, ensure_ascii=False) + "\n")

    async def start(self, mode: str) -> dict:
        if mode not in ("current", "behavioral"):
            raise ValueError("mode must be current|behavioral")
        slot = self._active.get(mode)
        if slot and slot.get("state") == "running":
            raise RuntimeError(f"probe already running for mode '{mode}'")
        rec = {"id": f"{int(time.time() * 1000)}-{mode}", "mode": mode,
               "state": "running", "started_at": utcnow(), "finished_at": None}
        self._active[mode] = rec
        self._append(dict(rec))

        async def _run():
            try:
                from pco_probe import probe  # testing/ is on sys.path
                res = await probe(mode)
                rec.update(res)
                rec["state"] = "done"
            except Exception as e:
                rec["state"] = "error"
                rec["error"] = f"{type(e).__name__}: {str(e)[:200]}"
            rec["finished_at"] = utcnow()
            self._append(dict(rec))
        self._tasks[mode] = asyncio.ensure_future(_run())
        return rec

    def status(self, mode: str) -> dict | None:
        return self._active.get(mode)


class WatchManager:
    """The baseline watcher (testing/baseline_watch.py) as a supervised subprocess."""

    def __init__(self) -> None:
        self.proc: asyncio.subprocess.Process | None = None
        self.meta: dict = {}

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    async def start(self, interval_s: int, max_rounds: int, per_mode: int) -> dict:
        if self.running:
            raise RuntimeError("a baseline watch is already running")
        loop = asyncio.get_running_loop()
        self.proc = await loop.subprocess_exec(
            lambda: open(DATA / "watch.log", "w", encoding="utf-8"),
            sys.executable, str(ROOT / "testing" / "baseline_watch.py"),
            str(interval_s), str(max_rounds), str(per_mode))
        self.meta = {"started_at": utcnow(), "interval_s": interval_s,
                     "max_rounds": max_rounds, "per_mode": per_mode,
                     "exit_code": None, "finished_at": None}
        asyncio.ensure_future(self._wait())
        return self.status()

    async def _wait(self) -> None:
        await self.proc.wait()
        self.meta["exit_code"] = self.proc.returncode
        self.meta["finished_at"] = utcnow()
        self.proc = None

    def status(self) -> dict:
        out = dict(self.meta)
        out["running"] = self.running
        if self.running:
            out["pid"] = self.proc.pid
        log = DATA / "watch.log"
        if log.exists():
            try:
                out["log_tail"] = "\n".join(
                    log.read_text(encoding="utf-8", errors="replace").splitlines()[-30:])
            except Exception:
                pass
        return out


# --- records / output helpers ----------------------------------------------

def latest_records(label: str) -> list[dict]:
    """Latest record per email from the durable progress file (same rule as Checkpoint)."""
    p = OUT / f"{label}.progress.jsonl"
    latest: dict[str, dict] = {}
    if p.exists():
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except Exception:
                continue
            if d.get("email"):
                latest[d["email"]] = d
    return list(latest.values())


def output_files(label: str) -> list[dict]:
    out = []
    for p in sorted(OUT.glob(f"{label}*")):
        st = p.stat()
        out.append({"name": p.name, "size": st.st_size,
                    "mtime": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat()})
    return out


def _browser_fetched() -> bool:
    """True once a camoucat/camoufox browser build is installed under its cache dir."""
    for base in (Path.home() / ".cache" / "camoucat",
                 Path.home() / ".cache" / "camoufox",
                 Path.home() / ".local" / "share" / "camoufox"):
        b = base / "browsers"
        if b.exists() and any(b.rglob("version.json")):
            return True
    return False


# --- app --------------------------------------------------------------------

def build_app() -> web.Application:
    app = web.Application()
    mgr = RunManager()
    probes = ProbeManager()
    watch = WatchManager()
    app["mgr"], app["probes"], app["watch"] = mgr, probes, watch
    app["started"] = time.time()

    async def _cleanup(_app: web.Application) -> None:
        # Cancel any in-flight spawn waiters so the event loop closes cleanly instead of
        # logging "Task was destroyed but it is pending". The run.py subprocesses themselves
        # are reaped by systemd's control-group kill on service stop (or by the test).
        tasks = list(mgr._tasks.values())
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    app.on_cleanup.append(_cleanup)

    async def index(request: web.Request) -> web.Response:
        return web.FileResponse(WEB / "index.html")

    async def static(request: web.Request) -> web.Response:
        name = request.match_info["name"]
        if "/" in name or name.startswith("."):
            raise web.HTTPNotFound()
        p = WEB / name
        return web.FileResponse(p) if p.exists() else web.HTTPNotFound()

    async def health(request: web.Request) -> web.Response:
        import camoufox
        return web.json_response({
            "ok": True, "version": VERSION, "uptime_s": int(time.time() - app["started"]),
            "python": sys.version.split()[0],
            "camoufox_installed": bool(camoufox.__version__),
            "browser_fetched": _browser_fetched(),
            "proxies_configured": bool(load_proxies().get("ca") not in (None, "", "none")),
            "solvers": _available_solvers(),
            "runs_in_flight": sum(1 for r in mgr.all() if r.get("state") in ("running", "starting", "paused")),
        })

    async def get_config(request: web.Request) -> web.Response:
        s = load_settings()
        proxies = load_proxies()
        if proxies.get("ca") and proxies["ca"] != "none":
            proxies = dict(proxies)
            proxies["ca"] = mask_secret(proxies["ca"])
            proxies["ca_is_template"] = "{" in proxies["ca"]
        return web.json_response({"settings": s, "proxies": proxies})

    async def list_accounts(request: web.Request) -> web.Response:
        files = []
        if ACCOUNTS.exists():
            for p in sorted(ACCOUNTS.glob("*.jsonl")):
                n = 0
                emails = []
                for line in p.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        d = json.loads(line)
                    except Exception:
                        continue
                    if d.get("email"):
                        n += 1
                        emails.append(d["email"])
                files.append({"name": p.name, "path": f"accounts/{p.name}",
                              "accounts": n, "emails": emails[:500]})
        return web.json_response({"files": files})

    async def list_runs(request: web.Request) -> web.Response:
        return web.json_response({"runs": mgr.all()})

    async def start_run(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            raise web.HTTPBadRequest(text="body must be JSON")
        try:
            rec = await mgr.start_async(body)
        except ValueError as e:
            raise web.HTTPBadRequest(text=str(e))
        code = 202 if rec.get("dry_run") is not True else 202
        return web.json_response(rec, status=code)

    async def run_status(request: web.Request) -> web.Response:
        r = mgr.status(request.match_info["label"])
        return web.json_response(r) if r else web.HTTPNotFound()

    async def run_control(request: web.Request) -> web.Response:
        label = request.match_info["label"]
        word = request.match_info["word"]
        try:
            r = await mgr.control(label, word)
        except KeyError:
            raise web.HTTPNotFound()
        except ValueError as e:
            raise web.HTTPBadRequest(text=str(e))
        return web.json_response(r)

    async def run_records(request: web.Request) -> web.Response:
        label = request.match_info["label"]
        try:
            limit = int(request.query.get("limit", "500"))
        except ValueError:
            limit = 500
        recs = latest_records(label)
        recs = recs[-limit:][::-1]  # newest (last written) first
        ok = sum(1 for r in recs if r.get("ok"))
        return web.json_response({"total": len(recs), "ok": ok, "records": recs})

    async def run_files(request: web.Request) -> web.Response:
        return web.json_response({"files": output_files(request.match_info["label"])})

    async def run_log(request: web.Request) -> web.Response:
        label = request.match_info["label"]
        try:
            lines = int(request.query.get("lines", "200"))
        except ValueError:
            lines = 200
        return web.Response(text=mgr.log_tail(label, lines), content_type="text/plain")

    async def run_download(request: web.Request) -> web.Response:
        label = request.match_info["label"]
        name = unquote(request.match_info["name"])
        if "/" in name or name.startswith("."):
            raise web.HTTPNotFound()
        p = OUT / name
        if not p.exists() or label not in p.name:
            raise web.HTTPNotFound()
        return web.FileResponse(p)

    async def start_probe(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            body = {}
        mode = body.get("mode", "current")
        try:
            rec = await probes.start(mode)
        except ValueError as e:
            raise web.HTTPBadRequest(text=str(e))
        except RuntimeError as e:
            raise web.HTTPConflict(text=str(e))
        return web.json_response(rec, status=202)

    async def list_probes(request: web.Request) -> web.Response:
        try:
            limit = int(request.query.get("limit", "100"))
        except ValueError:
            limit = 100
        return web.json_response({"probes": probes.history(limit)})

    async def start_watch(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:
            body = {}
        try:
            st = await watch.start(int(body.get("interval_s", 1500)),
                                   int(body.get("max_rounds", 20)),
                                   int(body.get("per_mode", 2)))
        except ValueError as e:
            raise web.HTTPBadRequest(text=str(e))
        except RuntimeError as e:
            raise web.HTTPConflict(text=str(e))
        return web.json_response(st, status=202)

    async def watch_status(request: web.Request) -> web.Response:
        return web.json_response(watch.status())

    app.router.add_get("/", index)
    app.router.add_get("/{name:[A-Za-z0-9._-]+}", static)
    app.router.add_get("/api/health", health)
    app.router.add_get("/api/config", get_config)
    app.router.add_get("/api/accounts", list_accounts)
    app.router.add_get("/api/runs", list_runs)
    app.router.add_post("/api/runs", start_run)
    app.router.add_get("/api/runs/{label}", run_status)
    app.router.add_post("/api/runs/{label}/{word}", run_control)
    app.router.add_get("/api/runs/{label}/records", run_records)
    app.router.add_get("/api/runs/{label}/files", run_files)
    app.router.add_get("/api/runs/{label}/log", run_log)
    app.router.add_get("/api/runs/{label}/download/{name}", run_download)
    app.router.add_post("/api/probes", start_probe)
    app.router.add_get("/api/probes", list_probes)
    app.router.add_post("/api/watch", start_watch)
    app.router.add_get("/api/watch", watch_status)
    return app


def _available_solvers() -> list[str]:
    try:
        from core.solver import available
        return available()
    except Exception:
        return []


def main() -> None:
    s = load_settings()
    srv = s.get("server", {}) or {}
    host = os.environ.get("ZARYAB_HOST", srv.get("host", "127.0.0.1"))
    port = int(os.environ.get("ZARYAB_PORT", srv.get("port", 8300)))
    app = build_app()
    try:
        data_rel = str(DATA.relative_to(ROOT))
    except ValueError:
        data_rel = str(DATA)
    print(f"Zaryab operator service v{VERSION} on http://{host}:{port} "
          f"(data: {data_rel})", flush=True)
    web.run_app(app, host=host, port=port, print=None)


if __name__ == "__main__":
    main()
