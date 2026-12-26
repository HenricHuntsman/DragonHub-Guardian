#!/usr/bin/env python3
"""DragonHub System Guardian Alpha004: independent, observation-only black box."""
import argparse
import collections
import datetime
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

VERSION = "Alpha004"
STATE = Path("/var/lib/dragonhub-guardian")
GPU = "0000:06:00.0"
BDF = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$", re.I)
ADDRESS = re.compile(r"(?<![0-9a-f])([0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2})(?:\.[0-7])?", re.I)
XID = re.compile(r"\bNVRM\s*:.*?\bXid\s*\([^)]*\)\s*:\s*(\d+)\b", re.I)
LOST = re.compile(r"\bNVRM\s*:.*(?:GPU.*(?:fallen off|lost from) the bus|NV_ERR_GPU_IS_LOST)", re.I)
AER = re.compile(r"PCIe Bus Error|\bAER:.*(?:error|fatal|correctable|uncorrectable)|\bDPC:.*(?:containment|trigger)", re.I)
CLOCK_TIMEOUT = re.compile(r"clocksource:.*watchdog.*(?:read timed out|timeout)", re.I)
CLOCK_UNSTABLE = re.compile(r"clocksource:.*(?:marking clocksource.*unstable|timekeeping watchdog.*skew)", re.I)
LOCKUP = re.compile(r"watchdog:.*(?:soft|hard) lockup|BUG: soft lockup|(?:NMI watchdog|watchdog).*hard LOCKUP",re.I)
RCU_STALL = re.compile(r"rcu:.*(?:detected.*stall|self-detected stall|stall on)", re.I)
PANIC = re.compile(r"Kernel panic - not syncing|kernel BUG at|BUG: unable to handle|Oops: ",re.I)
MCE_ERROR = re.compile(r"(?:mce:|\[Hardware Error\]).*(?:machine check|hardware error|uncorrected|CPU.*Bank|fatal|processor context corrupt)|\[Hardware Error\]:",re.I)
OOM = re.compile(r"Out of memory: Killed process|oom-kill:|Memory cgroup out of memory",re.I)
RELATED = re.compile(r"\bNVRM:|\bAER:|\bDPC:|PCIe Bus Error|clocksource:|watchdog|hardware error|\bMCE:|nvidia.*timeout|GPU.*fallen off|kernel panic|Oops:|oom-kill|Out of memory|rcu.*stall", re.I)
MAX_TEXT = 32 * 1024
SEGMENT_BYTES = 1024 * 1024
SEGMENTS = 8
SAMPLES = 120
PCIE_INTERVAL = 1.0
PCIE_SAMPLES = 600
INCIDENTS = 64
GROUP_SECONDS = 120
MIN_FREE = 256 * 1024 * 1024
STREAMS = ("host", "gpu", "sensors", "pcie", "workload")
INCIDENT_LOCK = threading.Lock()

def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")

def boot_id():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()

def stamp():
    return {"time": now(), "monotonic_ns": time.monotonic_ns(), "boot_id": boot_id()}

def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def mkdir(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)

def write_json(path, value):
    mkdir(path.parent)
    fd, tmp = tempfile.mkstemp(prefix=".pending-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(value, f, ensure_ascii=True, separators=(",", ":"))
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        syncdir(path.parent)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def read_json(path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}

def append_json(path, value):
    mkdir(path.parent)
    created = not path.exists()
    with path.open("ab") as f:
        f.write((json.dumps(value, ensure_ascii=True, separators=(",", ":")) + "\n").encode())
        f.flush()
        os.fsync(f.fileno())
    if created:
        syncdir(path.parent)

def read_lines(path):
    try:
        with path.open("rb") as f:
            for line in f:
                try:
                    yield json.loads(line)
                except (ValueError, UnicodeError):
                    continue
    except OSError:
        return

def free(state):
    return shutil.disk_usage(state).free >= MIN_FREE

def classify(message, gpu=GPU, ports=()):
    """No GPU polling or state changes. Addressless messages are labelled unscoped."""
    addresses = {m.lower() for m in ADDRESS.findall(message)}
    target = gpu.lower().rsplit(".", 1)[0]
    xid = XID.search(message)
    if xid:
        code = int(xid.group(1))
        scope = "target" if target in addresses else ("other" if addresses else "unscoped")
        return {"kind": f"xid{code}", "scope": scope, "trigger": code in (79, 154) and scope != "other"}
    if LOST.search(message):
        scope = "target" if target in addresses else ("other" if addresses else "unscoped")
        return {"kind": "gpu-lost", "scope": scope, "trigger": scope != "other"}
    if CLOCK_TIMEOUT.search(message):
        return {"kind":"clocksource-timeout","scope":"system","trigger":False}
    if CLOCK_UNSTABLE.search(message):
        return {"kind":"clocksource-unstable","scope":"system","trigger":True}
    for kind, pattern in (("cpu-lockup",LOCKUP),("rcu-stall",RCU_STALL),
                          ("kernel-fault",PANIC),("hardware-error",MCE_ERROR),("oom",OOM)):
        if pattern.search(message):
            return {"kind":kind,"scope":"system","trigger":True}
    if AER.search(message):
        related = {target, *(p.lower().rsplit(".", 1)[0] for p in ports)}
        scope = "target-path" if addresses & related else "unscoped-pcie"
        return {"kind": "pcie-warning", "scope": scope, "trigger": scope == "target-path"}
    return None

def journal_record(line):
    data = json.loads(line)
    msg = data.get("MESSAGE", "")
    if isinstance(msg, list):
        msg = bytes(msg).decode("utf-8", "replace")
    return {"recorded_at": now(), "message": str(msg)[:MAX_TEXT],
            "message_truncated": len(str(msg)) > MAX_TEXT,
            "journal_boot_id": str(data.get("_BOOT_ID", "")).replace("-", ""),
            "journal_realtime_us": data.get("__REALTIME_TIMESTAMP"),
            "journal_monotonic_us": data.get("__MONOTONIC_TIMESTAMP"),
            "cursor": data.get("__CURSOR")}

class Ring:
    """Durable bounded journal segments. All kernel messages, not just errors."""
    def __init__(self, folder):
        self.folder = folder
        mkdir(folder)

    def files(self):
        return sorted(self.folder.glob("*.jsonl"))

    def append(self, value):
        files = self.files()
        path = files[-1] if files else self.folder / "00000000000000000000.jsonl"
        if path.exists() and path.stat().st_size >= SEGMENT_BYTES:
            path = self.folder / f"{int(path.stem)+1:020}.jsonl"
        append_json(path, value)
        for old in self.files()[:-SEGMENTS]:
            old.unlink()
        syncdir(self.folder)

    def last_cursor(self):
        for path in reversed(self.files()):
            last = None
            for record in read_lines(path):
                if record.get("cursor"):
                    last = record["cursor"]
            if last:
                return last
        return None

class Runner:
    """Adapted from PCIe companion Alpha001. Never wait indefinitely on a wedged child."""
    def __init__(self):
        self.stuck = None

    def run(self, argv, timeout=3):
        result = {"command": argv, "started": now()}
        if self.stuck is not None:
            if self.stuck.poll() is None:
                return dict(result, state="previous-probe-still-blocked")
            self.stuck = None
        try:
            with tempfile.TemporaryFile() as out:
                p = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT,
                                     env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0"})
                try:
                    p.wait(timeout=timeout)
                    result.update(state="ok" if p.returncode == 0 else "error", rc=p.returncode)
                except subprocess.TimeoutExpired:
                    try:
                        p.kill()
                    except ProcessLookupError:
                        pass
                    try:
                        p.wait(timeout=.1)
                    except subprocess.TimeoutExpired:
                        self.stuck = p
                    result.update(state="timeout")
                out.seek(0)
                raw = out.read(MAX_TEXT + 1)
                result.update(output=raw[:MAX_TEXT].decode("utf-8", "replace"), truncated=len(raw)>MAX_TEXT)
        except OSError as exc:
            result.update(state="unavailable", error=str(exc))
        return result

def safe_read(path):
    try:
        with open(path) as f:
            return f.read(8192).strip()
    except OSError as exc:
        return {"unavailable": str(exc)}

def pci_paths(gpu, sysroot=Path("/sys/bus/pci/devices")):
    device = sysroot / gpu
    # Resolve the actual topology; do not assume a root port from yesterday.
    if not device.exists():
        return []
    return [part for part in device.resolve().parts if BDF.fullmatch(part)]

def pci_probe(gpu, state, sysroot=Path("/sys/bus/pci/devices")):
    path = pci_paths(gpu, sysroot)
    if path:
        ports = [p for p in path if p != gpu]
        old = read_json(state / "topology.json")
        if old.get("boot_id") != boot_id() or old.get("gpu") != gpu or old.get("ports") != ports:
            write_json(state / "topology.json", {**stamp(), "gpu":gpu, "ports":ports})
    previous = read_json(state / "topology.json")
    ports = previous.get("ports", []) if previous.get("boot_id") == boot_id() and previous.get("gpu") == gpu else []
    attrs = ("vendor","device","current_link_speed","current_link_width","max_link_speed",
             "max_link_width","aer_dev_correctable","aer_dev_nonfatal","aer_dev_fatal",
             "aer_rootport_total_err_cor","aer_rootport_total_err_nonfatal","aer_rootport_total_err_fatal",
             "power/runtime_status")
    return {"endpoint_present": bool(path), "devices": {
        bdf: {a:safe_read(sysroot/bdf/a) for a in attrs} for bdf in [gpu,*ports]}}

def counter_values(data):
    """Numeric AER values only; missing/failed reads never become zero."""
    values = {}
    for addr, attrs in data.get("devices", {}).items():
        if not isinstance(attrs, dict):
            continue
        for field, raw in attrs.items():
            if not field.startswith("aer_") or not isinstance(raw, str):
                continue
            for line in raw.splitlines():
                line = line.strip()
                if line.isdecimal():
                    values[f"{addr}/{field}"] = int(line)
                elif (m := re.fullmatch(r"(.*?)\s+(\d+)", line)):
                    values[f"{addr}/{field}/{m[1]}"] = int(m[2])
    return values

def pcie_changes(previous, current):
    """Compare adjacent successful samples; link changes are observations, not faults."""
    if not previous or "error" in previous or "error" in current:
        return []
    events = []
    a, b = previous.get("endpoint_present"), current.get("endpoint_present")
    if isinstance(a, bool) and isinstance(b, bool) and a != b:
        events.append({"kind":"endpoint-sysfs-returned" if b else "endpoint-sysfs-disappeared",
                       "before":a,"after":b})
    for addr, attrs in current.get("devices", {}).items():
        old = previous.get("devices", {}).get(addr, {})
        for field in ("current_link_speed","current_link_width","power/runtime_status"):
            x,y = old.get(field),attrs.get(field)
            if x != y and isinstance(x,str) and isinstance(y,str) and x and y:
                events.append({"kind":"link-observation","device":addr,"field":field,
                               "before":x,"after":y})
    before,after=counter_values(previous),counter_values(current)
    for key in sorted(before.keys() & after.keys()):
        if before[key] != after[key]:
            events.append({"kind":"aer-increase" if after[key]>before[key] else "aer-decrease-or-reset",
                           "counter":key,"before":before[key],"after":after[key]})
    if before.keys() != after.keys():
        events.append({"kind":"aer-coverage-change","available":sorted(after.keys()-before.keys()),
                       "unavailable":sorted(before.keys()-after.keys())})
    return events

# Allowlisted process names only; never read command lines, environments or user data.
WORKLOAD_NAMES = {
    "compiler": {"cc1","cc1plus","clang","clang++","gcc","g++","rustc","cargo","ninja","make","cmake","ld","ld.lld","as","meson"},
    "cuda-build": {"nvcc","cicc","ptxas","fatbinary","nvlink"},
    "gpu-tool-possible": {"ollama","ollama_llama_se","llama-server","vllm","triton"},
    "python-general": {"python","python3","python3.11","python3.12","python3.13","python3.14","python3.15"},
    "vm": {"qemu-system-x86","qemu-system-aarch","virtqemud","libvirtd","guestfish","guestmount","supermin"},
    "browser": {"firefox","chrome","chromium","Web Content","Isolated Web Co"},
    "desktop-indexer": {"localsearch-3","localsearch-ext","tracker-extract"},
    "system-health-script": {"system-health-s"},
}
def workload_probe(proc=Path("/proc")):
    counts={name:0 for name in WORKLOAD_NAMES}
    scanned=0; unreadable=0; capped=False
    try:
        for path in proc.iterdir():
            if not path.name.isdecimal(): continue
            if scanned+unreadable>=4096:
                capped=True; break
            try:
                with (path/"comm").open() as f: comm=f.read(128).strip()
            except OSError:
                unreadable+=1; continue
            scanned+=1
            for category,names in WORKLOAD_NAMES.items():
                if comm in names: counts[category]+=1; break
        return {"state":"recorded","counts":counts,"processes_scanned":scanned,"unreadable":unreadable,"capped":capped,
                "note":"Process presence only; no command lines, GPU execution or workload causation inferred."}
    except OSError as exc:
        return {"state":"unavailable","error":str(exc)}
def host_probe():
    stat=safe_read("/proc/stat")
    return {"kernel":os.uname().release,"load":safe_read("/proc/loadavg"),
            "memory":safe_read("/proc/meminfo"),"uptime":safe_read("/proc/uptime"),
            "cpu_ticks":stat.splitlines()[0] if isinstance(stat,str) and stat else None,
            "clocksource":safe_read("/sys/devices/system/clocksource/clocksource0/current_clocksource"),
            "nvidia_module":safe_read("/sys/module/nvidia/version"),"taint":safe_read("/proc/sys/kernel/tainted"),
            "pressure":{k:safe_read("/proc/pressure/"+k) for k in ("cpu","io","memory")}}

def gpu_command(gpu):
    return ["nvidia-smi", "-i", gpu,
            "--query-gpu=pstate,temperature.gpu,fan.speed,power.draw,power.limit,utilization.gpu,memory.used,pcie.link.gen.current,pcie.link.width.current",
            "--format=csv"]

def sample_dir(state, bid, stream):
    return state / "samples" / bid / stream

def save_sample(state, bid, stream, record):
    folder = sample_dir(state, bid, stream)
    mkdir(folder)
    write_json(folder / f"{time.time_ns():020}.json", record)
    for old in sorted(folder.glob("*.json"))[:-(PCIE_SAMPLES if stream=="pcie" else SAMPLES)]:
        old.unlink()
    syncdir(folder)

def sampler(state, gpu, interval, stop):
    bid = boot_id()
    gpu_runner, sensor_runner = Runner(), Runner()
    funcs = {"host":host_probe, "workload":workload_probe, "gpu":lambda:gpu_runner.run(gpu_command(gpu)),
             "sensors":lambda:sensor_runner.run(["sensors","-j"]),
             "pcie":lambda:pci_probe(gpu, state)}
    def loop(name, fn):
        period = PCIE_INTERVAL if name=="pcie" else interval
        previous = None
        transitions = Ring(state/"pcie-transitions"/bid) if name=="pcie" else None
        while not stop.is_set():
            started = time.monotonic()
            try:
                if free(state):
                    begun = stamp()
                    try:
                        data = fn()
                    except Exception as exc:
                        data = {"error":str(exc)}
                    record = {**begun,"finished":now(),"finished_monotonic_ns":time.monotonic_ns(),
                              "stream":name,"data":data,"target_interval_seconds":period,"version":VERSION}
                    if name=="pcie":
                        changes = pcie_changes(previous, data)
                        record["changes"] = changes
                        previous = data
                    save_sample(state, bid, name, record)
                    if name=="pcie" and changes:
                        transitions.append({**begun,"finished_monotonic_ns":record["finished_monotonic_ns"],
                                            "changes":changes})
                else:
                    print("Low disk space; sampler paused", file=sys.stderr, flush=True)
            except Exception as exc:
                print(f"{name} sample failed: {exc}", file=sys.stderr, flush=True)
            stop.wait(max(.25, period-(time.monotonic()-started)))
    threads = [threading.Thread(target=loop,args=(n,f),daemon=True) for n,f in funcs.items()]
    for thread in threads:
        thread.start()
    print(f"{VERSION} sampler started; GPU, PCIe, CPU, workload and sensors are independent",flush=True)
    while not stop.wait(1):
        if any(not thread.is_alive() for thread in threads):
            raise RuntimeError("sampling thread exited unexpectedly")

def capture_history(state, bid, folder):
    """Immutable samples are hardlinked; current active journal is copied, never linked."""
    dst = folder / "pre-event-samples"
    copied = {}
    for stream in STREAMS:
        out = dst / stream
        mkdir(out)
        count = 0
        for path in sorted(sample_dir(state,bid,stream).glob("*.json")):
            try:
                os.link(path, out/path.name)
                count += 1
            except FileNotFoundError:
                continue  # sampler rotated between list and link
        syncdir(out)
        copied[stream] = count
    syncdir(dst)
    return copied

class Recorder:
    def __init__(self, state, gpu, bid):
        self.state, self.gpu, self.bid = state, gpu, bid
        self.ring = Ring(state/"kernel"/bid)
        self.active = None
        self.active_at = 0
        self.seen = set()
        self.incidents = state / "incidents"
        mkdir(self.incidents)
        for path in self.incidents.glob("*/trigger.json"):
            trigger = read_json(path)
            if trigger.get("cursor"):
                self.seen.add(trigger["cursor"])
        self.last_warning = 0

    def topology(self):
        value = read_json(self.state/"topology.json")
        return value.get("ports", []) if value.get("boot_id") == self.bid else []

    def incident(self, event, kind, historical=False):
        with INCIDENT_LOCK:
            if len(list(self.incidents.iterdir())) >= INCIDENTS or not free(self.state):
                if time.monotonic() - self.last_warning >= 30 or not self.last_warning:
                    print("Incident cap or low disk: existing evidence preserved; no new incident folder",file=sys.stderr,flush=True)
                    self.last_warning = time.monotonic()
                return None
            folder = self.incidents / f"{time.time_ns():020}-{kind['kind']}"
            mkdir(folder)
            syncdir(self.incidents)
        write_json(folder/"trigger.json", {**event, **kind, "boot_id":self.bid,
                        "version":VERSION,"recovered_from_previous_boot":historical})
        cursor = event.get("cursor")
        if cursor:
            self.seen.add(cursor)
        # Synchronous disk-only capture: no GPU commands on the journal path.
        try:
            counts = capture_history(self.state,self.bid,folder)
            out = folder/"kernel-context"
            mkdir(out)
            for path in self.ring.files():
                with path.open("rb") as src, (out/path.name).open("wb") as dest:
                    shutil.copyfileobj(src,dest)
                    dest.flush()
                    os.fsync(dest.fileno())
            syncdir(out)
            write_json(folder/"capture-status.json", {"complete":True,"sample_counts":counts})
        except OSError as exc:
            write_json(folder/"capture-status.json",{"complete":False,"error":str(exc)})
        print(f"{VERSION} {kind['kind']} {kind['scope']}: {folder}",flush=True)
        return folder

    def handle(self, event):
        if not free(self.state):
            if time.monotonic()-self.last_warning >= 30 or not self.last_warning:
                print("Low disk space: kernel ring paused",file=sys.stderr,flush=True)
                self.last_warning=time.monotonic()
            return
        kind = classify(event["message"],self.gpu,self.topology())
        if kind:
            event["classification"] = kind
        # Save first, before taking any other action.
        self.ring.append(event)
        if self.active and time.monotonic()-self.active_at <= GROUP_SECONDS:
            # Bound a cascading failure's follow-up stream to 2 MiB.
            path=self.active/"follow-up.jsonl"
            if RELATED.search(event["message"]) and (not path.exists() or path.stat().st_size < 2*1024*1024):
                append_json(path,event)
        else:
            self.active=None
        if not kind or not kind["trigger"] or event.get("cursor") in self.seen:
            return
        # Promote a warning or watchdog to independent Xid79 incident.
        if self.active:
            first=read_json(self.active/"trigger.json")
            critical = kind["kind"] in ("xid79","gpu-lost","cpu-lockup","rcu-stall","kernel-fault","hardware-error","oom")
            already_critical=first.get("kind")==kind["kind"] or {first.get("kind"),kind["kind"]} <= {"xid79","gpu-lost"}
            if not (critical and not already_critical):
                return
        folder=self.incident(event,kind)
        if folder:
            self.active,self.active_at=folder,time.monotonic()

def journal_args(resume=None):
    args=["journalctl","-k","-b","-f","--no-pager","-o","json"]
    return args + (["--after-cursor="+resume,"-n","all"] if resume else ["-n","500"])

def recover_previous(state,gpu):
    """Best effort; capture last boot's tail if a qualifying incident was missed."""
    try:
        raw,coverage=journal_tail(True,3000)
        if coverage.get("status")!="ok": return
        entries=[]
        for line in raw:
            try:
                entries.append(journal_record(json.dumps(line)))
            except (ValueError,TypeError):
                continue
        if not entries:
            return
        old=entries[-1]["journal_boot_id"]
        if not re.fullmatch(r"[0-9a-f]{32}",old):
            return
        # Fedora boot_id in /proc uses hyphens, journal uses none.
        bid=str(__import__("uuid").UUID(old))
        recorded=[read_json(p) for p in (state/"incidents").glob("*/trigger.json")]
        if any(x.get("boot_id")==bid and x.get("kind") in ("xid79","gpu-lost") for x in recorded):
            return
        matches=[(e,classify(e["message"],gpu)) for e in entries]
        critical=[(e,k) for e,k in matches if k and k["trigger"] and k["kind"] in ("xid79","gpu-lost")]
        if not critical:
            return
        rec=Recorder(state,gpu,bid)
        event,kind=critical[0]
        if event.get("cursor") in rec.seen:
            return
        folder=rec.incident(event,kind,historical=True)
        if folder:
            # One bounded durable write, retaining the newest records.
            parts = collections.deque()
            size = 0
            for e in entries:
                part = (json.dumps(e,ensure_ascii=True,separators=(",",":"))+"\n").encode()
                parts.append(part)
                size += len(part)
                while size>8*1024*1024:
                    size -= len(parts.popleft())
            with (folder/"previous-boot-tail.jsonl").open("wb") as dest:
                dest.writelines(parts)
                dest.flush()
                os.fsync(dest.fileno())
            syncdir(folder)
    except (OSError,ValueError,subprocess.TimeoutExpired) as exc:
        print(f"Previous boot recovery unavailable: {exc}",file=sys.stderr,flush=True)

# Boot boundaries are observed, never treated as an exact crash timestamp.
BOOT_ID = re.compile(r"[0-9a-f]{32}\Z",re.I)
SHUTDOWN = re.compile(r"^(?:Reached target (?:(?:reboot|poweroff|halt|shutdown)\.target(?: - [^\n]+)?|(?:System Reboot|System Power Off|System Halt|Reboot|Power-Off))(?:\.|$)|Shutting down\.|Rebooting\.|Powering off\.|System is rebooting\.?$|System is powering down\.?$)",re.I)
BOOT_REPORT_LIMIT = 100

def normalized_boot(value):
    raw=str(value or "").replace("-","").lower()
    if not BOOT_ID.fullmatch(raw): return None
    return str(__import__("uuid").UUID(raw))

def journal_tail(kernel=False, n=300):
    """Bound bytes read into Python; journal output is temporary and never exported wholesale."""
    argv=["journalctl","-b","-1","-n",str(n),"--no-pager","-o","json",
          "--output-fields=MESSAGE,_BOOT_ID,_PID,_COMM,_TRANSPORT,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER"]
    if kernel: argv.insert(1,"-k")
    try:
        with tempfile.TemporaryFile() as f:
            r=subprocess.run(argv,stdout=f,stderr=subprocess.DEVNULL,timeout=10,check=False)
            size=f.tell()
            if r.returncode: return [],{"status":"unavailable","rc":r.returncode}
            cap=2*1024*1024
            f.seek(max(0,size-cap))
            if size>cap: f.readline()
            out=[]
            for line in f:
                try:
                    d=json.loads(line)
                    if isinstance(d,dict): out.append(d)
                except (ValueError,UnicodeError): pass
            return out,{"status":"ok" if out else "empty","records":len(out),"byte_truncated":size>cap,"requested_tail_records":n}
    except (OSError,subprocess.TimeoutExpired) as exc:
        return [],{"status":"unavailable","detail":type(exc).__name__}

def event_time(d):
    try: return int(d["__MONOTONIC_TIMESTAMP"])
    except (ValueError,TypeError,KeyError): return None

def journal_text(d):
    msg=d.get("MESSAGE","")
    if isinstance(msg,list):
        try: return bytes(msg).decode("utf-8","replace")
        except (ValueError,TypeError): return ""
    return str(msg)

def journal_kind(d,gpu,ports=()):
    msg=journal_text(d)
    if d.get("_TRANSPORT")=="kernel":
        k=classify(msg,gpu,ports)
        if k: return k["kind"],k["scope"]
    if str(d.get("_PID"))=="1" and d.get("_COMM") in ("systemd","systemd-shutdow") and SHUTDOWN.search(msg):
        return "system-shutdown-marker","system"
    # Non-kernel messages are summarized as fixed labels; no user text or secrets exported.
    if d.get("SYSLOG_IDENTIFIER") in ("CROND","crond") and "/usr/local/sbin/system-health-scan.sh" in msg:
        if " CMDEND " in msg or "CMDEND (" in msg: return "health-scan-command-end","application"
        if " CMD " in msg or "CMD (" in msg: return "health-scan-command-start","application"
    if d.get("SYSLOG_IDENTIFIER")=="virtqemud" and ("Permission denied" in msg and "QEMU" in msg):
        return "vm-permission-error","application"
    if d.get("SYSLOG_IDENTIFIER") in ("localsearch-3","localsearch-extractor-3") and "unknown image type" in msg:
        return "file-indexer-image-error","application"
    return None

def last_samples(state,bid):
    result={}
    for stream in STREAMS:
        paths=sorted(sample_dir(state,bid,stream).glob("*.json"))[-8:]
        for p in reversed(paths):
            r=read_json(p)
            if normalized_boot(r.get("boot_id"))==bid and isinstance(r.get("finished_monotonic_ns"),int):
                result[stream]=r; break
    return result

def build_boot_report(state,current,general,kernel,coverage,gpu=GPU,previous_watcher=None):
    bids={normalized_boot(x.get("_BOOT_ID")) for x in general+kernel}
    bids.discard(None)
    if len(bids)>1: return None
    if bids:
        previous=bids.pop()
        source="previous-boot-journal"
    else:
        previous=normalized_boot(previous_watcher)
        source="last-observed-watcher-not-necessarily-adjacent"
        if previous is None: return None
    if previous==normalized_boot(current): return None
    old_samples=last_samples(state,previous)
    # Discover ports from old samples, not today's topology.
    devices=old_samples.get("pcie",{}).get("data",{}).get("devices",{})
    ports=[x for x in devices if x!=gpu and BDF.fullmatch(x)]
    events=[]; seen=set(); times=[]; last_realtime=None
    for d in general+kernel:
        if normalized_boot(d.get("_BOOT_ID"))!=previous: continue
        t=event_time(d)
        if t is not None: times.append(t)
        k=journal_kind(d,gpu,ports)
        if not k: continue
        kind,scope=k
        key=d.get("__CURSOR") or (t,kind,scope,journal_text(d) if d.get("_TRANSPORT")=="kernel" else "")
        if key in seen: continue
        seen.add(key)
        events.append({"kind":kind,"scope":scope,"monotonic_us":t,
                       "realtime_us":d.get("__REALTIME_TIMESTAMP"),
                       "message":journal_text(d)[:500] if d.get("_TRANSPORT")=="kernel" else None})
    events.sort(key=lambda x:(x["monotonic_us"] is None,x["monotonic_us"] or 0))
    last_journal=max(times,default=None)
    if last_journal is not None:
        last_realtime=next((d.get("__REALTIME_TIMESTAMP") for d in general+kernel if event_time(d)==last_journal and normalized_boot(d.get("_BOOT_ID"))==previous),None)
    last_sample=max((r["finished_monotonic_ns"]//1000 for r in old_samples.values()),default=None)
    last_evidence=max([x for x in (last_journal,last_sample) if x is not None],default=None)
    transitions=[]
    for path in sorted((state/"pcie-transitions"/previous).glob("*.jsonl")):
        for r in read_lines(path):
            if normalized_boot(r.get("boot_id"))!=previous: continue
            t=r.get("finished_monotonic_ns")
            if isinstance(t,int) and last_evidence is not None and 0<=last_evidence-t//1000<=120_000_000:
                transitions.append({"monotonic_us":t//1000,"changes":r.get("changes",[])[:50]})
    return {"format":"guardian-boot-boundary-v1","previous_boot_id":previous,"next_boot_id":current,"previous_boot_source":source,
            "recorded_at":now(),"coverage":coverage,"last_journal_monotonic_us":last_journal,
            "last_journal_realtime_us":last_realtime,"last_completed_sample_monotonic_us":last_sample,
            "last_recorded_evidence_monotonic_us":last_evidence,
            "shutdown_marker_observed":any(x["kind"]=="system-shutdown-marker" for x in events),
            "events":events[-100:],"events_truncated":len(events)>100,
            "recent_pcie_transitions":transitions[-40:],"last_samples":old_samples,
            "previous_host_kernel":old_samples.get("host",{}).get("data",{}).get("kernel"),
            "next_host_kernel":os.uname().release,
            "limitations":["Last recorded evidence is not the crash time.",
                           "A missing shutdown marker cannot distinguish freeze, hard reset, power loss or incomplete journal.",
                           "Even a shutdown marker does not prove shutdown completed.",
                           "Previous journal tails are bounded and may omit relevant events; absent errors are not proof of health."]}

def capture_boot_report(state,gpu,current,previous_watcher=None):
    if not free(state): return
    general,gcov=journal_tail(False)
    kernel,kcov=journal_tail(True)
    report=build_boot_report(state,current,general,kernel,{"system_tail":gcov,"kernel_tail":kcov},gpu,previous_watcher)
    if report is None:
        print("Alpha004 previous boot boundary unavailable or ambiguous",flush=True)
        return
    root=state/"boot-reports"; mkdir(root)
    path=root/(report["previous_boot_id"]+".json")
    # A service restart in the same boot must not overwrite original boundary evidence.
    if path.exists(): return
    if len(list(root.glob("*.json")))>=BOOT_REPORT_LIMIT:
        print("Alpha004 boot-report cap reached; preserve existing reports",flush=True); return
    write_json(path,report)
    print("Alpha004 previous boot report:",path,"shutdown marker observed:",report["shutdown_marker_observed"],flush=True)


def prune_boots(state,bid):
    # Keep current + 3 most recently modified older boots. Incidents own their links/copies.
    for dirname in ("samples","kernel","pcie-transitions"):
        root=state/dirname
        if not root.exists():
            continue
        old=[p for p in root.iterdir() if p.is_dir() and p.name!=bid and re.fullmatch(r"[0-9a-f-]{36}",p.name)]
        for path in sorted(old,key=lambda p:p.stat().st_mtime,reverse=True)[3:]:
            shutil.rmtree(path)

def watch(state,gpu,stop):
    bid=boot_id()
    previous_watcher=read_json(state/"watcher.json").get("boot_id")
    recorder=Recorder(state,gpu,bid)
    resume=recorder.ring.last_cursor()
    # Spawn journal reader first; hardware is never accessed by this service.
    p=subprocess.Popen(journal_args(resume),stdout=subprocess.PIPE,text=True,errors="replace")
    lost_resume=bool(resume)
    def recover():
        try:
            capture_boot_report(state,gpu,bid,previous_watcher)
        except Exception as exc:
            print(f"Boot report unavailable: {exc}",file=sys.stderr,flush=True)
        try:
            recover_previous(state,gpu)
            prune_boots(state,bid)
        except Exception as exc:
            print(f"Historical recovery/pruning failed: {exc}",file=sys.stderr,flush=True)
    threading.Thread(target=recover,daemon=True).start()
    try:
        write_json(state/"watcher.json",{**stamp(),"version":VERSION,"gpu":gpu,"status":"following"})
        print(f"{VERSION} kernel watcher started; no NVIDIA dependency",flush=True)
        for line in p.stdout:
            if stop.is_set():
                return
            try:
                event=journal_record(line)
            except (ValueError,TypeError):
                continue
            recorder.handle(event)
            lost_resume=False
    finally:
        if p.poll() is None:
            p.terminate()
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()
    if stop.is_set():
        return
    if lost_resume:
        # Stale/invalid cursor: follow a bounded backlog instead, preserving the ring.
        print("Journal cursor could not be resumed; retrying bounded backlog",file=sys.stderr,flush=True)
        p=subprocess.Popen(journal_args(),stdout=subprocess.PIPE,text=True,errors="replace")
        try:
            for line in p.stdout:
                if stop.is_set():
                    return
                try:
                    recorder.handle(journal_record(line))
                except (ValueError,TypeError):
                    continue
        finally:
            if p.poll() is None:
                p.terminate()
    raise RuntimeError("kernel journal follower exited; systemd will restart it")

def check(state):
    bid=boot_id()
    watcher=read_json(state/"watcher.json")
    result={"boot_report_count":len(list((state/"boot-reports").glob("*.json"))),"version":VERSION,"boot_id":bid,"watcher_current_boot":watcher.get("boot_id")==bid,"watcher_version":watcher.get("version"),"streams":{}}
    for name in STREAMS:
        paths=sorted(sample_dir(state,bid,name).glob("*.json"))
        latest=read_json(paths[-1]) if paths else {}
        age=round((time.monotonic_ns()-latest["monotonic_ns"])/1e9,1) if "monotonic_ns" in latest else None
        data=latest.get("data",{})
        status=data.get("state","recorded" if latest else "missing")
        if name=="pcie" and latest and not data.get("endpoint_present",False):
            status="endpoint-missing"
        if data.get("error"):
            status="error"
        if age is not None and (age < 0 or age >= (5 if name=="pcie" else 30)):
            status="stale"
        result["streams"][name]={"samples":len(paths),"age_seconds":age,"latest_state":status,
                                 "sample_version":latest.get("version"),"target_interval_seconds":latest.get("target_interval_seconds")}
    print(json.dumps(result,indent=2))
    fresh=result["watcher_current_boot"] and all(x["age_seconds"] is not None and 0<=x["age_seconds"]<30 for x in result["streams"].values())
    if not fresh:
        return 1
    return 0 if all(x["latest_state"] in ("ok","recorded") for x in result["streams"].values()) else 2

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=["watch","sample","check","replay"])
    parser.add_argument("--state",type=Path,default=STATE)
    parser.add_argument("--gpu",default=GPU)
    parser.add_argument("--interval",type=int,default=5)
    parser.add_argument("--file",type=Path)
    parser.add_argument("--port",action="append",default=[])
    args=parser.parse_args()
    if not BDF.fullmatch(args.gpu) or not all(BDF.fullmatch(p) for p in args.port):
        parser.error("PCI address must be fully qualified BDF")
    if args.mode=="replay":
        if args.file is None:
            parser.error("replay requires --file")
        for line in args.file.read_text(errors="replace").splitlines():
            if (kind:=classify(line,args.gpu,args.port)):
                print(json.dumps({**kind,"message":line}))
        return 0
    if args.mode=="check":
        return check(args.state)
    if not 3<=args.interval<=60:
        parser.error("interval must be 3..60 seconds")
    os.umask(0o077)
    mkdir(args.state)
    stop=threading.Event()
    # systemd SIGTERM also terminates journalctl/probes in the service cgroup.
    signal.signal(signal.SIGTERM,lambda *_:stop.set())
    signal.signal(signal.SIGINT,lambda *_:stop.set())
    if args.mode=="sample":
        sampler(args.state,args.gpu,args.interval,stop)
    else:
        watch(args.state,args.gpu,stop)
    return 0

if __name__=="__main__":
    sys.exit(main())
