#!/usr/bin/env python3
"""Alpha004-Fix01 additive forensics. Never writes to the existing recorder state."""
import argparse,json,os,pathlib,signal,subprocess,sys,threading,time
import blackbox as b
import analyze_guardian as a
P=pathlib.Path
LEGACY=P("/var/lib/dragonhub-guardian")
STATE=P("/var/lib/dragonhub-guardian-alpha004")
VERSION="Alpha004-Fix01"
COPY_LIMIT=2*1024*1024

def separate(legacy,state):
    old,new=legacy.resolve(),state.resolve()
    if old==new or old in new.parents or new in old.parents:
        raise ValueError("Legacy and companion directories must be separate")
    if not old.is_dir(): raise ValueError("Existing Guardian state is missing")
    return old,new

def capture_old(legacy,folder,trigger):
    """Copy bounded samples, not hardlinks; legacy remains open read-only."""
    bid=b.normalized_boot(trigger.get("boot_id"))
    t=a.number(trigger.get("journal_monotonic_us"))
    if not bid or t is None: return {"status":"unknown_event_time","samples":{}}
    counts={}; used=0; capped=False
    for stream in ("gpu","pcie","host","sensors"):
        counts[stream]=0
        root=b.sample_dir(legacy,bid,stream)
        for p in sorted(root.glob("*.json"),reverse=True)[:650]:
            if p.is_symlink(): continue
            try:
                if p.stat().st_size>128*1024: continue
                raw=p.read_bytes()
                r=json.loads(raw)
                if not isinstance(r,dict): continue
                if b.normalized_boot(r.get("boot_id"))!=bid: continue
                start=a.number(r.get("monotonic_ns"))
                if start is None or not -60_000_000_000<=start-t*1000<=30_000_000_000: continue
                if used+len(raw)>COPY_LIMIT: capped=True; break
                # Keep the companion host copy separate from the primary host record.
                name="legacy-"+p.name
                out=folder/"pre-event-samples"/stream/name
                b.write_json(out,{**r,"source_recorder":"primary"}); counts[stream]+=1; used+=len(raw)
            except (OSError,ValueError,TypeError): continue
    return {"status":"bounded_copy","samples":counts,"bytes":used,"capped":capped,
            "note":"Only same-boot samples within -60/+30 seconds. Missing sample completion remains unknown."}

def save_boundary(legacy,state,bid,previous):
    if not b.free(state): return
    general,gcov=b.journal_tail(False); kernel,kcov=b.journal_tail(True)
    report=b.build_boot_report(legacy,bid,general,kernel,{"system_tail":gcov,"kernel_tail":kcov},previous_watcher=previous)
    if not report:
        print("Previous boot boundary unavailable or ambiguous",flush=True); return
    old=report["previous_boot_id"]; local=b.last_samples(state,old)
    # Primary telemetry remains distinct from the companion's host/workload samples.
    report["companion_last_samples"]=local
    if "workload" in local: report["last_samples"]["workload"]=local["workload"]
    if not report.get("previous_host_kernel"):
        report["previous_host_kernel"]=local.get("host",{}).get("data",{}).get("kernel")
    newest=max((r["finished_monotonic_ns"]//1000 for r in local.values()),default=None)
    last=max((x for x in (report.get("last_recorded_evidence_monotonic_us"),newest) if x is not None),default=None)
    report["last_recorded_evidence_monotonic_us"]=last
    report["recent_pcie_transitions"]=[t for t in report["recent_pcie_transitions"] if last is not None and 0<=last-t["monotonic_us"]<=120_000_000]
    root=state/"boot-reports"; b.mkdir(root); path=root/(old+".json")
    if path.exists() or len(list(root.glob("*.json")))>=b.BOOT_REPORT_LIMIT: return
    b.write_json(path,report)
    print("Companion captured prior boot:",old,"shutdown marker:",report["shutdown_marker_observed"],flush=True)

def side_samples(state,bid,stop):
    while not stop.is_set():
        started=time.monotonic()
        for stream,fn in (("host",b.host_probe),("workload",b.workload_probe)):
            try:
                if not b.free(state): break
                begin=b.stamp(); data=fn()
                b.save_sample(state,bid,stream,{**begin,"finished":b.now(),"finished_monotonic_ns":time.monotonic_ns(),
                    "data":data,"stream":stream,"version":VERSION,"source_recorder":"companion","target_interval_seconds":5})
            except Exception as e: print("Forensic sample failed:",stream,type(e).__name__,flush=True)
        stop.wait(max(.25,5-(time.monotonic()-started)))

class CompanionRecorder(b.Recorder):
    def __init__(self,legacy,state,bid):
        super().__init__(state,b.GPU,bid); self.legacy=legacy
    def topology(self):
        value=b.read_json(self.legacy/"topology.json")
        return value.get("ports",[]) if value.get("boot_id")==self.bid else []
    def incident(self,event,kind,historical=False):
        folder=super().incident(event,kind,historical)
        if folder:
            try: b.write_json(folder/"primary-sample-copy.json",capture_old(self.legacy,folder,b.read_json(folder/"trigger.json")))
            except Exception as exc: print("Primary sample copy incomplete:",type(exc).__name__,flush=True)
        return folder

def run(legacy,state,stop):
    b.VERSION=VERSION
    bid=b.boot_id(); b.mkdir(state)
    previous=b.read_json(state/"watcher.json").get("boot_id") or b.read_json(legacy/"watcher.json").get("boot_id")
    b.write_json(state/"watcher.json",{**b.stamp(),"version":VERSION})
    rec=CompanionRecorder(legacy,state,bid)
    def recovery():
        try: save_boundary(legacy,state,bid,previous)
        except Exception as exc: print("Boot recovery failed:",type(exc).__name__,flush=True)
        # Prune only companion rolling data; never touch primary.
        try: b.prune_boots(state,bid)
        except Exception as exc: print("Companion pruning failed:",type(exc).__name__,flush=True)
    threading.Thread(target=recovery,daemon=True).start()
    threading.Thread(target=side_samples,args=(state,bid,stop),daemon=True).start()
    print(VERSION,"forensic companion started; no NVIDIA polling or primary service changes",flush=True)
    resume=rec.ring.last_cursor()
    for cursor in ([resume,None] if resume else [None]):
        p=subprocess.Popen(b.journal_args(cursor),stdout=subprocess.PIPE,text=True,errors="replace")
        try:
            for line in p.stdout:
                if stop.is_set(): return
                try: event=b.journal_record(line)
                except (ValueError,TypeError): continue
                if b.normalized_boot(event.get("journal_boot_id"))!=bid: continue
                if b.classify(event["message"],b.GPU,rec.topology()): rec.handle(event)
        finally:
            if p.poll() is None: p.terminate()
            try: p.wait(timeout=2)
            except subprocess.TimeoutExpired: p.kill()
        if stop.is_set(): return
    raise RuntimeError("Journal follower exited; systemd will restart companion")

def workload_correlation(folder,state,trigger):
    rows=a.gather_samples(folder,state,trigger,"workload")
    before=[a.compact_sample(r,"workload",trigger,src) for sec,src,r in rows
            if sec is not None and -60<=sec<=0 and a.completed_before(r,trigger)]
    return {"completed_pre_event_samples":before[-12:],"note":"Process-name presence only; not evidence of GPU execution or cause."}

def report(legacy,state):
    legacy_packet=a.packet(legacy,True); own=a.packet(state,True)
    for incident in legacy_packet["incidents"]:
        folder=legacy/"incidents"/incident["incident"]
        trigger=a.read_json(folder/"trigger.json")
        incident["companion_workloads"]=workload_correlation(folder,state,trigger)
    # Supplement incident records with persistent filtered-event rings for current/older boots.
    filtered=[]
    for folder in sorted((state/"kernel").glob("*"),key=lambda p:p.stat().st_mtime_ns)[-4:]:
        if not b.normalized_boot(folder.name): continue
        for path in sorted(folder.glob("*.jsonl")):
            for row in a.rows(path):
                if b.normalized_boot(row.get("journal_boot_id"))!=b.normalized_boot(folder.name): continue
                if row.get("classification"):
                    filtered.append({k:row.get(k) for k in ("message","classification","journal_boot_id","journal_monotonic_us","journal_realtime_us","cursor")})
                    if len(filtered)>400: filtered.pop(0)
    return {"format":"DragonHub Guardian Alpha004-Fix01 companion evidence",
            "primary":legacy_packet,"companion":own,"classified_kernel_events":filtered,
            "note":"Primary/companion may report the same event; deduplicate by boot ID and cursor or monotonic timestamp. Historical source metadata is not overwritten. Root cause is unconfirmed without supporting evidence."}

def check(legacy,state):
    bid=b.boot_id(); primary=b.read_json(legacy/"watcher.json"); companion=b.read_json(state/"watcher.json")
    streams={}
    for stream in ("host","workload"):
        rec=b.last_samples(state,bid).get(stream,{})
        t=rec.get("finished_monotonic_ns")
        age=round((time.monotonic_ns()-t)/1e9,1) if isinstance(t,int) else None
        streams[stream]={"age_seconds":age,"fresh":age is not None and 0<=age<30,"version":rec.get("version"),"data_status":rec.get("data",{}).get("state","recorded" if rec else "missing")}
    out={"primary_version":primary.get("version"),"primary_watcher_current_boot":primary.get("boot_id")==bid,
         "companion_version":companion.get("version"),"companion_current_boot":companion.get("boot_id")==bid,
         "companion_streams":streams,"boot_reports":len(list((state/"boot-reports").glob("*.json")))}
    print(json.dumps(out,indent=2))
    return 0 if out["companion_current_boot"] and out["primary_watcher_current_boot"] and all(x["fresh"] and x["data_status"] in ("recorded","ok") for x in streams.values()) else 1

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("mode",choices=["run","report","check"])
    p.add_argument("--legacy",type=P,default=LEGACY); p.add_argument("--state",type=P,default=STATE)
    opt=p.parse_args(); legacy,state=separate(opt.legacy,opt.state)
    if opt.mode=="report": print(json.dumps(report(legacy,state),indent=2,ensure_ascii=True)); return 0
    if opt.mode=="check": return check(legacy,state)
    os.umask(0o077); stop=threading.Event()
    signal.signal(signal.SIGTERM,lambda *_:stop.set());signal.signal(signal.SIGINT,lambda *_:stop.set())
    run(legacy,state,stop); return 0
if __name__=="__main__":
    try: sys.exit(main())
    except (OSError,ValueError,RuntimeError) as e: print("STOP:",e,file=sys.stderr);sys.exit(1)
