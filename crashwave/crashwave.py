#!/usr/bin/env python3
"""Read-only timeline reconstruction from already recorded Guardian data."""
import argparse,csv,datetime,json,math,os,pathlib,re,statistics,sys
import blackbox as b
import analyze_guardian as a
P=pathlib.Path
STREAMS=("host","gpu","pcie","sensors","workload")
PRIMARY=P("/var/lib/dragonhub-guardian")
COMPANION=P("/var/lib/dragonhub-guardian-alpha004")
CRITICAL={"xid79","gpu-lost","cpu-lockup","rcu-stall","kernel-fault","hardware-error","oom","clocksource-unstable"}
LIMIT=80
def boot(value): return b.normalized_boot(value)
def ns(value): return a.number(value)
def numeric(x): return x if isinstance(x,(int,float)) and not isinstance(x,bool) and math.isfinite(x) else None
def first_num(x):
    try: return float(str(x).split()[0])
    except (IndexError,ValueError,TypeError): return None
def pressure(data,n):
    p=data.get("pressure")
    raw=p.get(n) if isinstance(p,dict) else None
    if isinstance(raw,str):
        m=re.search(r"^some\s+avg10=([\d.]+)",raw,re.M)
        if m:return float(m[1])
    return None
def mem(data):
    m=re.search(r"^MemAvailable:\s+(\d+)\s+kB",str(data.get("memory","")),re.M)
    return round(int(m[1])/1024,2) if m else None
def sample_row(r,stream,origin):
    if not isinstance(r,dict): return None
    bid=boot(r.get("boot_id")); start=ns(r.get("monotonic_ns")); finish=ns(r.get("finished_monotonic_ns"))
    if not bid or start is None:return None
    if finish is not None and finish<start: finish=None
    d=r.get("data")
    if not isinstance(d,dict):return None
    source=r.get("source_recorder")
    if source in ("primary","companion"):origin=source
    row={"boot_id":bid,"stream":stream,"origin":origin,"start_ns":start,"finish_ns":finish,
         "timestamp":r.get("time"),"finished_timestamp":r.get("finished"),"version":r.get("version")}
    if stream=="gpu":
        parsed=a.parse_gpu(d); row["status"]=parsed["status"]
        for k,v in (parsed.get("metrics") or {}).items():row["gpu_"+k]=v
    elif stream=="pcie":
        row["status"]="error" if d.get("error") else "recorded" if d.get("endpoint_present") is True else "endpoint-missing" if d.get("endpoint_present") is False else "unavailable"
        row["endpoint_present"]=d.get("endpoint_present") if not d.get("error") else None
        row["aer_counters"]=a.counter_values(d) if not d.get("error") else {}
        row["link_observations"]=a.compact_pcie(d)["devices"]
    elif stream=="host":
        row.update(status="recorded" if not d.get("error") else "error",cpu_load_1m=first_num(d.get("load")),
                   cpu_pressure_avg10=pressure(d,"cpu"),io_pressure_avg10=pressure(d,"io"),memory_pressure_avg10=pressure(d,"memory"),
                   memory_available_mib=mem(d),kernel=d.get("kernel"),nvidia_module=d.get("nvidia_module"),
                   clocksource=d.get("clocksource"))
    elif stream=="sensors":
        row["status"]=d.get("state","missing")
        if row["status"]=="ok":
            compact=a.compact_sample(r,"sensors",{"boot_id":bid,"journal_monotonic_us":start//1000},"record")
            row["status"]=compact.get("status")
            vals=compact.get("temperatures_c",{})
            row["temperatures_c"]=vals
            # Only explicitly labelled Tctl/Tdie channels are identified as CPU.
            ctl={k:v for k,v in vals.items() if re.search(r"/(?:Tctl|Tdie)/",k,re.I)}
            row["cpu_tctl_tdie_c"]=max(ctl.values()) if ctl else None
    elif stream=="workload":
        row["status"]=d.get("state","missing"); row["workload_counts"]=d.get("counts")
        row["scan_capped"]=d.get("capped")
    return row
def directories(path):
    return sorted([p for p in path.glob("*") if p.is_dir() and not p.is_symlink()])
def collect(primary,companion,use_journal=True):
    samples={};events={};boundaries={};conflicts=0;limits=[]
    def put(r,stream,origin):
        nonlocal conflicts
        row=sample_row(r,stream,origin)
        if not row:return
        key=(row["boot_id"],row["stream"],row["origin"],row["start_ns"],row["finish_ns"])
        if key in samples:
            if samples[key]!=row:conflicts+=1
            return
        samples[key]=row
    def event(r,origin,portmap=None):
        msg=str(r.get("message","")); bid=boot(r.get("journal_boot_id") or r.get("boot_id"))
        t=ns(r.get("journal_monotonic_us"))
        if not bid:return
        classification=b.classify(msg,b.GPU,portmap or ())
        if not classification:return
        key=(bid,r.get("cursor") or (t,msg))
        events.setdefault(key,{"boot_id":bid,"monotonic_ns":t*1000 if t is not None else None,
                             "realtime_us":r.get("journal_realtime_us"),"classification":classification,
                             "message":msg[:500],"origin":origin})
    for root,origin in ((primary,"primary"),(companion,"companion")):
        if not root.is_dir():
            limits.append(origin+" state unavailable");continue
        for d in directories(root/"samples")[-8:]:
            if not boot(d.name):continue
            for stream in STREAMS:
                for p in sorted((d/stream).glob("*.json"))[-650:]:put(a.read_json(p),stream,origin)
        for folder in directories(root/"incidents")[-64:]:
            event(a.read_json(folder/"trigger.json"),origin)
            for stream in STREAMS:
                for p in sorted((folder/"pre-event-samples"/stream).glob("*.json"))[-1300:]:
                    put(a.read_json(p),stream,"primary" if p.name.startswith("legacy-") else origin)
            for path in [*sorted((folder/"kernel-context").glob("*.jsonl")),folder/"follow-up.jsonl",folder/"previous-boot-tail.jsonl"]:
                for r in a.rows(path):event(r,origin)
        for d in directories(root/"kernel")[-4:]:
            for path in sorted(d.glob("*.jsonl"))[-8:]:
                for r in a.rows(path):event(r,origin)
        for p in sorted((root/"boot-reports").glob("*.json"))[-100:]:
            report=a.read_json(p);bid=boot(report.get("previous_boot_id"))
            if bid:
                boundaries[bid]=report
                for stream,r in report.get("last_samples",{}).items():
                    if stream in STREAMS:put(r,stream,"companion" if stream=="workload" else "primary")
                for stream,r in report.get("companion_last_samples",{}).items():
                    if stream in STREAMS:put(r,stream,"companion")
    if use_journal and primary.is_dir():
        general,gcov=b.journal_tail(False,500);kernel,kcov=b.journal_tail(True,3000)
        report=b.build_boot_report(primary,b.boot_id(),general,kernel,{"system_tail":gcov,"kernel_tail":kcov})
        if report:
            bid=report["previous_boot_id"]
            if bid not in boundaries:boundaries[bid]=report
            for raw in kernel:
                try:event(b.journal_record(json.dumps(raw)),"previous-journal")
                except (TypeError,ValueError):pass
        else:limits.append("Previous system journal unavailable or ambiguous")
    # Enrich PCIe path scope using only observed same-boot device addresses.
    ports={}
    for row in samples.values():
        if row["stream"]=="pcie":
            ports.setdefault(row["boot_id"],set()).update(k for k in row.get("link_observations",{}) if isinstance(k,str) and k!=b.GPU and b.BDF.fullmatch(k))
    for e in events.values():
        c=b.classify(e["message"],b.GPU,ports.get(e["boot_id"],()))
        if c:e["classification"]=c
    # Include sanitized application/shutdown observations from boot reports.
    for bid,r in boundaries.items():
        for e in r.get("events",[]):
            t=ns(e.get("monotonic_us"))
            if e.get("message") or e.get("kind") not in ("system-shutdown-marker","vm-permission-error","file-indexer-image-error","health-scan-command-start","health-scan-command-end"):continue
            key=(bid,(t,e["kind"]))
            events.setdefault(key,{"boot_id":bid,"monotonic_ns":t*1000 if t is not None else None,
                "realtime_us":e.get("realtime_us"),"classification":{"kind":e["kind"],"scope":e.get("scope"),"trigger":False},"message":None,"origin":"boot-report"})
    return sorted(samples.values(),key=lambda x:(x["boot_id"],x["start_ns"],x["origin"],x["stream"])),sorted(events.values(),key=lambda x:(x["boot_id"],x["monotonic_ns"] is None,x["monotonic_ns"] or 0)),boundaries,conflicts,limits

METRICS=("gpu_temperature_c","gpu_power_w","gpu_utilisation_pct","gpu_memory_mib","cpu_tctl_tdie_c","cpu_load_1m","cpu_pressure_avg10","io_pressure_avg10","memory_pressure_avg10","memory_available_mib")
def stats(rows,name):
    vals=[x[name] for x in rows if numeric(x.get(name)) is not None]
    if not vals:return {"n":0}
    return {"n":len(vals),"min":round(min(vals),3),"median":round(statistics.median(vals),3),"max":round(max(vals),3)}
def transitions(rows):
    result=[];prev={}
    for r in sorted(rows,key=lambda x:x["finish_ns"]):
        key=(r["origin"],r["stream"]);old=prev.get(key);prev[key]=r
        if not old:continue
        def emit(kind,**detail):
            result.append({"kind":kind,"origin":r["origin"],"stream":r["stream"],
                           "interval_start_ns":old["finish_ns"],"observed_at_ns":r["finish_ns"],**detail})
        # Do not bridge more than 30s between completions and imply a contiguous transition.
        if r["finish_ns"]-old["finish_ns"]>30_000_000_000:continue
        if r["stream"]=="gpu" and old["status"]=="ok" and r["status"]!="ok":
            emit("gpu-query-became-unsuccessful",previous=old["status"],current=r["status"])
        if r["stream"]=="pcie":
            if old.get("endpoint_present") is True and r.get("endpoint_present") is False:emit("endpoint-disappeared")
            x,y=old.get("aer_counters",{}),r.get("aer_counters",{})
            for k in sorted(x.keys()&y.keys()):
                if y[k]>x[k]:emit("aer-counter-increase",counter=k,previous=x[k],current=y[k])
                elif y[k]<x[k]:emit("aer-counter-decrease-or-reset",counter=k,previous=x[k],current=y[k])
        if r["stream"]=="workload" and not old.get("scan_capped") and not r.get("scan_capped"):
            x=old.get("workload_counts") or {};y=r.get("workload_counts") or {}
            for k in sorted(x.keys()&y.keys()):
                if numeric(x[k])==0 and numeric(y[k]) is not None and y[k]>0:emit("workload-name-appeared",category=k,current=y[k])
    return result
def wave(rows,events,bid,anchor,label):
    # A completion timestamp is required to count a reading before the event.
    same=[r for r in rows if r["boot_id"]==bid]
    complete=[r for r in same if r["finish_ns"] is not None and anchor-600_000_000_000<=r["finish_ns"]<=anchor and r["start_ns"]<=anchor]
    overlap=[r for r in same if r["start_ns"]<=anchor and (r["finish_ns"] is None or r["finish_ns"]>anchor) and r["start_ns"]>=anchor-600_000_000_000]
    baseline=[r for r in complete if anchor-600_000_000_000<=r["finish_ns"]<anchor-120_000_000_000]
    final=[r for r in complete if anchor-60_000_000_000<=r["finish_ns"]<=anchor]
    middle=[r for r in complete if anchor-120_000_000_000<=r["finish_ns"]<anchor-60_000_000_000]
    comparisons={}
    # Never mix primary and companion duplicate CPU samples into one statistic.
    for origin in ("primary","companion"):
        for metric in METRICS:
            base=stats([r for r in baseline if r["origin"]==origin],metric)
            end=stats([r for r in final if r["origin"]==origin],metric)
            if not base["n"] and not end["n"]:continue
            comparisons[origin+"/"+metric]={"baseline":base,"final_60s":end,"median_change":round(end["median"]-base["median"],3) if base["n"]>=3 and end["n"]>=3 else None}
    changes=transitions(complete)
    for x in changes:x["seconds_before_anchor"]=round((x["observed_at_ns"]-anchor)/1e9,3)
    window_events=[{**e,"seconds_before_anchor":round((e["monotonic_ns"]-anchor)/1e9,3)} for e in events if e["boot_id"]==bid and e["monotonic_ns"] is not None and anchor-600_000_000_000<=e["monotonic_ns"]<=anchor]
    selected=[x for x in changes if x["kind"] in ("gpu-query-became-unsuccessful","endpoint-disappeared","aer-counter-increase")]
    return {"boot_id":bid,"anchor_ns":anchor,"anchor_type":label,"baseline_completed_records":len(baseline),"middle_completed_records":len(middle),"final_completed_records":len(final),
            "coverage_seconds":round((anchor-min(r["finish_ns"] for r in complete))/1e9,2) if complete else None,
            "overlap_or_completion_unknown":len(overlap),"comparisons":comparisons,"first_observed_fault_like_transition":selected[0] if selected else None,
            "observed_transitions":changes,"kernel_and_app_events":window_events,
            "note":"Anchor may be a last recorded boot boundary, not actual crash. Transitions bound an observation between samples, not a physical fault time. Workload presence and median changes are correlations only."}
def render(primary,companion,use_journal=True):
    rows,events,boundaries,conflicts,limits=collect(primary,companion,use_journal)
    anchors=[]
    for bid,d in boundaries.items():
        t=ns(d.get("last_recorded_evidence_monotonic_us"))
        if t is not None:
            anchors.append((bid,t*1000,"last-recorded-boot-evidence"))
    for e in events:
        c=e["classification"]
        if e["monotonic_ns"] is not None and c["kind"] in CRITICAL and c["scope"]!="other":anchors.append((e["boot_id"],e["monotonic_ns"],c["kind"]))
    anchors=list(dict.fromkeys(anchors))[-LIMIT:]
    # Latest sample on current/retained boots is a baseline snapshot, never labelled crash.
    for bid in sorted({r["boot_id"] for r in rows}):
        if bid not in {x[0] for x in anchors}:
            last=max((r["finish_ns"] for r in rows if r["boot_id"]==bid and r["finish_ns"] is not None),default=None)
            if last is not None:anchors.append((bid,last,"latest-sample-not-crash"))
    summaries=[wave(rows,events,*x) for x in anchors]
    boundary_summary={bid:{k:d.get(k) for k in ("previous_boot_source","previous_host_kernel","next_host_kernel","last_journal_realtime_us","last_recorded_evidence_monotonic_us","last_journal_monotonic_us","last_completed_sample_monotonic_us","shutdown_marker_observed","coverage","limitations")} for bid,d in boundaries.items()}
    return {"format":"DragonHub Guardian CrashWave 1","generated_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "root_cause":"undetermined","sample_count":len(rows),"event_count":len(events),"conflicting_duplicate_samples":conflicts,
            "boot_boundaries":boundary_summary,"waves":summaries,"samples":rows,"events":events,
            "limitations":limits+["Only retained records are available; rolling history may be overwritten or missing.",
              "Boot IDs are separate time domains. No forward fill; unavailable values are not zero.",
              "No new probes, stress, driver changes, network calls, or automatic remediation.",
              "Baseline is -600 to -120 seconds; final window is -60 to 0 seconds; medians compared only with >=3 observations per window.",
              "No exact crash or initiating cause inferred from a journal gap or sampled change."]}
def save(report,out):
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    (out/"CrashWave-Report.json").write_text(json.dumps(report,indent=2,ensure_ascii=True)+"\n")
    fields=["boot_id","stream","origin","start_ns","finish_ns","timestamp","finished_timestamp","version","status",*METRICS,
            "gpu_pstate","gpu_pcie_generation","gpu_pcie_width","endpoint_present","aer_counters","link_observations","temperatures_c","workload_counts","kernel","nvidia_module","clocksource"]
    with (out/"CrashWave-Timeline.csv").open("w",newline="") as f:
        w=csv.DictWriter(f,fieldnames=fields,extrasaction="ignore");w.writeheader()
        for r in report["samples"]:w.writerow({k:json.dumps(v,ensure_ascii=True) if isinstance(v,(dict,list)) else v for k,v in r.items()})
    lines=["DRAGONHUB CRASHWAVE — OBSERVATION ONLY",f"Root cause: {report['root_cause']}",f"Samples: {report['sample_count']}; classified events: {report['event_count']}",""]
    for x in report["waves"]:
        lines.extend([f"Boot {x['boot_id']} | {x['anchor_type']} | mono {x['anchor_ns']/1e9:.3f}s",
                      f"Available lead-up: {x['coverage_seconds']} s; baseline/middle/final completed records: {x['baseline_completed_records']}/{x['middle_completed_records']}/{x['final_completed_records']}",
                      "First observed PCIe/GPU transition: "+(json.dumps(x["first_observed_fault_like_transition"]) if x["first_observed_fault_like_transition"] else "not captured")])
        for k,v in x["comparisons"].items():
            if v["median_change"] is not None:lines.append(f"  {k}: baseline median {v['baseline']['median']} -> final median {v['final_60s']['median']} (change {v['median_change']:+g})")
        for event in x["kernel_and_app_events"][-12:]:lines.append(f"  {event['seconds_before_anchor']:+.3f}s: {event['classification']['kind']} [{event['classification'].get('scope')}]")
        lines.append("")
    for bid,r in report["boot_boundaries"].items():lines.append(f"Boot boundary {bid}: shutdown marker observed={r['shutdown_marker_observed']}; last evidence is not crash time")
    lines.extend(["","LIMITS:",*report["limitations"]])
    (out/"CrashWave-Summary.txt").write_text("\n".join(lines)+"\n");print("\n".join(lines))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--primary",type=P,default=PRIMARY);p.add_argument("--companion",type=P,default=COMPANION)
    p.add_argument("--output",required=True,type=P);p.add_argument("--no-journal",action="store_true");opt=p.parse_args()
    out=opt.output.expanduser().resolve()
    for root in (opt.primary.resolve(),opt.companion.resolve()):
        if out==root or root in out.parents:raise ValueError("Output must be outside Guardian state")
    if out.exists():raise ValueError("Output directory already exists; use fresh path")
    if not opt.primary.is_dir():raise ValueError("Primary Guardian state missing")
    os.umask(0o077)
    save(render(opt.primary,opt.companion,not opt.no_journal),out)
    # Give the invoking normal user access to these newly created report files only.
    if os.geteuid()==0 and os.environ.get("SUDO_UID","").isdigit() and os.environ.get("SUDO_GID","").isdigit():
        uid=int(os.environ["SUDO_UID"]);gid=int(os.environ["SUDO_GID"])
        if uid>0:
            for name in ("CrashWave-Report.json","CrashWave-Summary.txt","CrashWave-Timeline.csv"):
                os.chown(out/name,uid,gid,follow_symlinks=False)
            os.chown(out,uid,gid,follow_symlinks=False)
    return 0
if __name__=="__main__":
    try:sys.exit(main())
    except (OSError,ValueError,PermissionError) as e:print("STOP:",e,file=sys.stderr);sys.exit(1)
