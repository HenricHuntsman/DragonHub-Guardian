import json, pathlib, tempfile, unittest
from unittest.mock import patch
import blackbox as b
import analyze_guardian as a
P=pathlib.Path
OLD="11111111-1111-1111-1111-111111111111"
NEW="22222222-2222-2222-2222-222222222222"
def log(msg,t=1,bid=OLD,transport="kernel",**kw):
    return {"MESSAGE":msg,"_BOOT_ID":bid.replace("-",""),"__MONOTONIC_TIMESTAMP":str(t),
            "__REALTIME_TIMESTAMP":str(100000000+t),"_TRANSPORT":transport,"__CURSOR":str(t)+msg,**kw}
class TestAlpha004(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.state=P(t.name)
    def test_actual_clocksource_timeout(self):
        for n in (1,7):
            self.assertEqual(b.classify(f"clocksource: Watchdog remote CPU {n} read timed out"),{"kind":"clocksource-timeout","scope":"system","trigger":False})
    def test_actual_lockups_and_stall(self):
        for msg,kind in [("watchdog: BUG: soft lockup - CPU#1 stuck for 26s!","cpu-lockup"),
                         ("NMI watchdog: Watchdog detected hard LOCKUP on cpu 7","cpu-lockup"),
                         ("rcu: INFO: rcu_preempt detected stalls on CPUs/tasks","rcu-stall"),
                         ("clocksource: Marking clocksource tsc unstable due to inter CPU skew","clocksource-unstable"),
                         ("Kernel panic - not syncing: Fatal exception","kernel-fault"),
                         ("mce: [Hardware Error]: Machine check events logged","hardware-error"),
                         ("Out of memory: Killed process 722 (python)","oom")]:
            with self.subTest(msg=msg): self.assertEqual(b.classify(msg)["kind"],kind); self.assertTrue(b.classify(msg)["trigger"])
    def test_normal_initialization(self):
        for msg in ["NMI watchdog: Enabled. Permanently consumes one hw-PMU counter.",
                    "MCE: In-kernel MCE decoding enabled.",
                    "pcieport 0000:00:07.1: AER: enabled with IRQ 31",
                    "r8169 0000:05:00.0 eth0: RTL8168h/8111h, XID 541, IRQ 73",
                    "clocksource: Switched to clocksource tsc"]:
            self.assertIsNone(b.classify(msg))
    def test_clocksource_does_not_consume_incident(self):
        rec=b.Recorder(self.state,b.GPU,OLD)
        rec.handle({"message":"clocksource: Watchdog remote CPU 7 read timed out","cursor":"timing"})
        self.assertEqual(len(list(rec.incidents.iterdir())),0)
        self.assertEqual(rec.ring.last_cursor(),"timing")
    def test_no_gpu_or_pid_details_in_workload(self):
        p=self.state/"proc"; p.mkdir()
        for i,comm in enumerate(["nvcc","python3","qemu-system-x86","firefox","mystery-private"]):
            q=p/str(i+1); q.mkdir(); (q/"comm").write_text(comm); (q/"cmdline").write_text("PRIVATE TOKEN")
        result=b.workload_probe(p)
        for k in ("cuda-build","python-general","vm","browser"): self.assertEqual(result["counts"][k],1)
        self.assertNotIn("PRIVATE",json.dumps(result)); self.assertNotIn("mystery-private",json.dumps(result))
    def test_boot_report_without_xid(self):
        b.save_sample(self.state,OLD,"host",{"boot_id":OLD,"finished_monotonic_ns":95_000,"data":{"kernel":"7.3.11"}})
        b.save_sample(self.state,NEW,"gpu",{"boot_id":NEW,"finished_monotonic_ns":100_000,"data":{"state":"ok"}})
        raw=[log("clocksource: Watchdog remote CPU 1 read timed out",10),
             log("QEMU unexpectedly closed: Permission denied",80,transport="journal",SYSLOG_IDENTIFIER="virtqemud")]
        r=b.build_boot_report(self.state,NEW,raw,[],{"system_tail":{"status":"ok"}})
        self.assertFalse(r["shutdown_marker_observed"]); self.assertEqual(r["last_recorded_evidence_monotonic_us"],95)
        self.assertEqual(r["last_journal_monotonic_us"],80)
        self.assertEqual(r["previous_host_kernel"],"7.3.11"); self.assertNotIn("gpu",r["last_samples"])
        self.assertEqual([x["kind"] for x in r["events"]],["clocksource-timeout","vm-permission-error"])
        self.assertIsNone(r["events"][1]["message"])
        self.assertEqual(a.triage(r["events"],r["last_samples"],False)["root_cause"],"undetermined")
    def test_user_shutdown_not_host(self):
        msg="Reached target shutdown.target - Shutdown."
        r=b.build_boot_report(self.state,NEW,[log(msg,transport="journal",_PID="12527",_COMM="systemd")],[],{})
        self.assertFalse(r["shutdown_marker_observed"])
        r=b.build_boot_report(self.state,NEW,[log(msg,transport="journal",_PID="1",_COMM="systemd")],[],{})
        self.assertTrue(r["shutdown_marker_observed"])
    def test_mixed_boot_rejected(self):
        self.assertIsNone(b.build_boot_report(self.state,NEW,[log("normal"),log("normal",bid=NEW)],[],{}))
    def test_no_journal_fallback(self):
        self.assertIsNone(b.build_boot_report(self.state,NEW,[],[],{}))
        r=b.build_boot_report(self.state,NEW,[],[],{},previous_watcher=OLD)
        self.assertIn("not-necessarily-adjacent",r["previous_boot_source"])
        self.assertIsNone(r["last_journal_monotonic_us"])
        self.assertFalse(r["shutdown_marker_observed"])
        self.assertIsNone(b.build_boot_report(self.state,NEW,[],[],{},previous_watcher=NEW))
    def test_boot_report_preserved(self):
        with patch.object(b,"journal_tail",return_value=([log("normal")],{"status":"ok"})):
            b.capture_boot_report(self.state,b.GPU,NEW)
            p=self.state/"boot-reports"/(OLD+".json"); first=p.read_bytes()
        with patch.object(b,"journal_tail",return_value=([log("other",7)],{"status":"ok"})):
            b.capture_boot_report(self.state,b.GPU,NEW)
        self.assertEqual(p.read_bytes(),first)
        self.assertEqual(len(a.packet(self.state,True)["boot_reports"]),1)
    def test_pcie_transitions_boundary(self):
        ring=b.Ring(self.state/"pcie-transitions"/OLD)
        ring.append({"boot_id":OLD,"finished_monotonic_ns":99_000,"changes":[{"kind":"endpoint-sysfs-disappeared"}]})
        ring.append({"boot_id":NEW,"finished_monotonic_ns":99_000,"changes":[{"kind":"wrong-boot"}]})
        r=b.build_boot_report(self.state,NEW,[log("normal",100)],[],{})
        self.assertEqual(len(r["recent_pcie_transitions"]),1)
    def test_other_gpu_not_target(self):
        result=a.triage([{"kind":"xid79","scope":"other"}])
        self.assertFalse(any("Target GPU" in s for s in result["observations"]))
    def test_xid_not_cause(self):
        result=a.triage([{"kind":"xid79","scope":"target"},{"kind":"xid154","scope":"target"}])
        self.assertEqual(result["root_cause"],"undetermined"); self.assertEqual(len(result["observations"]),2)
    def test_prior_incident_reclassified_not_overwritten(self):
        p=self.state/"incidents"/"001"/"trigger.json"
        b.write_json(p,{"kind":"cpu-watchdog","scope":"system","boot_id":OLD,"message":"clocksource: Watchdog remote CPU 7 read timed out","journal_monotonic_us":"100"})
        old=p.read_bytes(); report=a.packet(self.state,True)["incidents"][0]
        self.assertEqual(report["trigger"]["kind"],"cpu-watchdog")
        self.assertEqual(report["reclassified_trigger"]["kind"],"clocksource-timeout")
        self.assertEqual(p.read_bytes(),old)
    def test_missing_sample_completion_not_pre_event(self):
        p=self.state/"incidents"/"001"/"trigger.json"
        b.write_json(p,{"kind":"xid79","scope":"target","boot_id":OLD,"message":"NVRM: Xid (PCI:0000:06:00): 79, GPU has fallen off the bus.","journal_monotonic_us":"100"})
        b.write_json(p.parent/"pre-event-samples"/"gpu"/"1.json",{"boot_id":OLD,"monotonic_ns":99_000,"data":{"state":"ok"}})
        r=a.packet(self.state,True)["incidents"][0]["streams"]["gpu"]
        self.assertEqual(r["pre_event_count"],0)
        self.assertEqual(r["pre_event_completion_unknown_count"],1)
    def test_health_scan_command_private(self):
        r=b.build_boot_report(self.state,NEW,[log("(root) CMD (/usr/local/sbin/system-health-scan.sh secret)",transport="journal",SYSLOG_IDENTIFIER="CROND")],[],{})
        self.assertEqual(r["events"][0]["kind"],"health-scan-command-start")
        self.assertIsNone(r["events"][0]["message"])
    def test_journal_tail_bounded_reader(self):
        from types import SimpleNamespace
        def run(argv,stdout,**kwargs):
            self.assertIn("-1",argv)
            self.assertIn("--output-fields=MESSAGE,_BOOT_ID,_PID,_COMM,_TRANSPORT,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER",argv)
            stdout.write((json.dumps(log("normal"))+"\n").encode())
            return SimpleNamespace(returncode=0)
        with patch.object(b.subprocess,"run",side_effect=run):
            rows,coverage=b.journal_tail()
        self.assertEqual(coverage["status"],"ok")
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["MESSAGE"],"normal")
    def test_shutdown_completion_not_claimed(self):
        self.assertIn("completion not established",a.triage([],shutdown=True)["observations"][0])
if __name__=="__main__": unittest.main()
