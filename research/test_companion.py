import json,pathlib,tempfile,unittest
from unittest.mock import patch
import blackbox as b
import forensics as f
P=pathlib.Path
OLD="11111111-1111-1111-1111-111111111111"
NEW="22222222-2222-2222-2222-222222222222"
T={"boot_id":OLD,"journal_monotonic_us":"100000000","kind":"xid79","scope":"target",
   "message":"NVRM: Xid (PCI:0000:06:00): 79, GPU has fallen off the bus.","cursor":"test"}
class CompanionTest(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=P(t.name)
        self.legacy=self.root/"primary";self.state=self.root/"companion"
        self.legacy.mkdir();self.state.mkdir()
    def snapshot(self):
        return {str(p.relative_to(self.legacy)):p.read_bytes() for p in self.legacy.rglob("*") if p.is_file()}
    def sample(self,root,stream,bid=OLD,t=99,finish=99,data=None):
        p=b.sample_dir(root,bid,stream)/f"{t:020}.json"
        b.write_json(p,{"boot_id":bid,"monotonic_ns":int(t*1e9),"finished_monotonic_ns":int(finish*1e9),"data":data or {}})
        return p
    def test_separate(self):
        self.assertEqual(f.separate(self.legacy,self.state),(self.legacy.resolve(),self.state.resolve()))
        for x,y in ((self.legacy,self.legacy),(self.legacy,self.legacy/"child"),(self.legacy,self.root)):
            with self.assertRaises(ValueError):f.separate(x,y)
    def test_copy_primary_read_only(self):
        self.sample(self.legacy,"gpu",data={"state":"ok"})
        self.sample(self.legacy,"gpu",t=1,finish=1,data={"state":"error"})
        self.sample(self.legacy,"gpu",bid=NEW)
        before=self.snapshot()
        folder=self.state/"incident";folder.mkdir()
        copied=f.capture_old(self.legacy,folder,T)
        self.assertEqual(copied["samples"]["gpu"],1)
        self.assertEqual(self.snapshot(),before)
        p=next((folder/"pre-event-samples/gpu").glob("*.json"))
        self.assertEqual(b.read_json(p)["source_recorder"],"primary")
        self.assertFalse(p.samefile(next(b.sample_dir(self.legacy,OLD,"gpu").glob("*99.json"))))
    def test_unknown_time(self):
        self.assertEqual(f.capture_old(self.legacy,self.state,{"boot_id":OLD})["status"],"unknown_event_time")
    def test_companion_incident_retains_legacy(self):
        self.sample(self.legacy,"pcie",data={"endpoint_present":True})
        before=self.snapshot()
        rec=f.CompanionRecorder(self.legacy,self.state,OLD)
        rec.handle({"message":T["message"],"cursor":"x","journal_monotonic_us":"100000000","journal_boot_id":OLD.replace("-","")})
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(len(list((self.state/"incidents").glob("*"))),1)
        self.assertTrue((rec.active/"primary-sample-copy.json").exists())
    def test_boundary_primary_immutable(self):
        self.sample(self.legacy,"host",data={"kernel":"7.3.11"})
        self.sample(self.state,"workload",t=100,finish=100,data={"state":"recorded","counts":{"compiler":1}})
        before=self.snapshot()
        raw=[{"MESSAGE":"clocksource: Watchdog remote CPU 1 read timed out","_BOOT_ID":OLD.replace("-",""),"_TRANSPORT":"kernel","__MONOTONIC_TIMESTAMP":"90000000"}]
        with patch.object(b,"journal_tail",return_value=(raw,{"status":"ok"})):
            f.save_boundary(self.legacy,self.state,NEW,OLD)
        self.assertEqual(before,self.snapshot())
        r=b.read_json(self.state/"boot-reports"/(OLD+".json"))
        self.assertEqual(r["last_recorded_evidence_monotonic_us"],100000000)
        self.assertEqual(r["last_samples"]["workload"]["data"]["counts"]["compiler"],1)
        self.assertFalse(r["shutdown_marker_observed"])
    def test_report_merges_without_primary_write(self):
        folder=self.legacy/"incidents"/"001";b.write_json(folder/"trigger.json",T)
        self.sample(self.state,"workload",data={"state":"recorded","counts":{"compiler":1}})
        before=self.snapshot()
        report=f.report(self.legacy,self.state)
        self.assertEqual(before,self.snapshot())
        rows=report["primary"]["incidents"][0]["companion_workloads"]["completed_pre_event_samples"]
        self.assertEqual(rows[0]["counts"]["compiler"],1)
    def test_units_and_public_export_protect_primary(self):
        s=(P(__file__).parent/"dragonhub-guardian-alpha004-forensics.service").read_text()
        self.assertIn("ReadOnlyPaths=/var/lib/dragonhub-guardian",s)
        self.assertIn("StateDirectory=dragonhub-guardian-alpha004",s)
        self.assertNotIn("Requires=dragonhub-guardian",s)
        for name in ("install.sh", "disable-companion.sh", "upgrade.sh", "rollback.sh"):
            self.assertFalse((P(__file__).parent/name).exists())
    def test_only_host_and_workload_probes(self):
        class Stop:
            done=False
            def is_set(self): return self.done
            def wait(self,_): self.done=True
        with patch.object(b,"host_probe",return_value={"kernel":"test"}),patch.object(b,"workload_probe",return_value={"counts":{}}),patch.object(b,"gpu_command",side_effect=AssertionError("GPU polling forbidden")),patch.object(b,"pci_probe",side_effect=AssertionError("PCIe probing forbidden")):
            before=self.snapshot(); f.side_samples(self.state,b.boot_id(),Stop()); self.assertEqual(before,self.snapshot())
        self.assertEqual({p.name for p in (self.state/"samples"/b.boot_id()).iterdir()},{"host","workload"})
    def test_cap_copy(self):
        self.sample(self.legacy,"gpu",data={"state":"ok"})
        with patch.object(f,"COPY_LIMIT",1):
            result=f.capture_old(self.legacy,self.state,T)
        self.assertTrue(result["capped"])
        self.assertEqual(result["samples"]["gpu"],0)
if __name__=="__main__":unittest.main()
