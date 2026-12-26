import json,pathlib,tempfile,unittest
import crashwave as c
import blackbox as b
P=pathlib.Path
BOOT="11111111-1111-1111-1111-111111111111"
OTHER="22222222-2222-2222-2222-222222222222"
def rec(t,data,bid=BOOT,finish=True):
    return {"boot_id":bid,"monotonic_ns":int(t*1e9),"finished_monotonic_ns":int(t*1e9) if finish else None,"data":data}
def gpu(t,power,**kw):
    return rec(t,{"state":"ok","output":f"pstate,temp,fan,power,limit,util,mem,gen,width\nP8, 39, 0 %, {power} W, 180 W, 5 %, 500 MiB, 1, 8\n"},**kw)
class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=P(t.name)
        self.p=self.root/"primary";self.q=self.root/"companion";self.p.mkdir();self.q.mkdir()
    def put(self,root,stream,t,data,bid=BOOT):
        b.write_json(root/"samples"/bid/stream/f"{t:020}.json",data)
    def test_baseline_and_final(self):
        rows=[c.sample_row(gpu(t,p),"gpu","primary") for t,p in [(20,10),(30,11),(40,12),(560,40),(570,41),(580,42)]]
        r=c.wave(rows,[],BOOT,600_000_000_000,"xid79")
        self.assertEqual(r["comparisons"]["primary/gpu_power_w"]["median_change"],30)
        self.assertEqual(r["baseline_completed_records"],3);self.assertEqual(r["final_completed_records"],3)
    def test_no_cross_boot_no_missing_finish(self):
        rows=[c.sample_row(gpu(580,40,bid=OTHER),"gpu","primary"),
              c.sample_row(gpu(580,80,finish=False),"gpu","primary")]
        r=c.wave(rows,[],BOOT,600_000_000_000,"xid79")
        self.assertEqual(r["final_completed_records"],0);self.assertEqual(r["overlap_or_completion_unknown"],1)
    def test_aer_not_missing_zero(self):
        def p(t,val):
            return c.sample_row(rec(t,{"endpoint_present":True,"devices":{"0000:06:00.0":{"aer_dev_correctable":val}}}),"pcie","primary")
        events=c.transitions([p(1,"RxErr 3"),p(2,{"unavailable":"missing"}),p(3,"RxErr 5")])
        self.assertEqual(events,[])
    def test_aer_increase_and_endpoint(self):
        a=c.sample_row(rec(1,{"endpoint_present":True,"devices":{"0000:06:00.0":{"aer_dev_correctable":"RxErr 0"}}}),"pcie","primary")
        z=c.sample_row(rec(2,{"endpoint_present":False,"devices":{"0000:06:00.0":{"aer_dev_correctable":"RxErr 1"}}}),"pcie","primary")
        kinds=[x["kind"] for x in c.transitions([a,z])]
        self.assertEqual(kinds,["endpoint-disappeared","aer-counter-increase"])
    def test_failed_probe_metrics_not_forward_filled(self):
        a=c.sample_row(gpu(1,10),"gpu","primary")
        z=c.sample_row(rec(2,{"state":"timeout","output":"stale"}),"gpu","primary")
        self.assertNotIn("gpu_power_w",z)
        self.assertEqual(c.transitions([a,z])[0]["kind"],"gpu-query-became-unsuccessful")
    def test_gap_not_contiguous(self):
        a=c.sample_row(gpu(1,10),"gpu","primary");z=c.sample_row(rec(90,{"state":"timeout"}),"gpu","primary")
        self.assertEqual(c.transitions([a,z]),[])
    def test_unknown_no_root_cause(self):
        self.put(self.p,"gpu",1,gpu(1,12))
        r=c.render(self.p,self.q,False)
        self.assertEqual(r["root_cause"],"undetermined")
        self.assertEqual(r["waves"][0]["anchor_type"],"latest-sample-not-crash")
    def test_boundary_not_crash(self):
        self.put(self.p,"gpu",1,gpu(1,12))
        b.write_json(self.q/"boot-reports"/(BOOT+".json"),{"previous_boot_id":BOOT,"shutdown_marker_observed":False,"last_recorded_evidence_monotonic_us":1000000})
        r=c.render(self.p,self.q,False)
        self.assertEqual(r["waves"][0]["anchor_type"],"last-recorded-boot-evidence")
        self.assertFalse(r["boot_boundaries"][BOOT]["shutdown_marker_observed"])
    def test_copy_duplicate_and_old_not_written(self):
        r=gpu(1,12);self.put(self.p,"gpu",1,r)
        b.write_json(self.q/"incidents"/"001"/"pre-event-samples"/"gpu"/"legacy-one.json",{**r,"source_recorder":"primary"})
        before={str(p):p.read_bytes() for p in self.p.rglob("*") if p.is_file()}
        report=c.render(self.p,self.q,False)
        self.assertEqual(report["sample_count"],1)
        self.assertEqual(before,{str(p):p.read_bytes() for p in self.p.rglob("*") if p.is_file()})
    def test_reclassify_legacy_watchdog(self):
        b.write_json(self.p/"incidents"/"old"/"trigger.json",{"boot_id":BOOT,"journal_monotonic_us":"1000000","message":"clocksource: Watchdog remote CPU 7 read timed out","kind":"cpu-watchdog","cursor":"one"})
        r=c.render(self.p,self.q,False)
        self.assertEqual(r["events"][0]["classification"]["kind"],"clocksource-timeout")
    def test_output_all_files(self):
        self.put(self.p,"gpu",1,gpu(1,12))
        out=self.root/"out"; c.save(c.render(self.p,self.q,False),out)
        self.assertEqual({x.name for x in out.iterdir()},{"CrashWave-Report.json","CrashWave-Summary.txt","CrashWave-Timeline.csv"})
        self.assertEqual(json.loads((out/"CrashWave-Report.json").read_text())["sample_count"],1)
        with self.assertRaises(FileExistsError):c.save(c.render(self.p,self.q,False),out)
if __name__=="__main__":unittest.main()
