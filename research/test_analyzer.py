import json
import pathlib
import tempfile
import unittest
import analyze_guardian as a

BOOT="11111111-1111-1111-1111-111111111111"
OTHER="22222222-2222-2222-2222-222222222222"
T={"kind":"xid79","scope":"target","boot_id":BOOT,"journal_boot_id":BOOT.replace("-",""),
   "message":"NVRM: Xid (PCI:0000:06:00): 79, GPU has fallen off the bus.",
   "journal_monotonic_us":"100000000","cursor":"xid"}
CSV="pstate, temperature.gpu, fan.speed [%], power.draw [W], power.limit [W], utilization.gpu [%], memory.used [MiB], pcie.link.gen.current, pcie.link.width.current\nP8, 33, 0 %, 11 W, 180 W, 0 %, 815 MiB, 1, 8\n"

def put(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(v))

def sample(sec,data,bid=BOOT):
    return {"boot_id":bid,"monotonic_ns":int((100+sec)*1e9),"finished_monotonic_ns":int((100+sec)*1e9),"data":data}

class Tests(unittest.TestCase):
    def test_valid_gpu(self):
        v=a.parse_gpu({"state":"ok","output":CSV})
        self.assertEqual(v["metrics"]["power_w"],11)
        self.assertEqual(v["metrics"]["temperature_c"],33)
    def test_failed_gpu_never_uses_previous_output(self):
        self.assertIsNone(a.parse_gpu({"state":"timeout","output":CSV})["metrics"])
    def test_missing_metric(self):
        v=a.parse_gpu({"state":"ok","output":CSV.replace("11 W","[N/A]")})
        self.assertIsNone(v["metrics"]["power_w"])
    def test_bad_csv(self):
        self.assertEqual(a.parse_gpu({"state":"ok","output":"hello"})["status"],"unparseable")
    def test_same_boot_only(self):
        self.assertEqual(a.relative_ns(BOOT,99*10**9,T),-1)
        self.assertIsNone(a.relative_ns(OTHER,99*10**9,T))
    def test_missing_timestamp(self):
        self.assertIsNone(a.relative_ns(BOOT,99*10**9,{"boot_id":BOOT}))
    def test_counters(self):
        samples=[(-3,"incident",sample(-3,{"devices":{"0000:00:03.1":{"aer_dev_correctable":"RxErr 0","aer_dev_fatal":{"unavailable":"missing"}}}})),
                (-1,"incident",sample(-1,{"devices":{"0000:00:03.1":{"aer_dev_correctable":"RxErr 1"}}}))]
        found=a.deltas(samples,T)
        self.assertEqual(found["changes"][0]["interpretation"],"increase")
        self.assertEqual(found["observed_counter_fields"],1)
    def test_counter_reset(self):
        sam=[(-3,"incident",sample(-3,{"devices":{"port":{"aer_dev_correctable":"RxErr 9"}}})),
             (-1,"incident",sample(-1,{"devices":{"port":{"aer_dev_correctable":"RxErr 0"}}}))]
        self.assertEqual(a.deltas(sam,T)["changes"][0]["interpretation"],"decrease_or_reset")
    def test_no_counters_not_zero(self):
        self.assertEqual(a.deltas([],T)["observed_counter_fields"],0)
        self.assertIn("absence",a.deltas([],T)["note"])
    def test_empty_state(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(a.packet(pathlib.Path(td))["incident_count"],0)
    def test_fixture_correlation(self):
        with tempfile.TemporaryDirectory() as td:
            state=pathlib.Path(td); folder=state/"incidents"/"001-xid79"
            put(folder/"trigger.json",T)
            put(folder/"pre-event-samples"/"gpu"/"1.json",sample(-5,{"state":"ok","output":CSV}))
            put(folder/"pre-event-samples"/"gpu"/"2.json",sample(-1,{"state":"timeout","output":CSV}))
            put(state/"samples"/BOOT/"gpu"/"2.json",sample(-1,{"state":"timeout","output":CSV}))
            put(state/"samples"/BOOT/"gpu"/"3.json",sample(2,{"state":"error","output":"GPU lost"}))
            put(state/"samples"/BOOT/"gpu"/"4.json",sample(-.5,{"state":"ok","output":CSV},OTHER))
            p=folder/"follow-up.jsonl"
            p.write_text("\n".join(json.dumps(x) for x in [
                T,{**T,"cursor":"r","message":"NVRM: Xid (PCI:0000:06:00): 154, recovery changed","journal_monotonic_us":"100010000"},
                {**T,"cursor":"other","journal_boot_id":OTHER.replace("-",""),"message":"clocksource: watchdog"},
            ]))
            report=a.packet(state)["incidents"][0]
            self.assertEqual(report["streams"]["gpu"]["pre_event_count"],2)
            self.assertEqual(report["streams"]["gpu"]["latest_pre_event"]["status"],"timeout")
            self.assertIsNone(report["streams"]["gpu"]["latest_pre_event"]["metrics"])
            self.assertEqual(report["streams"]["gpu"]["post_event_count"],1)
            self.assertEqual(report["observed_xids"],[79,154])
            self.assertIn("pcie: no ordered sample in minute before event",report["limits"])
    def test_historical_no_samples(self):
        with tempfile.TemporaryDirectory() as td:
            state=pathlib.Path(td); folder=state/"incidents"/"001"
            put(folder/"trigger.json",{**T,"recovered_from_previous_boot":True})
            report=a.analyze(folder,state)
            self.assertIsNone(report["streams"]["gpu"]["latest_pre_event"])
            self.assertIn("historical recovery; telemetry may not exist",report["limits"])
    def test_overlapping_sample_not_pre_event(self):
        with tempfile.TemporaryDirectory() as td:
            state=pathlib.Path(td); folder=state/"incidents"/"001"
            put(folder/"trigger.json",T)
            put(folder/"pre-event-samples"/"pcie"/"1.json",{
                **sample(-1,{"endpoint_present":True,"devices":{}}),
                "finished_monotonic_ns":101*10**9})
            report=a.analyze(folder,state)["streams"]["pcie"]
            self.assertEqual(report["pre_event_count"],0)
            self.assertEqual(report["samples_overlapping_trigger"],1)
            self.assertEqual(report["overlapping_samples"][0]["sample_finished_offset_seconds"],1)
    def test_not_follow_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            p=pathlib.Path(td)/"link"
            p.symlink_to("/etc/passwd")
            self.assertEqual(a.read_json(p),{})

if __name__=="__main__":
    unittest.main(verbosity=2)
