import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import blackbox as b
import prepare_upgrade as prep

X79="NVRM: Xid (PCI:0000:06:00): 79, GPU has fallen off the bus."
X154="NVRM: Xid (PCI:0000:06:00): 154, GPU recovery action changed from 0x0 (None) to 0x1 (PF FLR)"
WATCH="clocksource: Watchdog remote CPU 5 read timed out"
AER="pcieport 0000:00:07.1: AER: Multiple Correctable error message received"

def event(msg,cursor):
    return {"message":msg,"cursor":cursor,"recorded_at":b.now()}

class Tests(unittest.TestCase):
    def test_xid79(self):
        self.assertEqual(b.classify(X79),{"kind":"xid79","scope":"target","trigger":True})
    def test_xid154(self):
        self.assertEqual(b.classify(X154)["kind"],"xid154")
        self.assertTrue(b.classify(X154)["trigger"])
    def test_watchdog(self):
        self.assertEqual(b.classify(WATCH)["kind"],"clocksource-timeout")
        self.assertFalse(b.classify(WATCH)["trigger"])
    def test_other_gpu(self):
        self.assertFalse(b.classify(X79.replace("06:00","07:00"))["trigger"])
    def test_unscoped_loss(self):
        self.assertEqual(b.classify("NVRM: GPU0 NV_ERR_GPU_IS_LOST")["scope"],"unscoped")
    def test_aer_startup_not_fault(self):
        self.assertIsNone(b.classify("pcieport 0000:00:07.1: AER: enabled with IRQ 31"))
    def test_aer_scope(self):
        self.assertFalse(b.classify(AER)["trigger"])
        self.assertTrue(b.classify(AER,ports=["0000:00:07.1"])["trigger"])
    def test_normal_not_fault(self):
        self.assertIsNone(b.classify("GPU 0 normal state; fan 0%"))
    def test_journal_decode(self):
        r=b.journal_record(json.dumps({"MESSAGE":[78,86,82,77],"_BOOT_ID":"0123","__CURSOR":"abc","__MONOTONIC_TIMESTAMP":"4"}))
        self.assertEqual((r["message"],r["cursor"],r["journal_monotonic_us"]),("NVRM","abc","4"))
    def test_timeout(self):
        a=b.Runner().run([sys.executable,"-c","import time;time.sleep(3)"],timeout=.02)
        self.assertEqual(a["state"],"timeout")
    def test_missing_tool(self):
        self.assertEqual(b.Runner().run(["/no-such-dragonhub-tool"])["state"],"unavailable")
    def test_output_cap(self):
        a=b.Runner().run([sys.executable,"-c","print('x'*50000)"])
        self.assertTrue(a["truncated"])
        self.assertEqual(len(a["output"]),b.MAX_TEXT)
    def test_blocked_child_not_respawned(self):
        class Stuck:
            def poll(self): return None
        r=b.Runner()
        r.stuck=Stuck()
        self.assertEqual(r.run(["never-run"])["state"],"previous-probe-still-blocked")
    def test_gpu_read_only(self):
        self.assertEqual(b.gpu_command(b.GPU)[0],"nvidia-smi")
        self.assertTrue(any(x.startswith("--query-gpu=") for x in b.gpu_command(b.GPU)))
        self.assertNotIn("--gpu-reset",b.gpu_command(b.GPU))
    def test_ring_and_cursor(self):
        with tempfile.TemporaryDirectory() as td,patch.object(b,"SEGMENT_BYTES",1),patch.object(b,"SEGMENTS",2):
            ring=b.Ring(Path(td))
            for i in range(4): ring.append(event("kernel",str(i)))
            self.assertEqual(len(ring.files()),2)
            self.assertEqual(ring.last_cursor(),"3")
    def test_incident_survives_ring_rotation_and_gpu_failure(self):
        with tempfile.TemporaryDirectory() as td,patch.object(b,"SAMPLES",1):
            state=Path(td)
            bid=b.boot_id()
            b.save_sample(state,bid,"gpu",{"data":{"state":"timeout"}})
            b.save_sample(state,bid,"host",{"data":{"state":"ok"}})
            rec=b.Recorder(state,b.GPU,bid)
            rec.handle(event("watchdog: BUG: soft lockup - CPU#1 stuck for 26s!", "1"))
            rec.handle(event(X79,"2"))
            folder=rec.active
            rec.handle(event(X154,"3"))
            b.save_sample(state,bid,"gpu",{"data":{"state":"unavailable"}})
            self.assertEqual(len(list(rec.incidents.iterdir())),2)
            self.assertEqual(b.read_json(folder/"trigger.json")["kind"],"xid79")
            self.assertEqual(b.read_json(next((folder/"pre-event-samples"/"gpu").glob("*.json")))["data"]["state"],"timeout")
            self.assertIn("154",(folder/"follow-up.jsonl").read_text())
            self.assertIn("79",next((folder/"kernel-context").glob("*.jsonl")).read_text())
            self.assertTrue(b.read_json(folder/"capture-status.json")["complete"])
    def test_duplicate_cursor(self):
        with tempfile.TemporaryDirectory() as td:
            state=Path(td); bid=b.boot_id()
            b.Recorder(state,b.GPU,bid).handle(event(X79,"same"))
            b.Recorder(state,b.GPU,bid).handle(event(X79,"same"))
            self.assertEqual(len(list((state/"incidents").iterdir())),1)
    def test_incident_cap_preserves_kernel(self):
        with tempfile.TemporaryDirectory() as td,patch.object(b,"INCIDENTS",0):
            rec=b.Recorder(Path(td),b.GPU,b.boot_id())
            rec.handle(event(X79,"1"))
            self.assertEqual(len(list(rec.incidents.iterdir())),0)
            self.assertEqual(rec.ring.last_cursor(),"1")
    def test_low_disk(self):
        with tempfile.TemporaryDirectory() as td,patch.object(b,"free",return_value=False):
            rec=b.Recorder(Path(td),b.GPU,b.boot_id())
            rec.handle(event(X79,"1"))
            self.assertEqual(len(rec.ring.files()),0)
    def test_topology(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            sysroot=root/"devices"; sysroot.mkdir()
            actual=root/"pci0000:00"/"0000:00:07.1"/b.GPU
            actual.mkdir(parents=True)
            (sysroot/b.GPU).symlink_to(actual)
            self.assertEqual(b.pci_paths(b.GPU,sysroot),["0000:00:07.1",b.GPU])
    def test_stage_and_verify(self):
        with tempfile.TemporaryDirectory() as td:
            base=Path(td); source=base/"old"; source.mkdir()
            for name in prep.REQUIRED:
                p=source/name;p.parent.mkdir(exist_ok=True);p.write_text("original")
            payload=base/"payload";payload.mkdir()
            for name in prep.PAYLOAD: (payload/name).write_text("upgrade")
            output=base/"new"
            prep.stage(source,output,payload)
            prep.verify(output)
            self.assertEqual((source/prep.REQUIRED[0]).read_text(),"original")
            (output/"Alpha002-preserved"/prep.REQUIRED[0]).write_text("changed")
            with self.assertRaises(ValueError): prep.verify(output)
    def test_refuse_existing_destination(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            with self.assertRaises(ValueError): prep.stage(root,root,root)
    def test_refuse_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);(root/"link").symlink_to("/etc/passwd")
            with self.assertRaises(ValueError): prep.manifest(root)
    def test_previous_boot_recovery(self):
        import subprocess
        with tempfile.TemporaryDirectory() as td:
            state=Path(td)
            old="12345678-1234-1234-1234-123456789abc"
            b.save_sample(state,old,"host",{"data":{"state":"ok"}})
            data={"MESSAGE":X79,"_BOOT_ID":old.replace("-",""),"__CURSOR":"old-xid"}
            return_value=subprocess.CompletedProcess([],0,stdout=json.dumps(data).encode()+b"\n")
            with patch.object(b,"journal_tail",return_value=([data],{"status":"ok"})):
                b.recover_previous(state,b.GPU)
                b.recover_previous(state,b.GPU)
            folders=list((state/"incidents").iterdir())
            self.assertEqual(len(folders),1)
            folder=folders[0]
            self.assertTrue(b.read_json(folder/"trigger.json")["recovered_from_previous_boot"])
            self.assertEqual(len(list((folder/"pre-event-samples"/"host").glob("*.json"))),1)
            self.assertTrue((folder/"previous-boot-tail.jsonl").exists())
    def test_units_independent(self):
        for name in ("blackbox","telemetry"):
            unit=(Path(__file__).parent/f"dragonhub-guardian-{name}.service").read_text()
            self.assertIn("WantedBy=multi-user.target",unit)
            self.assertNotIn("ExecStartPre",unit)
            self.assertNotIn("nvidia-blackwell-stabilize",unit)
            self.assertIn("Restart=always",unit)
    def test_resume_args(self):
        self.assertIn("--after-cursor=abc",b.journal_args("abc"))
        self.assertIn("-f",b.journal_args())

if __name__=="__main__":
    unittest.main(verbosity=2)
