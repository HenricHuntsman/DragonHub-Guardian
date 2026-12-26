import unittest
from pathlib import Path
import tempfile
from unittest.mock import patch
import blackbox as b

def sample(speed="2.5 GT/s", width="8", cor="0", present=True):
    return {"endpoint_present":present,"devices":{b.GPU:{
        "current_link_speed":speed,"current_link_width":width,
        "aer_dev_correctable":f"TOTAL_ERR_COR {cor}" if cor is not None else {"unavailable":"missing"}
    }}}

class Fix01(unittest.TestCase):
    def test_stable(self):
        self.assertEqual(b.pcie_changes(sample(),sample()),[])
    def test_idle_observation(self):
        e=b.pcie_changes(sample("16 GT/s"),sample())
        self.assertEqual([x["kind"] for x in e],["link-observation"])
        self.assertEqual(e[0]["field"],"current_link_speed")
    def test_no_x16_assumption(self):
        self.assertEqual(b.pcie_changes(sample(width="8"),sample(width="8")),[])
    def test_increase(self):
        self.assertEqual(b.pcie_changes(sample(cor="0"),sample(cor="2"))[0]["kind"],"aer-increase")
    def test_reset(self):
        self.assertEqual(b.pcie_changes(sample(cor="2"),sample(cor="0"))[0]["kind"],"aer-decrease-or-reset")
    def test_unavailable_not_zero(self):
        e=b.pcie_changes(sample(cor="7"),sample(cor=None))
        self.assertEqual([x["kind"] for x in e],["aer-coverage-change"])
    def test_gap(self):
        self.assertEqual(b.pcie_changes({"error":"timeout"},sample(cor="3")),[])
    def test_endpoint_lost_returned(self):
        self.assertEqual(b.pcie_changes(sample(),sample(present=False))[0]["kind"],"endpoint-sysfs-disappeared")
        self.assertEqual(b.pcie_changes(sample(present=False),sample())[0]["kind"],"endpoint-sysfs-returned")
    def test_initial(self):
        self.assertEqual(b.pcie_changes(None,sample(present=False)),[])
    def test_retention(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(b,"PCIE_SAMPLES",3),patch.object(b,"SAMPLES",1):
            for i in range(5):
                for stream in ("pcie","gpu"):
                    b.save_sample(Path(tmp),"boot",stream,{"n":i})
            self.assertEqual(len(list(b.sample_dir(Path(tmp),"boot","pcie").glob("*.json"))),3)
            self.assertEqual(len(list(b.sample_dir(Path(tmp),"boot","gpu").glob("*.json"))),1)
    def test_scalar_root_port(self):
        self.assertEqual(b.counter_values({"devices":{"root":{"aer_rootport_total_err_cor":"3"}}}),
                         {"root/aer_rootport_total_err_cor":3})
if __name__=="__main__": unittest.main(verbosity=2)
