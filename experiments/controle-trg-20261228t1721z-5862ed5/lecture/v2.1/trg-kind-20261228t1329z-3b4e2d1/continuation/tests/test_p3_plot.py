"""P3 chart tests, entirely in memory."""
import sys
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from src import p3_plot


def fixture():
    cells=[]
    for n in p3_plot.SIZES:
        for w in p3_plot.WORKERS:
            latency=2+(n/10)**1.35/w
            rate=1-min(1,(latency-2)/18)
            cells.append(dict(size=n,workers=w,planned=10,launched=10,valid=10,
                 by_horizon={"10":dict(observed_proportion=rate,valid_waves=10,
                                       wave_bootstrap_ci95=[max(0,rate-.07),min(1,rate+.07)])},
                 metrics={"convergence_s":dict(n=10,median=latency,
                                               median_ci95=[latency*.78,latency*1.13])}))
    return dict(stage="main",experiment="P3",cells=cells)


def nodes(xml,kind):
    return [x for x in ET.fromstring(xml).iter() if x.attrib.get("class")==kind]


class PlotTests(unittest.TestCase):
    def test_complete(self):
        data=fixture()
        s=p3_plot.svg(data)
        self.assertEqual(len(nodes(s,"segment")),24)
        self.assertEqual(len(nodes(s,"point")),32)
        self.assertIn("10 / 10 / 10 / 10",s)
        self.assertNotIn("NaN",s)
        self.assertNotIn("href",s)
        self.assertEqual(s,p3_plot.svg(data))

    def test_missing_and_censored(self):
        data=fixture()
        # One missing cell and one cell with a rate but no completed wave.
        data["cells"].pop(4)
        other=data["cells"][4]
        other.update(launched=7,valid=5)
        other["by_horizon"]["10"].update(valid_waves=5,observed_proportion=0,
                                        wave_bootstrap_ci95=[0,0])
        other["metrics"]["convergence_s"].update(n=0,median=None,median_ci95=None)
        s=p3_plot.svg(data)
        self.assertEqual(len(nodes(s,"segment")),18)
        self.assertIn("0 / 5 / 7 / 10",s)
        self.assertFalse(any(x.get("data-from")=="10" and x.get("data-to")=="40"
                             for x in nodes(s,"segment")))
        self.assertTrue(any(x.get("data-size")=="20" and x.get("data-workers")=="2" and
                            x.get("data-metric")=="rate" for x in nodes(s,"point")))

    def test_no_data(self):
        xml=p3_plot.svg(dict(stage="pilot",cells=[]))
        self.assertIn("PILOTES",xml)
        self.assertEqual(xml.count("Aucune mesure exploitable"),2)
        self.assertEqual(nodes(xml,"point"),[])

    def test_reject_invalid(self):
        data=fixture()
        data["cells"][0]["by_horizon"]["10"]["observed_proportion"]=float("nan")
        with self.assertRaises(ValueError):
            p3_plot.svg(data)
        data=fixture()
        data["cells"][0]["valid"]=0
        with self.assertRaises(ValueError):
            p3_plot.svg(data)


if __name__=="__main__":
    unittest.main()
