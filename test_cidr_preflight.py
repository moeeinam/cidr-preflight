import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cidr_preflight import audit, read_plan, render

ROOT = Path(__file__).resolve().parent


def plan(a, b):
    return {"sites": {"a": a, "b": b}, "links": [["a", "b"]]}


class AuditTests(unittest.TestCase):
    def collisions(self, a, b):
        return audit(plan(a, b))["links"][0]["overlaps"]

    def test_exact(self):
        items = self.collisions(["10.0.0.0/24"], ["10.0.0.0/24"])
        self.assertEqual(items[0]["relation"], "equal")
        self.assertEqual(items[0]["overlap_addresses"], "256")

    def test_nested_both_directions(self):
        a, b = ["10.0.0.0/16"], ["10.0.4.0/24"]
        self.assertEqual(self.collisions(a, b)[0]["relation"], "left_contains")
        self.assertEqual(self.collisions(b, a)[0]["relation"], "right_contains")
        self.assertEqual(self.collisions(a, b)[0]["overlap"], b[0])

    def test_adjacent_is_clear(self):
        self.assertEqual(self.collisions(["10.0.0.0/25"], ["10.0.0.128/25"]), [])

    def test_mixed_families_clear(self):
        self.assertEqual(self.collisions(["10.0.0.0/8"], ["2001:db8::/32"]), [])

    def test_ipv6_large_count(self):
        item = self.collisions(["2001:db8::/32"], ["2001:db8:1::/48"])[0]
        self.assertEqual(item["overlap_addresses"], str(2**80))
        self.assertEqual(item["family"], "IPv6")

    def test_single_address_boundaries(self):
        item = self.collisions(["10.0.0.0/24"], ["10.0.0.255/32"])[0]
        self.assertEqual(item["overlap_addresses"], "1")
        self.assertFalse(self.collisions(["10.0.0.0/24"], ["10.0.1.0/32"]))

    def test_default_route(self):
        item = self.collisions(["0.0.0.0/0"], ["10.0.0.0/8"])[0]
        self.assertEqual(item["overlap"], "10.0.0.0/8")

    def test_host_bits_rejected(self):
        with self.assertRaisesRegex(ValueError, "invalid CIDR"):
            audit(plan(["10.0.0.1/24"], ["10.0.1.0/24"]))

    def test_non_numeric_prefix_rejected(self):
        for bad in ("10.0.0.0", "10.0.0.0/255.255.255.0", "fe80::%eth0/64"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                audit(plan([bad], ["10.1.0.0/16"]))

    def test_duplicate_equivalent_ipv6_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate prefix"):
            audit(plan(["2001:db8::/32", "2001:0db8:0::/32"], ["10.1.0.0/16"]))

    def test_unknown_self_and_reverse_duplicate_links(self):
        for links in ([["a", "c"]], [["a", "a"]], [["a", "b"], ["b", "a"]]):
            p = plan(["10.0.0.0/8"], ["10.1.0.0/16"])
            p["links"] = links
            with self.subTest(links=links), self.assertRaises(ValueError):
                audit(p)

    def test_undeclared_link_not_evaluated(self):
        p = plan(["10.0.0.0/8"], ["192.0.2.0/24"])
        p["sites"]["c"] = ["10.0.0.0/8"]
        self.assertEqual(audit(p)["collision_count"], 0)

    def test_deterministic_order(self):
        p = plan(["2001:db8::/32", "10.0.0.0/8"], ["10.1.0.0/16"])
        q = plan(list(reversed(p["sites"]["a"])), p["sites"]["b"])
        q["links"] = [["b", "a"]]
        self.assertEqual(audit(p), audit(q))

    def test_empty_invalid_plan(self):
        for p in ({}, {"sites": {}, "links": []}, plan([], ["192.0.2.0/24"])):
            with self.subTest(p=p), self.assertRaises(ValueError):
                audit(p)

    def test_duplicate_json_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "p.json"
            path.write_text('{"sites": {}, "sites": {}, "links": []}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                read_plan(path)

    def test_example(self):
        report = audit(read_plan(ROOT / "example.json"))
        self.assertEqual(report["collision_count"], 2)
        self.assertIn("CLEAR   branch <-> lab", render(report))

    def test_cli_exit_codes_json_and_invalid(self):
        def run(*args):
            return subprocess.run(
                [sys.executable, str(ROOT / "cidr_preflight.py"), *args],
                capture_output=True, text=True, timeout=10,
            )

        result = run(str(ROOT / "example.json"), "--json")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["collision_count"], 2)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            path.write_text(json.dumps(plan(["10.0.0.0/24"], ["10.0.1.0/24"])))
            self.assertEqual(run(str(path)).returncode, 0)
            path.write_text("invalid")
            error = run(str(path))
            self.assertEqual(error.returncode, 2)
            self.assertIn("Invalid plan:", error.stderr)


if __name__ == "__main__":
    unittest.main()
