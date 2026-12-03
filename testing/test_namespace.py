"""Check that setup commands target only the test namespace and roll back failures."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("namespace_test", Path(__file__).with_name("namespace-test.py"))
namespace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(namespace)


class NamespaceSetupTests(unittest.TestCase):
    def perform_setup(self, fail=False):
        with tempfile.TemporaryDirectory() as directory:
            calls = []

            def command(*args, data=None):
                calls.append(args)
                if fail and "setconf" in args:
                    raise RuntimeError("injected configuration failure")
                if args[:4] == ("ip", "-j", "link", "show"):
                    return "[]"
                return ""

            state = {"namespace": namespace.NAMESPACE, "interface": namespace.INTERFACE,
                     "hostname": "de-fra.prod.surfshark.com", "peer": "test-public", "endpoint": "192.0.2.1:51820"}
            with patch.object(namespace, "STATE", Path(directory) / "state.json"), \
                 patch.object(namespace, "DNS_DIRECTORY", Path(directory) / "netns" / namespace.NAMESPACE), \
                 patch.object(namespace, "saved_peer", return_value=("synthetic-private", state)), \
                 patch.object(namespace, "routing", return_value=()), \
                 patch.object(namespace, "host_reachable", return_value=True), \
                 patch.object(namespace, "command", side_effect=command), \
                 patch.object(namespace.subprocess, "run", side_effect=lambda args, **_: calls.append(tuple(args))):
                if fail:
                    with self.assertRaises(RuntimeError):
                        namespace.setup()
                    self.assertFalse(namespace.STATE.exists())
                else:
                    namespace.setup()
                    self.assertTrue(namespace.STATE.exists())
            return calls

    def test_isolated_routes_and_configuration(self):
        calls = self.perform_setup()
        ns, iface = namespace.NAMESPACE, namespace.INTERFACE
        move = ("ip", "link", "set", "dev", iface, "netns", ns)
        configure = ("ip", "netns", "exec", ns, "wg", "setconf", iface, "/dev/stdin")
        self.assertLess(calls.index(move), calls.index(configure))
        self.assertIn(("ip", "-n", ns, "route", "add", "default", "dev", iface), calls)
        for call in calls:
            if "route" in call or "address" in call:
                self.assertEqual(call[:3], ("ip", "-n", ns))
            self.assertNotIn("nmcli", call)
            self.assertNotIn("flush", call)

    def test_partial_setup_rolls_back_own_namespace(self):
        calls = self.perform_setup(fail=True)
        self.assertIn(("ip", "netns", "delete", namespace.NAMESPACE), calls)
        self.assertFalse(any("route" in call for call in calls))

    def test_bootstrap_restores_gate_even_if_control_probe_fails(self):
        calls = []
        state = {"peer": "test-public", "endpoint": "192.0.2.1:51820"}
        def command(*args, data=None):
            calls.append((args, data))
            return "test-public\t1"
        with patch.object(namespace, "command", side_effect=command), \
             patch.object(namespace, "routing", return_value=()), \
             patch.object(namespace, "host_reachable", return_value=True), \
             patch.object(namespace.subprocess, "run", side_effect=RuntimeError("probe failed")):
            with self.assertRaises(RuntimeError):
                namespace.bootstrap(state)
        removal, restoration = calls[-2:]
        self.assertEqual(removal[0][-2:], ("test-public", "remove"))
        self.assertEqual(restoration[0][-2:], ("preshared-key", "/dev/stdin"))
        self.assertEqual(len(namespace.base64.b64decode(restoration[1].strip())), 32)
        for args, _ in calls:
            self.assertEqual(args[:4], ("ip", "netns", "exec", namespace.NAMESPACE))


if __name__ == "__main__":
    unittest.main()
