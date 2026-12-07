from pathlib import Path
import pwd
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import inventory


class FleetRouteTest(unittest.TestCase):
    user = pwd.getpwuid(os.geteuid()).pw_name

    def route(self, *, host="login01.site.test", user=None, port="22", extras="", site=None):
        config = f"user {user or self.user}\nhostname {host}\nport {port}\n{extras}"
        result = subprocess.CompletedProcess([], 0, stdout=config)
        with patch.object(inventory.socket, "gethostname", return_value="login01.site.test"), \
                patch.object(inventory.subprocess, "run", return_value=result) as get:
            route = inventory.fleet_route("login01", site or {"host": "cluster-alias"})
            command, options = get.call_args
            self.assertEqual(command[0], ["ssh", "-G"] + inventory.ssh_options() +
                             [(site or {}).get("host", "cluster-alias")])
            self.assertIsNotNone(options.get("timeout"))
        return route

    def test_effective_local_names_and_alias_display(self):
        for host in ("login01", "LOGIN01.SITE.TEST.", "localhost", "::1", "127.7.5.3"):
            with self.subTest(host=host):
                local, display = self.route(host=host)
                self.assertTrue(local)
                for part in ("cluster-alias", "HostName " + host, "User " + self.user, "Port 22"):
                    self.assertIn(part, display)

    def test_remote_boundaries_and_private_options(self):
        for opts in ({"host": "login02.site.test"}, {"host": "login01.other.test"},
                     {"host": "192.0.2.42"}, {"user": self.user + "-other"}, {"port": "2222"},
                     {"extras": "proxyjump private-gateway"}, {"extras": "proxycommand private-command"},
                     {"site": {"host": "cluster-alias", "transport": "ssh"}}):
            with self.subTest(opts=opts):
                local, display = self.route(**opts)
                self.assertFalse(local)
                self.assertNotIn("private-", display)
        self.assertNotIn("sensitive", self.route(extras="identityfile /sensitive/file")[1])

    def test_explicit_local_works_without_openssh(self):
        with patch.object(inventory.subprocess, "run") as get:
            self.assertTrue(inventory.fleet_route("unknown-id", {"transport": "local"})[0])
            get.assert_not_called()

    def test_unavailable_or_incomplete_ssh_settings_default_to_ssh(self):
        for response in (FileNotFoundError(), subprocess.TimeoutExpired(["ssh"], 3),
                         subprocess.CompletedProcess([], 1, stdout="raw-private-diagnostic"),
                         subprocess.CompletedProcess([], 0, stdout="hostname private-unverified\n")):
            with self.subTest(response=response):
                with patch.object(inventory.subprocess, "run") as get:
                    if isinstance(response, Exception):
                        get.side_effect = response
                    else:
                        get.return_value = response
                    local, display = inventory.fleet_route("other", {"host": "localhost"})
                self.assertFalse(local)
                self.assertIn("localhost", display)
                self.assertNotIn("private", display)

    def test_short_kernel_hostname_checks_only_plausible_fqdn(self):
        with patch.object(inventory.socket, "gethostname", return_value="login01"), \
                patch.object(inventory.subprocess, "run") as lookup:
            self.assertFalse(inventory.local_destination("unrelated.site.test"))
            self.assertTrue(inventory.local_destination("login01"))
            lookup.assert_not_called()
            lookup.return_value = subprocess.CompletedProcess([], 0, stdout="login01.site.test\n")
            self.assertTrue(inventory.local_destination("login01.site.test"))
            self.assertFalse(inventory.local_destination("login01.other.test"))
            lookup.side_effect = subprocess.TimeoutExpired([], 2)
            self.assertFalse(inventory.local_destination("login01.site.test"))
