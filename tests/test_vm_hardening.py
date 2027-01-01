"""Static checks of the security-review additions to the VM files: no bind rule in the program units
(it would do nothing on Ubuntu 24.04 and make every upgrade ask for a desktop restart), the sshd
rule for program accounts, and the Chromium upgrade on re-provision."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

VM = Path(__file__).resolve().parent.parent / "vm"
PROVISION = VM / "provision.sh"
BASH = shutil.which("bash")
GPG = shutil.which("gpg")


def directives(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text().splitlines() if line.strip() and not line.lstrip().startswith("#")]


class UnitTests(unittest.TestCase):
    def test_program_units_carry_no_bind_rule(self):
        """SocketBindDeny= needs systemd built with BPF_FRAMEWORK; Ubuntu 24.04's is not, so the
        lines were accepted and ignored. Any change to these two files makes provision.sh tell the
        user to restart every desktop (closing their browsers), for nothing. The local model port
        is guarded by the server (portguard.py) instead."""
        for name in ("cybertron-programd@.service", "cybertron-desktop@.service"):
            self.assertNotIn("SocketBindDeny", (VM / "systemd" / name).read_text(), name)

    def test_server_unit_is_not_restricted(self):
        text = (VM / "systemd" / "cybertron.service").read_text()
        self.assertNotIn("SocketBindDeny", text)


class ProvisionTests(unittest.TestCase):
    def setUp(self):
        self.text = (VM / "provision.sh").read_text()

    def test_chromium_source_is_named_plainly(self):
        self.assertIn("Chromium comes from the third-party ppa:xtradeb/apps (only chromium is taken from it; "
                      "--browser none skips it)", self.text)

    def test_reprovision_upgrades_chromium_from_the_ppa_only(self):
        body = re.search(r"\nupgrade_chromium_ppa\(\) \{\n(.*?)\n\}\n", self.text, re.S)
        self.assertIsNotNone(body)
        body = body.group(1)
        self.assertRegex(body, r"timeout \d+ apt-get [^\n]*\\\n[^\n]* update ")
        self.assertIn("Dir::Etc::sourceparts=-", body)
        self.assertIn("APT::Get::List-Cleanup=0", body)
        self.assertRegex(body, r"timeout \d+ apt-get .*install .*--only-upgrade .*chromium")
        self.assertNotRegex(body, r"\b(exit|die)\b")         # never fatal
        self.assertIn("upgrade_chromium_ppa", self.text.replace(body, ""))

    def test_program_accounts_cannot_log_in_over_ssh(self):
        self.assertIn("DenyGroups cybertron-programs", self.text)
        self.assertIn("/etc/ssh/sshd_config.d/50-cybertron.conf", self.text)
        self.assertIn("sshd -t", self.text)

    def test_chrome_key_is_verified_and_scoped(self):
        self.assertIn("https://www.google.com/linuxrepositories/", self.text)
        self.assertIn("EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796", self.text)
        self.assertIn("4CCA1EAF950CEE4AB83976DCA040830F7FAC5991", self.text)
        self.assertIn("CHROME_KEYRING=/etc/apt/keyrings/google-chrome.gpg", self.text)
        self.assertIn("signed-by=${CHROME_KEYRING}", self.text)
        self.assertIn("google_chrome_key_ok", self.text)
        self.assertIn("mktemp -d", self.text)
        self.assertIn("apt-get download google-chrome-stable", self.text)
        self.assertNotIn("/tmp/google-chrome-stable_current_amd64.deb", self.text)
        self.assertNotIn("/etc/apt/trusted.gpg.d/google-chrome.gpg", self.text.replace(
            "CHROME_OLD_TRUSTED=/etc/apt/trusted.gpg.d/google-chrome.gpg", ""))
        self.assertIn("sudo-allow", self.text)
        self.assertIn("$ETC_DIR/sudo-allow", self.text)


@unittest.skipUnless(BASH and GPG, "bash and gpg are required")
class ChromeAptKeyTests(unittest.TestCase):
    """Run the chrome_apt helpers from provision.sh against a temp directory."""

    @classmethod
    def setUpClass(cls):
        text = PROVISION.read_text()
        match = re.search(r"# >>> chrome_apt\n(.*?)# <<< chrome_apt\n", text, re.S)
        assert match, "chrome_apt markers missing in provision.sh"
        cls.block = match.group(1)

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="ct-chrome-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.keyring = self.tmp / "keyrings" / "google-chrome.gpg"
        self.source = self.tmp / "google-chrome.list"
        self.deb822 = self.tmp / "google-chrome.sources"
        self.old = self.tmp / "trusted.gpg.d" / "google-chrome.gpg"
        self.old.parent.mkdir()

    def run_helpers(self, body, timeout=30):
        script = "\n".join([
            "set -Eeuo pipefail",
            'warn() { printf "WARNING: %s\\n" "$*" >&2; }',
            self.block,
            'CHROME_KEYRING="$1"',
            'CHROME_SOURCE_LIST="$2"',
            'CHROME_SOURCE_DEB822="$3"',
            'CHROME_OLD_TRUSTED="$4"',
            body,
        ])
        return subprocess.run(
            [BASH, "-c", script, "chrome-apt", str(self.keyring), str(self.source),
             str(self.deb822), str(self.old)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout,
        )

    def fetch_google_key(self):
        dest = self.tmp / "linux_signing_key.pub"
        proc = subprocess.run(
            ["curl", "-fsSL", "--retry", "3", "-o", str(dest),
             "https://dl.google.com/linux/linux_signing_key.pub"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
        )
        if proc.returncode != 0 or not dest.is_file() or dest.stat().st_size == 0:
            self.skipTest("could not fetch Google's signing key")
        return dest

    def make_impostor_key(self):
        home = self.tmp / "gnupg"
        home.mkdir()
        os.chmod(home, 0o700)
        env = {**os.environ, "GNUPGHOME": str(home)}
        subprocess.run(
            ["gpg", "--batch", "--passphrase", "", "--quick-gen-key",
             "Impostor <impostor@example.com>", "default", "default", "never"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=30,
        )
        dest = self.tmp / "impostor.pub"
        exported = subprocess.run(
            ["gpg", "--batch", "--armor", "--export", "Impostor <impostor@example.com>"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=15,
        )
        dest.write_bytes(exported.stdout)
        return dest

    def test_google_key_matches_published_fingerprint(self):
        key = self.fetch_google_key()
        proc = subprocess.run(
            [BASH, "-c", "\n".join([
                "set -Eeuo pipefail",
                self.block,
                'google_chrome_key_ok "$1"',
            ]), "chrome-apt", str(key)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_impostor_and_mixed_keys_are_refused(self):
        google = self.fetch_google_key()
        fake = self.make_impostor_key()
        mixed = self.tmp / "mixed.pub"
        mixed.write_bytes(google.read_bytes() + fake.read_bytes())
        for path in (fake, mixed, self.tmp / "empty.pub"):
            if path.name == "empty.pub":
                path.write_text("")
            proc = subprocess.run(
                [BASH, "-c", "\n".join([
                    "set -Eeuo pipefail",
                    self.block,
                    'google_chrome_key_ok "$1"',
                ]), "chrome-apt", str(path)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=20,
            )
            self.assertNotEqual(proc.returncode, 0, path.name)

    def test_migrate_moves_the_old_trusted_key_into_a_scoped_keyring(self):
        key = self.fetch_google_key()
        dearmored = subprocess.run(
            ["gpg", "--batch", "--yes", "--dearmor", "--output", str(self.old), str(key)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
        )
        self.assertEqual(dearmored.returncode, 0, dearmored.stderr)
        self.source.write_text("deb [arch=amd64] https://dl.google.com/linux/chrome/deb/ stable main\n")
        proc = self.run_helpers("migrate_chrome_apt_trust")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(self.keyring.is_file())
        self.assertFalse(self.old.exists())
        self.assertIn("signed-by=%s" % self.keyring, self.source.read_text())
        check = subprocess.run(
            [BASH, "-c", "\n".join([
                "set -Eeuo pipefail",
                self.block,
                'google_chrome_key_ok "$1"',
            ]), "chrome-apt", str(self.keyring)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=20,
        )
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_migrate_drops_an_old_key_with_the_wrong_fingerprint(self):
        fake = self.make_impostor_key()
        subprocess.run(
            ["gpg", "--batch", "--yes", "--dearmor", "--output", str(self.old), str(fake)],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15,
        )
        proc = self.run_helpers("migrate_chrome_apt_trust")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(self.old.exists())
        self.assertFalse(self.keyring.exists())
        self.assertIn("fingerprint mismatch", proc.stderr)


if __name__ == "__main__":
    unittest.main()


class DocsTests(unittest.TestCase):
    """What the docs tell the user matches what they see."""

    def test_local_model_troubleshooting_names_the_error_users_get(self):
        # The link stays while Ollama is closed: sshd takes the request and drops it, so the
        # model request fails with "Server disconnected", not "connection refused".
        guide = VM.parent / "mac" / "README.md"
        if not guide.is_file():
            self.skipTest("no macOS launcher in this checkout")
        mac = guide.read_text()
        row = next(line for line in mac.splitlines() if line.startswith("| A program using the local model fails"))
        self.assertIn("Server disconnected", row)
        self.assertIn("linked, Ollama is not running", row)
        self.assertIn("Server disconnected", (VM.parent / "README.md").read_text())

    def test_home_network_note_does_not_promise_more_than_an_update_does(self):
        readme = (VM.parent / "README.md").read_text()
        start = readme.index("- **Programs cannot reach your home or office network.**")
        note = readme[start:readme.index("\n- **", start + 1)]
        self.assertIn("nothing needs restarting", note)
        # ... which holds because the program units are unchanged (see UnitTests), so provision.sh
        # does not print its "restart the desktops" warning.
        self.assertIn("this update changes the sandbox of the program desktops", (VM / "provision.sh").read_text())
