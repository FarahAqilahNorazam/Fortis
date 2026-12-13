import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import soc_brief


class TestSocBriefEnhancement(unittest.TestCase):
    def test_command_detection(self):
        self.assertTrue(soc_brief.is_soc_brief_request("/brief"))
        self.assertTrue(soc_brief.is_soc_brief_request("/brief focus on ransomware"))
        self.assertTrue(soc_brief.is_soc_brief_request("/soc-brief"))
        self.assertFalse(soc_brief.is_soc_brief_request("generate a pdf report"))
        self.assertFalse(soc_brief.is_soc_brief_request("Explain CVE-2024-3094"))

    def test_deterministic_cve_extraction(self):
        turns = [
            {"role": "user", "content": "Check CVE-2024-3094 and CVE-2021-44228 on our edge servers."},
            {"role": "assistant", "content": "Also review CVE-9999-0001 and cve-2024-3094."},
        ]
        verified, unverified = soc_brief.extract_session_cves(turns)
        verified_ids = [c["cve_id"] for c in verified]
        self.assertEqual(verified_ids, ["CVE-2024-3094", "CVE-2021-44228"])
        self.assertEqual(unverified, ["CVE-9999-0001"])
        self.assertEqual(verified[0]["vendor"], "XZ Utils")

    def test_generate_soc_brief_and_fallback(self):
        turns = [
            {"role": "user", "content": "Investigate CVE-2024-6387 OpenSSH exposure."},
            {"role": "assistant", "content": "OpenSSH regreSSHion requires immediate patching."},
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(soc_brief.settings, "report_dir", tmpdir), \
                 patch.object(soc_brief.store, "get_engagement", return_value={"name": "SOC Demo", "client_name": "Acme Corp"}), \
                 patch.object(soc_brief.store, "get_chat_history", return_value=turns), \
                 patch.object(soc_brief, "chat", new=AsyncMock(return_value=json.dumps({
                     "executive_summary": "Critical OpenSSH vulnerability CVE-2024-6387 was identified during triage.",
                     "incident_scope": "External SSH-facing Linux hosts.",
                     "soc_actions": ["Patch OpenSSH immediately", "Restrict port 22 via firewall"],
                     "grounded_frameworks": ["CIS Control 7: Continuous Vulnerability Management"],
                 }))):
                result = asyncio.run(soc_brief.generate_soc_brief("eng_01"))

            self.assertFalse(result["empty"])
            self.assertEqual(result["verified_cve_count"], 1)
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, result["md_filename"])))
            self.assertTrue(os.path.isfile(os.path.join(tmpdir, result["html_filename"])))


if __name__ == "__main__":
    unittest.main()