import base64
import json
import unittest
from unittest.mock import MagicMock
from unittest.mock import patch

import sync_cloud_from_local as sync


class AtomicCloudReleaseTests(unittest.TestCase):
    def setUp(self):
        self.yaml = "proxies: []\n"
        self.rows = {"node": {"country": "SG", "stability_history": [{}, {}]}}
        self.blobs = {}
        self.calls = []
        self.parent = {"sha": "parent1", "tree": {"sha": "base-tree"}}
        self.commit_number = 0
        self.force_values = []

    def api(self, method, path, body=None, token=None):
        self.calls.append((method, path, body))
        self.assertEqual(token, "test-token")
        if method == "POST" and path.endswith("/git/blobs"):
            raw = base64.b64decode(body["content"])
            sha = "blob" + str(len(self.blobs))
            self.blobs[sha] = raw
            return 201, {"sha": sha}
        if method == "GET" and path.endswith("/git/ref/heads/main"):
            return 200, {"object": {"sha": "parent1"}}
        if method == "GET" and path.endswith("/git/commits/parent1"):
            return 200, self.parent
        if method == "POST" and path.endswith("/git/trees"):
            self.assertEqual(body["base_tree"], "base-tree")
            self.assertEqual({x["path"] for x in body["tree"]}, {
                "cloud-aggregate.yaml", "exit-audit-cache.json",
            })
            return 201, {"sha": "release-tree"}
        if method == "POST" and path.endswith("/git/commits"):
            self.commit_number += 1
            return 201, {"sha": f"release{self.commit_number}", "tree": body["tree"], "parents": body["parents"]}
        if method == "PATCH" and path.endswith("/git/refs/heads/main"):
            self.force_values.append(body["force"])
            return 200, {"object": {"sha": body["sha"]}}
        raise AssertionError((method, path))

    def test_yaml_and_evidence_share_one_non_forced_commit(self):
        with patch.object(sync, "github_token", return_value="test-token"), patch.object(sync, "gh_api", side_effect=self.api):
            commit = sync.push_atomic_release(self.yaml, self.rows, {"total_inline_nodes": 1})
        self.assertEqual(commit, "release1")
        self.assertEqual(self.force_values, [False])
        self.assertEqual(self.blobs["blob0"], self.yaml.encode())
        self.assertEqual(json.loads(self.blobs["blob1"]), self.rows)
        commit_calls = [x for x in self.calls if x[0] == "POST" and x[1].endswith("/git/commits")]
        self.assertEqual(len(commit_calls), 1)

    def test_concurrent_ref_update_retries_without_force(self):
        attempts = [0]
        original = self.api

        def flaky(method, path, body=None, token=None):
            if method == "PATCH" and path.endswith("/git/refs/heads/main"):
                attempts[0] += 1
                if attempts[0] == 1:
                    self.force_values.append(body["force"])
                    raise RuntimeError("non-fast-forward")
            return original(method, path, body, token)

        with patch.object(sync, "github_token", return_value="test-token"), patch.object(sync, "gh_api", side_effect=flaky), patch.object(sync.time, "sleep"):
            commit = sync.push_atomic_release(self.yaml, self.rows, {"total_inline_nodes": 1})
        self.assertEqual(commit, "release2")
        self.assertEqual(self.force_values, [False, False])

    def test_testingcf_is_observed_not_assumed_purged(self):
        response = MagicMock()
        response.read.return_value = b"cached-yaml"
        response.headers = {"Age": "17805", "cf-cache-status": "HIT"}
        context = MagicMock()
        context.__enter__.return_value = response
        context.__exit__.return_value = False
        with patch.object(sync.urllib.request, "urlopen", return_value=context):
            status = sync.public_cache_status()
        self.assertEqual(set(status), {"raw", "cdn", "testingcf"})
        self.assertEqual(status["testingcf"]["age"], "17805")
        self.assertTrue(status["testingcf"]["cache_status_known_only"])
        self.assertNotIn("purged", status["testingcf"])


if __name__ == "__main__":
    unittest.main()
