import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture_184_snapshot as cap


class TestCapture184Snapshot(unittest.TestCase):
    def test_consistent_account_and_name_anonymization(self) -> None:
        raw = {
            "/api/v1/shared-access/observations?limit=50": {
                "items": [
                    {
                        "observation_id": "obs-1",
                        "account_id": "2023010018",
                        "ip": "10.184.12.34",
                        "mac": "aa:bb:cc:dd:ee:ff",
                        "brand": "Xiaomi",
                        "user": {"username": "2023010018", "name": "张同学"},
                    }
                ]
            },
            "/api/v1/shared-access/reviews/2023010018": {
                "account_id": "2023010018",
                "summary": "账号 2023010018（张同学）在 10.184.12.34 存在路由器共享",
                "ip": "10.184.12.34",
            },
            "/api/v1/policies": {
                "items": [
                    {"policy_id": "pol-1", "name": "宿舍区终端配额策略"}
                ]
            },
        }

        snap = cap.build_anonymized_snapshot(raw, "unit-test")
        endpoints = snap["endpoints"]

        # 账号与姓名被一致性替换
        obs = endpoints["/api/v1/shared-access/observations?limit=50"]["body"]["items"][0]
        self.assertEqual(obs["account_id"], "user_001")
        self.assertEqual(obs["user"]["username"], "user_001")
        self.assertEqual(obs["user"]["name"], "演示用户001")

        # IP、MAC、品牌、策略名保持原样
        self.assertEqual(obs["ip"], "10.184.12.34")
        self.assertEqual(obs["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(obs["brand"], "Xiaomi")
        pol = endpoints["/api/v1/policies"]["body"]["items"][0]
        self.assertEqual(pol["name"], "宿舍区终端配额策略")

        # 详情路由键与文本中的账号/姓名同步一致替换
        self.assertIn("/api/v1/shared-access/reviews/user_001", endpoints)
        review = endpoints["/api/v1/shared-access/reviews/user_001"]["body"]
        self.assertEqual(review["account_id"], "user_001")
        self.assertIn("user_001", review["summary"])
        self.assertIn("演示用户001", review["summary"])
        self.assertNotIn("2023010018", review["summary"])
        self.assertNotIn("张同学", review["summary"])
        self.assertIn("10.184.12.34", review["summary"])


if __name__ == "__main__":
    unittest.main()
