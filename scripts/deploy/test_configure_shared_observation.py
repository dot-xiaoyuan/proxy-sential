import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "configure-shared-observation.py"


class ConfigureSharedObservationTest(unittest.TestCase):
    def test_generates_capture_scope_and_shared_access_config_from_identity_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "opt" / "proxy-sentinel"
            cfg_dir = root / "config"
            cfg_dir.mkdir(parents=True)
            identity_file = cfg_dir / "identity-sources.json"
            identity_file.write_text(
                json.dumps(
                    {
                        "schema_version": "identity-sources/v1",
                        "sources": [
                            {
                                "source": "ncu-srun4k",
                                "sensor_id": "ncu-auth-redis",
                                "campus_id": "ncu",
                                "access_domain": "campus-auth",
                                "reconcile_interval_seconds": 1800,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            runtime_env = cfg_dir / "runtime.env"
            runtime_env.write_text("PROXY_SENTINEL_SENSOR_ID='anti-proxy-219'\n", encoding="utf-8")

            systemd_dir = Path(tmp) / "systemd"
            systemd_dir.mkdir(parents=True)
            (systemd_dir / "proxy-sentinel-device-signal.service").write_text(
                "[Service]\nExecStart=/opt/proxy-sentinel/current/bin/proxy-sentinel device-signal run --interface enp3s0f3 --sensor-id anti-proxy-219 --output /opt/proxy-sentinel/data/device-signals/ttl.jsonl --bucket 30s\n",
                encoding="utf-8",
            )
            (systemd_dir / "proxy-sentinel-handshake-signal.service").write_text(
                "[Service]\nExecStart=/opt/proxy-sentinel/current/bin/proxy-sentinel device-signal run \\\n  --interface enp3s0f3 \\\n  --sensor-id anti-proxy-219 \\\n  --handshake-only\n",
                encoding="utf-8",
            )
            (systemd_dir / "proxy-sentinel-ingest.service").write_text(
                "[Service]\nExecStart=/opt/proxy-sentinel/current/bin/proxy-sentinel ingest run --sensor-id anti-proxy-219 --handshake-signals /opt/proxy-sentinel/data/device-signals/handshake.jsonl\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--root",
                    str(root),
                    "--sensor-id",
                    "anti-proxy-219",
                    "--interface",
                    "enp3s0f3",
                    "--health-bridge-id",
                    "ncu-legacy-4k",
                    "--runtime-env",
                    str(runtime_env),
                    "--apply-systemd",
                    "--enable-router-prober",
                    "--systemd-dir",
                    str(systemd_dir),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            summary = json.loads(proc.stdout)
            self.assertTrue(summary["shared_observation_enabled"])
            self.assertEqual(summary["campus_id"], "ncu")
            self.assertEqual(summary["access_domain"], "mirror")
            self.assertEqual(summary["collector_instance_id"], "anti-proxy-219-collector")

            scope = json.loads((cfg_dir / "capture-scope.json").read_text(encoding="utf-8"))
            self.assertEqual(scope["schema_version"], "capture-scope/v1")
            self.assertEqual(scope["sensor_id"], "anti-proxy-219")
            self.assertEqual(scope["collector_instance_id"], "anti-proxy-219-collector")
            self.assertEqual(scope["campus_id"], "ncu")
            self.assertEqual(scope["access_domain"], "mirror")
            self.assertEqual(scope["interface_name"], "enp3s0f3")

            shared = json.loads((cfg_dir / "shared-access-sources.json").read_text(encoding="utf-8"))
            self.assertEqual(shared["schema_version"], "shared-access-sources/v1")
            self.assertEqual(len(shared["sources"]), 2)
            self.assertEqual(len(shared["identity_mappings"]), 1)
            mapping = shared["identity_mappings"][0]
            self.assertEqual(mapping["identity_source"], "ncu-srun4k")
            self.assertEqual(mapping["identity_sensor_id"], "ncu-auth-redis")
            self.assertEqual(mapping["identity_campus_id"], "ncu")
            self.assertEqual(mapping["identity_access_domain"], "campus-auth")
            self.assertEqual(mapping["health_bridge_id"], "ncu-legacy-4k")

            env_text = runtime_env.read_text(encoding="utf-8")
            self.assertIn("PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED=true", env_text)
            self.assertIn("PROXY_SENTINEL_DEVICE_SIGNAL_ROUTER_ONLY=true", env_text)
            self.assertIn("PROXY_SENTINEL_MANAGE_ROUTER_PROBER=true", env_text)
            self.assertIn(f"PROXY_SENTINEL_SHARED_ACCESS_CONFIG={cfg_dir / 'shared-access-sources.json'}", env_text)
            self.assertIn(f"PROXY_SENTINEL_CAPTURE_SCOPE_CONFIG={cfg_dir / 'capture-scope.json'}", env_text)

            for name in (
                "proxy-sentinel-device-signal.service",
                "proxy-sentinel-handshake-signal.service",
                "proxy-sentinel-ingest.service",
            ):
                unit_text = (systemd_dir / name).read_text(encoding="utf-8")
                self.assertIn("--capture-scope-config", unit_text)
                self.assertIn("--collector-instance-id anti-proxy-219-collector", unit_text)
            dev_sig_text = (systemd_dir / "proxy-sentinel-device-signal.service").read_text(encoding="utf-8")
            self.assertIn("--router-protocols-only", dev_sig_text)
            self.assertIn("--bucket 5s", dev_sig_text)
            handshake_text = (systemd_dir / "proxy-sentinel-handshake-signal.service").read_text(encoding="utf-8")
            self.assertIn("Environment=PROXY_SENTINEL_HANDSHAKE_CAPTURE_V2=true", handshake_text)
            ingest_text = (systemd_dir / "proxy-sentinel-ingest.service").read_text(encoding="utf-8")
            self.assertIn("--router-probe-signals", ingest_text)
            prober_unit = systemd_dir / "proxy-sentinel-router-prober.service"
            self.assertTrue(prober_unit.is_file())
            self.assertIn("router-prober run", prober_unit.read_text(encoding="utf-8"))

            # 再次运行应保持幂等且保留原 valid_from
            first_valid_from = scope["valid_from"]
            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--root",
                    str(root),
                    "--sensor-id",
                    "anti-proxy-219",
                    "--interface",
                    "enp3s0f3",
                    "--health-bridge-id",
                    "ncu-legacy-4k",
                    "--runtime-env",
                    str(runtime_env),
                    "--apply-systemd",
                    "--systemd-dir",
                    str(systemd_dir),
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            scope_again = json.loads((cfg_dir / "capture-scope.json").read_text(encoding="utf-8"))
            self.assertEqual(scope_again["valid_from"], first_valid_from)

    def test_without_identity_sources_only_generates_capture_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "opt" / "proxy-sentinel"
            (root / "config").mkdir(parents=True)
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--root",
                    str(root),
                    "--sensor-id",
                    "campus-node-01",
                    "--interface",
                    "ens1f1",
                    "--print-env",
                ],
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertTrue((root / "config" / "capture-scope.json").is_file())
            self.assertFalse((root / "config" / "shared-access-sources.json").exists())
            self.assertIn("PROXY_SENTINEL_CAPTURE_SCOPE_CONFIG=", proc.stdout)
            self.assertNotIn("PROXY_SENTINEL_SHARED_OBSERVATION_ENABLED", proc.stdout)


if __name__ == "__main__":
    unittest.main()
