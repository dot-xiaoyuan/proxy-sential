from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

PLATFORM_LIB = Path(__file__).resolve().parent / "platform-lib.sh"
HASH64 = "a" * 64


def run_bash(script: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        ["bash", "-euo", "pipefail", "-c", f'source "{PLATFORM_LIB}"\n{script}'],
        env=merged_env,
        capture_output=True,
        text=True,
    )


class PlatformLibTests(unittest.TestCase):
    def test_supported_linux_distros(self) -> None:
        cases = [
            ('ID="openEuler"\n', True),
            ('ID=ubuntu\nID_LIKE=debian\n', True),
            ('ID=debian\n', True),
            ('ID="rocky"\nID_LIKE="rhel centos fedora"\n', True),
            ('ID="almalinux"\nID_LIKE="rhel centos fedora"\n', True),
            ('ID="kylin"\nID_LIKE="ubuntu debian"\n', True),
            ('ID="anolis"\nID_LIKE="rhel fedora centos"\n', True),
            ('ID="alpine"\n', False),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, (content, expected_ok) in enumerate(cases):
                os_rel = Path(tmp) / f"os-release-{idx}"
                os_rel.write_text(content, encoding="utf-8")
                res = run_bash(f'ps_check_supported_linux "{os_rel}" x86_64 Linux')
                if expected_ok:
                    self.assertEqual(res.returncode, 0, msg=f"expected pass for {content!r}: {res.stderr}")
                else:
                    self.assertNotEqual(res.returncode, 0, msg=f"expected fail for {content!r}")

    def test_allow_any_linux_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os_rel = Path(tmp) / "os-release"
            os_rel.write_text('ID="customlinux"\n', encoding="utf-8")
            res = run_bash(
                f'ps_check_supported_linux "{os_rel}" x86_64 Linux',
                env={"PROXY_SENTINEL_ALLOW_ANY_LINUX": "true"},
            )
            self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_rejects_wrong_arch_or_kernel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os_rel = Path(tmp) / "os-release"
            os_rel.write_text('ID=ubuntu\n', encoding="utf-8")
            self.assertNotEqual(run_bash(f'ps_check_supported_linux "{os_rel}" aarch64 Linux').returncode, 0)
            self.assertNotEqual(run_bash(f'ps_check_supported_linux "{os_rel}" x86_64 Darwin').returncode, 0)
            ok_arm = run_bash(
                f'ps_check_supported_linux "{os_rel}" aarch64 Linux',
                env={"PROXY_SENTINEL_TARGET_ARCH": "aarch64"},
            )
            self.assertEqual(ok_arm.returncode, 0, msg=ok_arm.stderr)

    def test_validate_storage_image_any_registry(self) -> None:
        valid_online = [
            f"srun-docker.pkg.coding.net/dpi/image/postgres@sha256:{HASH64}",
            f"docker.io/library/postgres@sha256:{HASH64}",
            f"harbor.campus.local:5000/infra/clickhouse-server@sha256:{HASH64}",
            f"harbor.campus.local:5000/infra/clickhouse-server:24.8@sha256:{HASH64}",
            f"postgres:18.4@sha256:{HASH64}",
            f"postgres@sha256:{HASH64}",
        ]
        for image in valid_online:
            res = run_bash(f'ps_validate_storage_image "{image}" false')
            self.assertEqual(res.returncode, 0, msg=f"expected valid online image {image}: {res.stderr}")

        invalid_online = [
            "postgres:latest",
            f"postgres:latest@sha256:{HASH64}",
            "postgres:18.4",
            f"postgres:airgap-{HASH64}",
        ]
        for image in invalid_online:
            res = run_bash(f'ps_validate_storage_image "{image}" false')
            self.assertNotEqual(res.returncode, 0, msg=f"expected invalid online image {image}")

        valid_offline = [
            f"srun-docker.pkg.coding.net/dpi/image/postgres:airgap-{HASH64}",
            f"harbor.campus.local:5000/infra/clickhouse:airgap-{HASH64}",
            f"postgres:airgap-{HASH64}",
        ]
        for image in valid_offline:
            res = run_bash(f'ps_validate_storage_image "{image}" true')
            self.assertEqual(res.returncode, 0, msg=f"expected valid offline image {image}: {res.stderr}")

    def test_resource_profile_auto_and_override(self) -> None:
        script = (
            'unset POSTGRES_CPUS POSTGRES_MEMORY POSTGRES_SHARED_BUFFERS POSTGRES_EFFECTIVE_CACHE_SIZE CLICKHOUSE_CPUS CLICKHOUSE_MEMORY\n'
            'ps_apply_resource_profile auto 8\n'
            'echo "$PROXY_SENTINEL_EFFECTIVE_RESOURCE_PROFILE|$POSTGRES_MEMORY|$POSTGRES_SHARED_BUFFERS|$CLICKHOUSE_CPUS|$CLICKHOUSE_MEMORY"'
        )
        res = run_bash(script)
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(res.stdout.strip(), "small|2g|512MB|2.0|4g")

        res_med = run_bash(script.replace("auto 8", "auto 24"))
        self.assertEqual(res_med.stdout.strip(), "medium|4g|1GB|4.0|8g")

        res_30 = run_bash(script.replace("auto 8", "auto 30"))
        self.assertEqual(res_30.stdout.strip(), "large|6g|3GB|8.0|12g")

        res_large = run_bash(script.replace("auto 8", "auto 64"))
        self.assertEqual(res_large.stdout.strip(), "large|6g|3GB|8.0|12g")

        preserve = (
            'export POSTGRES_MEMORY=10g CLICKHOUSE_MEMORY=24g\n'
            'unset POSTGRES_CPUS POSTGRES_SHARED_BUFFERS POSTGRES_EFFECTIVE_CACHE_SIZE CLICKHOUSE_CPUS\n'
            'ps_apply_resource_profile small 8\n'
            'echo "$POSTGRES_MEMORY|$CLICKHOUSE_MEMORY|$POSTGRES_SHARED_BUFFERS"'
        )
        res_preserve = run_bash(preserve)
        self.assertEqual(res_preserve.returncode, 0, msg=res_preserve.stderr)
        self.assertEqual(res_preserve.stdout.strip(), "10g|24g|512MB")

    def test_normalize_interfaces_single_and_multi(self) -> None:
        res_single = run_bash('ps_normalize_interfaces "bond0"')
        self.assertEqual(res_single.returncode, 0, msg=res_single.stderr)
        self.assertEqual(res_single.stdout.strip(), "bond0")

        res_multi = run_bash('ps_normalize_interfaces "enp8s0f2, enp8s0f0, enp8s0f1, enp8s0f0"')
        self.assertEqual(res_multi.returncode, 0, msg=res_multi.stderr)
        self.assertEqual(res_multi.stdout.strip(), "enp8s0f0,enp8s0f1,enp8s0f2")

        for bad in ["", " ", "eth0,", ",eth1", "eth0,,eth1", "eth0;id", "eth 0"]:
            res_bad = run_bash(f'ps_normalize_interfaces "{bad}"')
            self.assertNotEqual(res_bad.returncode, 0, msg=f"expected invalid interface {bad!r} to fail")


if __name__ == "__main__":
    unittest.main()
