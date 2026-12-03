from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

DEPLOY_DIR = Path(__file__).resolve().parent
REPO_ROOT = DEPLOY_DIR.parent.parent
INSTALL_OPENEULER = DEPLOY_DIR / "install-openeuler.sh"
INSTALL_AIRGAP = DEPLOY_DIR / "install-airgap-openeuler.sh"
BUILD_AIRGAP = DEPLOY_DIR / "build-airgap-bundle.sh"
CTL_SCRIPT = DEPLOY_DIR / "proxy-sentinelctl"
PLATFORM_LIB = DEPLOY_DIR / "platform-lib.sh"
SHARED_LOGROTATE_UNIT = REPO_ROOT / "deploy" / "systemd" / "proxy-sentinel-shared-logrotate.service"


class InstallScriptContractTests(unittest.TestCase):
    """验证一键安装脚本的语法、握手与 Zeek DHCP 采集联动、内核缓冲与指纹库导入约定。"""

    def test_shell_scripts_syntax_valid(self) -> None:
        for script in (INSTALL_OPENEULER, INSTALL_AIRGAP, BUILD_AIRGAP, CTL_SCRIPT, PLATFORM_LIB):
            result = subprocess.run(
                ["bash", "-n", str(script)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                result.returncode,
                0,
                msg=f"{script.name} 存在语法错误: {result.stderr}",
            )

    def test_install_openeuler_enables_handshake_signal_and_sysctl(self) -> None:
        content = INSTALL_OPENEULER.read_text(encoding="utf-8")

        # 握手采集默认与 device-signal 联动，并注入 ingest --handshake-signals
        self.assertIn(
            'manage_handshake_signals="${PROXY_SENTINEL_MANAGE_HANDSHAKE_SIGNALS:-$manage_device_signals}"',
            content,
        )
        self.assertIn(
            "append_ingest_source PROXY_SENTINEL_HANDSHAKE_SIGNAL_PATH --handshake-signals",
            content,
        )
        self.assertIn(
            "cat > /etc/systemd/system/proxy-sentinel-handshake-signal.service <<EOF",
            content,
        )
        self.assertIn(
            "--handshake-only --interface $interface",
            content,
        )
        # 单元备份、人工单元保护、回退和启停均覆盖 handshake-signal
        self.assertIn("proxy-sentinel-handshake-signal.service", content)
        self.assertGreaterEqual(
            content.count("proxy-sentinel-handshake-signal.service"),
            10,
            msg="proxy-sentinel-handshake-signal.service 应同时覆盖备份、site_units、回退、启停与重启",
        )

        # 自动部署并生效抓包内核接收缓冲 sysctl
        self.assertIn("90-proxy-sentinel-capture-rmem.conf", content)
        self.assertIn(
            "sysctl -p /etc/sysctl.d/90-proxy-sentinel-capture-rmem.conf",
            content,
        )

        # 握手日志轮转模板写入托管目录并清理旧 /etc/logrotate.d 副本
        self.assertIn("$packet_logrotate_dir/proxy-sentinel-handshake-signals", content)
        self.assertIn("/etc/logrotate.d/proxy-sentinel-handshake-signals", content)

    def test_install_openeuler_supports_full_fingerprint_bundle_without_persisting_temp_path(self) -> None:
        content = INSTALL_OPENEULER.read_text(encoding="utf-8")
        self.assertIn(
            'fingerprint_bundle_path="${PROXY_SENTINEL_DEVICE_FINGERPRINT_BUNDLE:-}"',
            content,
        )
        self.assertIn(
            'device-fingerprint verify --bundle "$fingerprint_bundle_path"',
            content,
        )
        self.assertIn(
            'device-fingerprint install --bundle "$fingerprint_bundle_path"',
            content,
        )
        # 临时导入路径不得持久化进 runtime.env，避免后续升级找不到已清理的临时文件
        self.assertIn("DEVICE_FINGERPRINT_BUNDLE|", content)
        self.assertNotIn("PROXY_SENTINEL_DEVICE_FINGERPRINT_BUNDLE='%s'", content)

    def test_shared_logrotate_unit_includes_handshake_signals(self) -> None:
        unit_content = SHARED_LOGROTATE_UNIT.read_text(encoding="utf-8")
        self.assertIn(
            "/opt/proxy-sentinel/config/logrotate/proxy-sentinel-handshake-signals",
            unit_content,
        )

    def test_airgap_installer_passes_handshake_and_fingerprint_bundle(self) -> None:
        content = INSTALL_AIRGAP.read_text(encoding="utf-8")
        self.assertIn("--fingerprint-bundle", content)
        self.assertIn("PROXY_SENTINEL_MANAGE_HANDSHAKE_SIGNALS='true'", content)
        self.assertIn("PROXY_SENTINEL_DEVICE_FINGERPRINT_BUNDLE=", content)
        self.assertIn("PROXY_SENTINEL_ZEEK_CAPTURE_MODE='$zeek_capture_mode'", content)
        self.assertIn('manage_zeek="true"', content)
        self.assertIn("zeek-collector.tar.gz", content)

    def test_zeek_dhcp_filtered_mode_is_default_in_installer_and_airgap_builder(self) -> None:
        install_content = INSTALL_OPENEULER.read_text(encoding="utf-8")
        self.assertIn('zeek_capture_mode="${PROXY_SENTINEL_ZEEK_CAPTURE_MODE:-dhcp}"', install_content)
        self.assertIn(
            'zeek_dhcp_filter="(udp and (port 67 or port 68)) or (vlan and udp and (port 67 or port 68))"',
            install_content,
        )
        self.assertIn("proxy-sentinel-zeek-cleanup.timer", install_content)
        self.assertIn("LogAscii::use_json=T", install_content)

        build_content = BUILD_AIRGAP.read_text(encoding="utf-8")
        self.assertIn("zeek-collector.tar.gz", build_content)
        self.assertIn("libmaxminddb.so.0*", build_content)
        self.assertIn("libzmq.so.5*", build_content)

    def test_proxy_sentinelctl_doctor_checks_handshake_when_enabled(self) -> None:
        content = CTL_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("PROXY_SENTINEL_MANAGE_HANDSHAKE_SIGNALS", content)
        self.assertIn("systemctl is-active proxy-sentinel-handshake-signal.service", content)


if __name__ == "__main__":
    unittest.main()
