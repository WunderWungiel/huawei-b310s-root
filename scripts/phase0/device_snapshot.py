#!/usr/bin/env python3
"""Phase 0 read-only snapshot of the live Huawei B310s-22.

Reads connection settings from secrets/router.env (gitignored) or environment.
Writes private output only under secrets/ and prints a redacted summary.
The only non-GET device call is the configuration backup trigger (Control=3),
which produces /nvram.bak for download and does not change device settings.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

import requests

from huawei_lte_api.Client import Client
from huawei_lte_api.Connection import Connection
from huawei_lte_api.enums.device import ControlModeEnum

ROOT = Path(__file__).resolve().parents[2]
SECRETS = ROOT / "secrets"
ROUTER_ENV = SECRETS / "router.env"

EXPECTED = {
    "DeviceName": "B310s-22",
    "HardwareVersion": "WL1B310FM03",
    "SoftwareVersion": "21.333.01.00.264",
    "WebUIVersion": "17.100.09.00.03",
}

IDENTIFIER_ENV = {
    "SerialNumber": "ROUTER_SERIAL",
    "Imei": "ROUTER_IMEI",
    "MacAddress1": "ROUTER_MAC",
}


def load_expected(env: dict[str, str]) -> dict[str, str]:
    expected = dict(EXPECTED)
    for field, env_key in IDENTIFIER_ENV.items():
        if env.get(env_key):
            expected[field] = env[env_key]
    return expected


def load_env() -> dict[str, str]:
    env = dict(os.environ)
    if ROUTER_ENV.exists():
        for line in ROUTER_ENV.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                env.setdefault(key.strip(), value.strip())
    for key in ("ROUTER_URL", "ROUTER_USER", "ROUTER_PASSWORD"):
        if not env.get(key):
            raise SystemExit(f"missing {key} in environment or {ROUTER_ENV}")
    return env


def call(fn: Any) -> Any:
    try:
        return {"ok": True, "value": fn()}
    except Exception as exc:  # noqa: BLE001 - endpoint support varies by firmware
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def collect(client: Client) -> dict[str, Any]:
    getters: dict[str, Any] = {
        # device
        "device.information": client.device.information,
        "device.basic_information": client.device.basic_information,
        "device.basicinformation": client.device.basicinformation,
        "device.autorun_version": client.device.autorun_version,
        "device.device_feature_switch": client.device.device_feature_switch,
        "device.boot_time": client.device.boot_time,
        "device.signal": client.device.signal,
        "device.nbr_cell_info": client.device.nbr_cell_info,
        "device.sec_cell_info": client.device.sec_cell_info,
        "device.antenna_status": client.device.antenna_status,
        "device.get_antenna_settings": client.device.get_antenna_settings,
        "device.antenna_type": client.device.antenna_type,
        "device.logsetting": client.device.logsetting,
        "device.logport": client.device.logport,
        "device.datalock": client.device.datalock,
        # system
        "system.devcapacity": client.system.devcapacity,
        "system.deviceinfo": client.system.deviceinfo,
        "system.deviceinfoex": client.system.deviceinfoex,
        "system.onlinestate": client.system.onlinestate,
        "system.topology": client.system.topology,
        "system.hostinfo": client.system.hostinfo,
        # monitoring
        "monitoring.status": client.monitoring.status,
        "monitoring.converged_status": client.monitoring.converged_status,
        "monitoring.traffic_statistics": client.monitoring.traffic_statistics,
        "monitoring.check_notifications": client.monitoring.check_notifications,
        "monitoring.start_date": client.monitoring.start_date,
        "monitoring.start_date_wlan": client.monitoring.start_date_wlan,
        "monitoring.month_statistics": client.monitoring.month_statistics,
        "monitoring.month_statistics_wlan": client.monitoring.month_statistics_wlan,
        "monitoring.wifi_month_setting": client.monitoring.wifi_month_setting,
        "monitoring.daily_data_limit": client.monitoring.daily_data_limit,
        "monitoring.statistic_feature_switch": client.monitoring.statistic_feature_switch,
        "monitoring.onekey_diag": client.monitoring.onekey_diag,
        "monitoring.best_position_status": client.monitoring.best_position_status,
        "monitoring.best_position_result": client.monitoring.best_position_result,
        "monitoring.best_position_result_v2": client.monitoring.best_position_result_v2,
        "monitoring.best_signal_position_remind": client.monitoring.best_signal_position_remind,
        # dial-up
        "dialup.mobile_dataswitch": client.dial_up.mobile_dataswitch,
        "dialup.connection": client.dial_up.connection,
        "dialup.dialup_feature_switch": client.dial_up.dialup_feature_switch,
        "dialup.profiles": client.dial_up.profiles,
        "dialup.auto_apn": client.dial_up.auto_apn,
        "dialup.apn_retry": client.dial_up.apn_retry,
        # net
        "net.current_plmn": client.net.current_plmn,
        "net.net_mode": client.net.net_mode,
        "net.network": client.net.network,
        "net.register": client.net.register,
        "net.net_mode_list": client.net.net_mode_list,
        "net.plmn_list": client.net.plmn_list,
        "net.net_feature_switch": client.net.net_feature_switch,
        "net.cell_info": client.net.cell_info,
        "net.csps_state": client.net.csps_state,
        # online update state (read-only)
        "online_update.status": client.online_update.status,
        "online_update.configuration": client.online_update.configuration,
        "online_update.autoupdate_config": client.online_update.autoupdate_config,
        "online_update.url_list": client.online_update.url_list,
        "online_update.upgrade_messagebox": client.online_update.upgrade_messagebox,
        # config XML snapshots
        "config.device": client.config_device.config,
        "config.global": client.config_global.config,
        "config.lan": client.config_lan.config,
        "config.network": client.config_network.config,
        "config.wifi": client.config_wifi.config,
        "config.wifi.configure": client.config_wifi.configure,
        "config.wifi.country_channel": client.config_wifi.country_channel,
        "config.wifi.channel_auto_match_hardware": client.config_wifi.channel_auto_match_hardware,
        "config.dialup": client.config_dialup.config,
        "config.device_information": client.config_device_information.config,
        "config.web_ui_cfg": client.config_web_ui_cfg.config,
        "config.update": client.config_update.config,
        "config.ota": client.config_ota.config,
        "config.firewall": client.config_firewall.config,
        "config.ipv6": client.config_ipv6.config,
        "config.sntp": client.config_sntp.config,
        "config.statistic": client.config_statistic.config,
        "config.pincode": client.config_pincode.config,
        "config.sms": client.config_sms.config,
        "config.voice": client.config_voice.config,
        "config.pc_assistant": client.config_pc_assistant.config,
        "config.stk": client.config_stk.config,
        "config.u_pnp": client.config_u_pnp.config,
        "config.ussd.prepaid": client.config_ussd.prepaidussd,
        "config.ussd.postpaid": client.config_ussd.postpaidussd,
        "config.web_sd": client.config_web_sd.config,
        "config.fast_boot": client.config_fast_boot.config,
        "config.pb": client.config_pb.config,
    }
    return {name: call(fn) for name, fn in getters.items()}


def main() -> int:
    env = load_env()
    SECRETS.mkdir(exist_ok=True, parents=True)

    http = requests.Session()
    with Connection(
        env["ROUTER_URL"],
        username=env["ROUTER_USER"],
        password=env["ROUTER_PASSWORD"],
        requests_session=http,
        timeout=30,
    ) as conn:
        client = Client(conn)
        snapshot = collect(client)

        info_res = snapshot["device.information"]
        if not info_res["ok"]:
            print("FAIL: device/information failed", file=sys.stderr)
            return 2
        info = info_res["value"]
        mismatches = {
            key: {"expected": value, "actual": info.get(key)}
            for key, value in load_expected(env).items()
            if str(info.get(key)) != value
        }
        if mismatches:
            print(f"FAIL: identifier mismatch: {json.dumps(mismatches)}", file=sys.stderr)
            return 3

        snapshot_path = SECRETS / "device-snapshot.json"
        snapshot_path.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n")
        snapshot_path.chmod(0o600)

        # Trigger config backup archive and download it with the same session.
        try:
            client.device.set_control(ControlModeEnum.BACKUP_CONFIGURATION)
            resp = http.get(env["ROUTER_URL"].rstrip("/") + "/nvram.bak", timeout=60)
            resp.raise_for_status()
            if not resp.content:
                raise RuntimeError("empty /nvram.bak response")
            backup_path = SECRETS / "webui-config-backup.bak"
            backup_path.write_bytes(resp.content)
            backup_path.chmod(0o600)
            backup_sha = hashlib.sha256(resp.content).hexdigest()
            backup_status = f"ok ({len(resp.content)} bytes, sha256 {backup_sha})"
        except Exception as exc:  # noqa: BLE001
            backup_status = f"FAILED: {type(exc).__name__}: {exc}"
            backup_sha = ""

        status = snapshot["monitoring.status"]
        status_val = status.get("value", {}) if status.get("ok") else {}
        signal = snapshot["device.signal"]
        signal_val = signal.get("value", {}) if signal.get("ok") else {}

        lines = [
            "# Huawei B310s-22 device secrets (LOCAL ONLY — gitignored)",
            "",
            "Captured by `scripts/phase0/device_snapshot.py`.",
            "",
            "## Identity",
            f"- DeviceName: {info.get('DeviceName')}",
            f"- HardwareVersion: {info.get('HardwareVersion')}",
            f"- SoftwareVersion: {info.get('SoftwareVersion')}",
            f"- WebUIVersion: {info.get('WebUIVersion')}",
            f"- SerialNumber: {info.get('SerialNumber')}",
            f"- Imei: {info.get('Imei')}",
            f"- MacAddress1: {info.get('MacAddress1')}",
            f"- MacAddress2: {info.get('MacAddress2')}",
            f"- ProductFamily: {info.get('ProductFamily')}",
            f"- workmode: {info.get('workmode')}",
            "",
            "## Radio / service",
            f"- ConnectionStatus: {status_val.get('ConnectionStatus')}",
            f"- SignalStrength: {status_val.get('SignalStrength')}",
            f"- CurrentNetworkType: {status_val.get('CurrentNetworkType')}",
            f"- SimStatus: {status_val.get('SimStatus')}",
            f"- ServiceStatus: {status_val.get('ServiceStatus')}",
            f"- signal raw: {json.dumps(signal_val, ensure_ascii=False)}",
            "",
            "## Backup",
            f"- WebUI config backup: `{SECRETS / 'webui-config-backup.bak'}` — {backup_status}",
            f"- Raw snapshot: `{snapshot_path}`",
            "",
        ]
        md_path = SECRETS / "device-secrets.md"
        md_path.write_text("\n".join(lines))
        md_path.chmod(0o600)

    summary = {
        "identifiers_match": True,
        "snapshot": str(snapshot_path),
        "config_backup": backup_status,
        "lte_status": {
            "ConnectionStatus": status_val.get("ConnectionStatus"),
            "SignalStrength": status_val.get("SignalStrength"),
            "workmode": info.get("workmode"),
        },
    }
    print(json.dumps(summary, indent=2))
    return 0 if backup_status.startswith("ok") else 4


if __name__ == "__main__":
    raise SystemExit(main())
