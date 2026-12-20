# B310s-22 overlay (`21.333.01.00.00`)

Device overlay for the generic EU Huawei B310s-22 `21.333.01.00.00` stock
firmware, applied on top of the `v7r11` kitchen base.

Contents:

- `root/system/etc/sysctl.conf` — carries over the kitchen `v7r11` sysctl
  defaults with hostname `huawei-b310`.
- `root/system/etc/patchblocked_device.sh` — executable, intentional no-op
  device hook (no NVRAM/IMEI writes).
- `after_copy.sh` — restores the stock B310 `led` binary from `led.orig`
  (the kitchen base ships an E-series-oriented `led` wrapper/plugin) and
  removes `led_hijack`.

All files are side-effect free at build time and do not touch NVRAM, IMEI, or
RF calibration.
