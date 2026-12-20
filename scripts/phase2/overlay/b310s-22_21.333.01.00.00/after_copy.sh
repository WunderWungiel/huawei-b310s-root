#!/bin/bash
# B310s-22 is an E-series-free home router: restore the stock B310 LED binary
# instead of the kitchen's E-series led wrapper/plugin.
mv "$WORKDIR/app/bin/led.orig" "$WORKDIR/app/bin/led"
rm -rf "$WORKDIR/app/bin/led_hijack"
