#pragma once

/* Receive-only firmware.
 *
 * The radio is put in null mode and a promiscuous receive callback is
 * registered. The firmware does not scan, does not associate, and does not
 * start an access point. Do not add a frame injection call in main/ or
 * components/. scripts/check_rx_only.sh fails the build if one shows up.
 * The banned symbol names are listed in that script and in the README.
 */
