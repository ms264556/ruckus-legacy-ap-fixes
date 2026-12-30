# Guest passes without the controller

`rmc-radiusd` has two more roles, chosen by its first argument (any other first
argument runs the RADIUS server as before). Both check a guest pass against a
pass list the controller writes to the AP, so guests keep signing in while the
controller is unreachable. Their sources are `src/radiusd/guest/`; they use
hostapd's own SHA-256 and HMAC, and nothing but libc otherwise.

```sh
rmc-radiusd guestd --passes <file> --bindings <file> --layout short|long \
                   --status run:<path>|int:<path> [--log <file>] [-B] [-P <pidfile>]
rmc-radiusd portal --passes <file> --bindings <file> --address <AP IP> \
                   [--terms] [--page <file>] [--session <minutes>] [--log <file>] [-B] [-P <pidfile>]
rmc-radiusd portal ... --stations --sessions <file> --session <minutes> --grace <minutes> \
                   [--ipv6 <file>]...
```

* **guestd** (SmartZone 3.6.2 to 7.x) puts itself in front of idm. authd sends
  every guest pass to idm's datagram socket `/var/run/idm`, and idm asks the
  controller. guestd hard-links idm's socket to `/var/run/idm.real`, binds its own
  socket and renames it over `/var/run/idm`. It passes every message on unchanged,
  descriptors included, from one relay socket per original sender. It answers a
  guest-pass request (id 5) itself only when the controller is unreachable: the
  status file says disconnected, the tunnel's 127.0.0.1:9081 refuses, or idm has
  not replied within 3 s. A late reply from idm is then dropped. When idm
  restarts, guestd takes the socket over again, and on SIGTERM it renames
  `/var/run/idm.real` back. `--layout short` is 3.6.2 to 5.2.2 (a 17-byte pass
  field); `long` is 6.1.2 and later. `--status run:<path>` counts as connected while
  the file reads `RUN` (3.6.2 `wsgclientState`); `int:<path>` counts as connected
  while the file holds a non-zero number (`.cubic_status`, `.cia_status`).
* **portal** (SCG 2.6, which has no AP-hosted guest portal) serves the WISPr
  hotspot's redirected HTTP on 8090. It redirects to its own form on 9997 with a
  signed ticket naming the device (from the `client_mac` header `wispr_http`
  adds, or from the ARP table). It checks the pass and authorises the station
  with hostapd's control command `AUTH mac <mac> proxy 0 u:<uuid> s:<seconds>
  uk:<uuid>`, sent to each socket in `/var/run/hostapd` until one answers `OK`.
  With `--terms`, the form is an accept button instead.

  `--page` names a file with the portal's title (percent-encoded), the page to go to
  after sign-in, or `-` for either, and the terms from the third line on. `--session`
  ends a sign-in after that many minutes, or with the pass when that is sooner.
* **portal --stations** (ZoneDirector 9.12.3 and 10.1 to 10.5, and Unleashed 200.15) is the same
  portal on firmware whose own controller signs guests in. That firmware sends the
  TCP 80 of a guest who is not signed in to 169.254.17.11:9999 on the AP. The portal
  listens there in place of the firmware's `cpd`, which it ends to get the port, and
  takes the guest's MAC from the AP's station table (`rmc-station.c`). It signs the
  guest in there and gives them the firmware's guest access lists. The firmware does
  not end sessions by itself, so the portal does: it keeps them in `--sessions`, puts
  each on file before its guest is let in, and looks at them every second. A session
  ends when its time is up, its pass is withdrawn, or its guest has been away for
  `--grace` minutes. A guest the AP restricts again while the session holds is let in
  again. A second process starts the portal again when it ends by itself.

  `--relay` is for ZoneDirector 9.12.3, whose driver holds the guests itself, has no access lists for them, and sends
  their web requests to the controller. The MIPS module (`src/common/guest_page.h`) hands those requests to the portal
  instead, which answers them through a tap device, `rmcguest` (`rmc-relay.c`). When the AP does not stay up with the module, or
  the kernel has faulted, the boot hook loads the module without this part (`guest-page.off`): guests stay held and get no page.

  A signed-in guest is limited by an access list of the network's, over IPv4 as well, which the `--ipv6`
  files (two at most) name with one `<BSSID> <list number>` line each; 190 is the firmware's
  "allow all", 191 its "deny all". Without a line the guest gets all of IPv4 and no IPv6. A changed number is applied within a second.

Both stay in the foreground unless given `-B`, and log to stderr (syslog when
detached) unless given `--log`. Each checks the pass list's file every second
and reloads it when it changes; SIGHUP reloads it at once. Every pass accepted
without the controller appends one line to the bindings file
(`<unix seconds> <uuid> <mac> first|device`), opening and closing the file for
each line, so the controller can collect it by renaming it away. The checks
match the controller's: the code with spaces and dashes dropped, revocation,
expiry, the device limit, 10 attempts per device per 5 minutes and 30 a minute
per AP. Every pass is refused while the AP's clock is earlier than the list's
own timestamp.

## Tested

`--stations` has signed a Wi-Fi client in on an H510 (ZoneDirector 10.5.1), with a pass and with terms only, also with
the AP cut off from its controller; on a ZF7372 (10.1.2), an R700 (10.3.1) and an H510 (Unleashed 200.15) with a pass; and with
`--relay` on a ZF7962 (9.12.3): a wrong pass refused, internet over IPv4 and IPv6 after the right one, off when the pass was withdrawn.

guestd has signed phones in with the controller stopped on an R700 (5.1.1), R500
(5.2.2), R650 (6.1.2) and R560 (7.2). `tests/guest/run.sh` tests both roles with stand-ins for idm,
authd, the controller's port, hostapd and the station table, on the build host or under qemu
(`tests/guest/run.sh qemu-mips out/radiusd/rmc-radiusd-mips`).
