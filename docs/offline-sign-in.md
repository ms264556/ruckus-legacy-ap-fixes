# rmc-radiusd lwac: Wi-Fi without the controller

On ZoneDirector and Unleashed firmware the controller answers every client that joins. While it is away nobody can join, and an AP
that restarts has no networks. `rmc-radiusd lwac` runs on the AP between its LWAPP client and the controller.

- **Controller there:** it passes everything on, both ways, and keeps the AP's configuration and networks in `lwac.cache`.
- **Controller away** (four echoes without an answer, about a minute): it answers the AP and signs clients in: open, WPA2, WPA3, private
  passwords, a first association with 802.11r, and 802.1X at the RADIUS server on the AP ([radius-server.md](radius-server.md)). Blocked
  devices and those not on a network's approved list are refused. No fast transition from one AP to the next.
- **Controller back:** its clients stay on, and the AP's reports of the meantime follow with their age, the newest kept in a ring.

It needs one join with the controller first. An AP uses it from its first restart after it got it: it reads the controller's address
at a start only, and that is the program's address then, with the controller's own as the second.

```
rmc-radiusd lwac --mode ppp --local-ip 169.254.18.1 --peer-ip 169.254.18.2 --upstream CONTROLLER --cache FILE --auth-conf FILE   ZoneDirector firmware
rmc-radiusd lwac --mode udp --local-ip 127.0.0.2 --peer-ip 127.0.0.2 --upstream CONTROLLER --cache FILE --auth-conf FILE         Unleashed firmware
```

- `SIGHUP` reads the settings again. Never end it while `ppp0` is up: that kernel then waits for the interface forever.
- The kernel of the R700 (PowerPC, 10.3.1) stops when a packet for the AP comes in on `ppp0`. There the program sends to the AP over a
  raw socket, and `ppp0` has the other direction only.

## Seen on APs, 2026-12-31

ZF7962 9.12.3, ZF7372 and R610 10.1.2, R700 10.3.1, H510 10.5.1, R610 200.15: WPA2, WPA3 and 802.1X clients joined with the
controller cut off, a wrong password was refused. The ZF7962 and the R610 (10.1.2 and 200.15) also after a loss of power in the meantime.
