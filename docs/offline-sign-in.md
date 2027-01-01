# rmc-radiusd lwac: Wi-Fi without the controller

On ZoneDirector and Unleashed firmware the controller answers every client that joins. While it is away nobody can join, and an AP
that restarts has no networks. `rmc-radiusd lwac` runs on the AP between its LWAPP client and the controller.

- **Controller there:** it passes everything on, both ways, and keeps the AP's configuration and networks in `lwac.cache`.
- **Controller away:** four echoes without an answer. They go out every 15 seconds, and every two while a client signs in or the AP is
  being set up and the controller is silent: then it takes eight to ten seconds, and a gap of five changes nothing. Whatever the
  controller sends on the encrypted session starts the count anew. From there the program answers the AP and signs clients
  in: open, WPA2, WPA3, private passwords, 802.11r, and 802.1X at the RADIUS server on the AP ([radius-server.md](radius-server.md)).
  Blocked devices and those not on a network's approved list are refused, and the controller is told afterwards, as of a wrong password, also
  with 802.1X (not when the RADIUS server gives no answer):
  once per client and reason in ten minutes. It also renews the group keys. Networks whose traffic goes through the controller are left out: the AP does not have them
  then.
- **The controller stops while it sets the AP's networks:** its radios are off then. The program sets the networks that are missing from
  `lwac.replay`, the messages of the last join, and puts the radios on. Radios that are on stay on, and networks that are set keep their
  keys. A file that is cut short is not used.
- **Automatic channels:** a stored configuration names none, and the AP would choose again. The program keeps the channel each radio
  reports in `lwac.channels` once it is 30 s old, and names it in what the AP gets without the controller. Not on Unleashed 200.19, for
  a channel the radio may no longer use, or for one with a radar wait on the 802.11n models whose 9.12.3 driver fails then.
- **The file is of before a change:** the controller tells the program what the AP is to have, before it sets the AP up or changes it, in
  a message of type 0xf0: a digest of the settings, and one per network. A file for other settings is not used, nor a network that is
  gone or goes through the controller. One that has changed comes from the cache, or as it was when the change had not arrived: the old
  password or name is better than no Wi-Fi. An open network that is not open any more stays out. Without such a message, from an older controller, the file is used as it is after a
  start, and on a running AP only while its radios are off or it has no network. When no file can be used, the networks come from the
  cache, again only those of the plan. After a changed Configure Response no file is used until the next message.
- **Ethernet ports** are set in the Configure Response. Once the AP was reached with new port settings, the controller sends that part
  again with the message above (element 0xf7) until the program has stored it, so that a start without the controller does not open a port that is closed since. Until
  then, up to about 90 seconds after a change, such a start has the ports of before.
- **A controller with several addresses** answers an AP from the address the AP asked. On Windows the system chooses the address, and
  the program ignores an answer from another one: there the AP has to be given the address the system answers from.
- **The clock** of an AP that starts without the controller is set to its own time or the last the controller sent, whichever is later.
  The stored one is renewed at a join when it is more than a day off.
- **Port 443** of the program's address goes on to the controller's: the AP's firmware sends the output of its commands and its reports
  there. No other port does.
- **Controller back:** the AP's reports of the meantime follow with their age, the newest kept in a ring. Then the program hands over
  the networks and clients it has, in LWAPP messages of its own (type 0xf0) on the encrypted session: a hash of each network's
  configuration, its group keys, and per client its association and the keys of its EAPOL messages. A controller that knows them and
  would send the same configuration goes on with the clients. Otherwise it sets the networks up anew, with the radios off meanwhile.
- **A network the program has no settings for**, made or changed seconds before the controller went, is handed over without its keys: the
  controller sets up that one alone.
- **Another name, channel or power meanwhile:** the program names in the hand-over that the AP still has the old ones (element 0xf9), and the
  controller sends them to the running AP. When none came after 120 seconds, from an older controller, the AP joins again.
- **Radar channels in a mesh:** the driver of 9.12.3 sends on a radar channel without listening first, from some 24 s after each start. Without
  the controller the AP starts on the settings in `radar=ELEMENT OFFSET HEX` of its file, which have no radar channel. From 40 s after its start the
  program reads and sets the driver's count, and gives the AP its own channels once it listens. The hand-over says so (element 0xf8).
  Limits of v0.1.22, read from the code: an AP that no channel without radar is left for (a ZF7782 outdoors in Turkey) starts on its radar
  channel and stays there without listening until the controller is back, as with v0.1.21; and one whose settings changed right before the
  controller went, or that was joining then, may stay off its radar channels until the controller is back.
- **Clients in a VLAN on 200.19**, from v0.1.23: its kernel leaves the VLAN on the packet that brings a client's frame to the program over
  loopback, and drops it there as one for another host, uncounted. Without the controller no client signed in to a secured network with a VLAN.
  The program takes those packets from a packet socket, which is bound to loopback and gets nothing but them. When it cannot be opened, the
  log says `no sign-in for clients in a VLAN`. 200.15 delivers them without it, and ZoneDirector firmware reaches the program another way.
- **R650 on ZoneDirector 10.5.1**, from v0.1.23: the program loads the ppp modules of kernel 4.4.60. Before, it ended at its start there, and
  the AP went on without it. The other 802.11ax APs of 10.5.1 (H550, R350, R550, R730, R750, R850, T350, T750) have the same kernel on
  SmartZone firmware; the program was not run on them.
- **Hours:** pauses, bedtimes, used-up daily limits, network schedules and "off at" go on for 14 days from the controller's last file
  ([below](#hours)).
- **Another configuration than the AP runs, or other firmware on offer:** the program leaves the AP's session unanswered. The AP joins
  again within about a minute and a half and takes it then. In v0.1.19 the AP is not told of the firmware.
- **The AP joined the controller itself:** the program does not join for an AP it has not heard for 45 seconds, or the two take the
  session from each other in turn.

It needs one join with the controller first. An AP uses it from its first restart after it got it: it reads the controller's address
at a start only, and that is the program's address then, with the controller's own as the second.

```
rmc-radiusd lwac --mode ppp --local-ip 169.254.18.1 --peer-ip 169.254.18.2 --upstream CONTROLLER --cache FILE --auth-conf FILE   ZoneDirector firmware
rmc-radiusd lwac --mode udp --local-ip 127.0.0.2 --peer-ip 127.0.0.2 --upstream CONTROLLER --cache FILE --auth-conf FILE         Unleashed firmware
```

- `/tmp/rmc-lwac.log`, and `.1` with what was before, 32 KB each: what went on, in seconds since the AP started. No keys or passwords.
- `SIGHUP` reads the settings again. Never end it while `ppp0` is up: that kernel then waits for the interface forever.
- The kernel of the R700 (PowerPC, 10.3.1) stops when a packet for the AP comes in on `ppp0`. There the program sends to the AP over a
  raw socket, and `ppp0` has the other direction only.

## Firmware upgrades

The AP fetches the image from the address it is joined to. That is the program, which serves none, so the controller has the AP join
without it first: on ZoneDirector firmware (`ppp`) with one more restart, on Unleashed (`udp`) by ending the program.

An AP asks the program and the controller, and joins the one it had last when both answer (`get director`, `[1]`). After one direct join
it would pass the program by for good, restarts included. So the controller leaves the AP's own discoveries unanswered at first: for
30 seconds where the program runs, for 90 after an upgrade. They come from UDP port 12223, on Unleashed 12225, the program's from any
other. It does so only for a program later than v0.1.19.

## Hours

The controller writes them in UTC, so the AP needs no time zone. Every minute the program works out anew what is refused and what is off now.

```
blocked=MAC                 refused always
made=UTC                    midnight at the Site; the hours of 14 days follow
blocked=MAC                 refused when the file was written, by hours
times=ID FROM-UNTIL ...     seconds UTC, up to and without UNTIL; more lines with the same ID add to it
refused_at=MAC:ID
[wlan]
off_at=ID                   the network is off in these hours
rest=1                      it was off when the file was written
```

- **A device** whose hours begin is sent away, and refused as blocked until they end.
- **A network** goes off with a Delete WLAN and comes on with the messages in `lwac.rest`: per network an element 0xf7 (radio, WLAN id), then what
  the controller would send. When that fails, it is tried again after 1, 2, 3 minutes
  and so on, from then on every 10. A network the program took off itself comes from its cache when `lwac.rest` does not have it.
  A policy goes in a Configure Update, which has all settings of the AP on some firmware (16 KB on 10.3.1). Element 0xf8, first in the file, has the
  elements of one without a policy; 0xf9 is a Configure Update as pieces of it, each `offset(2) same(2) own(2)` and the `own` bytes that follow the `same`
  ones from that offset. 32 BSSs with every policy take 159 KB on 200.15 (1,027 KB without this), 153 KB on 10.3.1 (1,155 KB), 144 KB on 10.5.1 (572 KB).
- **The clock is put right**, forwards or back: the hours are worked out anew within a second. Before `made=` the clock is not
  set yet: the second `blocked=` list counts and no network changes. At a join without the controller the AP gets at least the time of `made=`.
- **After the 14 days** a schedule and a bedtime are over: the network is on and the device is allowed. "Off at" stays off (its last hour ends at 4294967295),
  "paused until" ends at its own time, also later, and a device blocked by hand stays blocked.
- An AP without a battery clock that lost its power is behind by the time it was off, and up to a day more, until its NTP server answers. The hours are late by as much.
- **The controller answers again:** the program changes nothing more. The controller takes over what is on the air, and changes only what its own clock says otherwise.
- A program up to v0.1.20 skips these lines: it goes by both `blocked=` lists, and networks stay as they were.

Private passwords: 500 per network and its own, on both radios. All of them on two radios with a VLAN each take 72 KB. A program up to v0.1.20 reads the first 256.

## 802.11r

- **WPA2 passphrase:** a client moves to an AP from any other. Every AP makes the keys from the passphrase, and the key holder of all
  APs is the controller's address.
- **WPA3 and 802.1X:** a client moves between the networks of the AP that signed it in, for 12 hours. Another AP answers with status 53,
  and the client signs in anew there, as one does that signed in at the controller. For moves between APs, the next AP needs the client's
  PMK-R1 (key, name, client address, VLAN, age), which only the controller or the first AP can give it.
- An answered authentication waits five seconds for the reassociation. The checks and their status codes are the controller's.

## Group keys

`group_rekey=7200` before the first `[wlan]` of the settings: the seconds between two renewals, the controller's interval. Without the
line there is none. It counts from the last change, also one of the controller.

- The clients get the new keys first, four tries a second apart, then the AP. A client that does not answer either then or after the change
  is sent away (reason 16) and joins again. When nobody on the AP answers, or the AP refuses the key, the old one goes on. Next try after
  ten minutes.
- **Clients that signed in at the controller:** the program reads along when they sign in with a WPA2 passphrase or a private password,
  and so has their keys. It has none for WPA3 and 802.1X, nor for clients that were there before it started. A network with such a client
  keeps its group key until that client is gone.
- **Keys per VLAN:** 9.12.3 and 10.1.2 have them in a message of 127 bytes, and the program sends the whole message back with the new keys.
- **Controller back:** a key change that is under way is finished first, for at most ten seconds. The controller goes on with the keys
  of the AP. One that does not take over sets the group key it had before, and clients that stayed on get that one from the program.

## Seen on APs, 2026-12-31

ZF7962 9.12.3, ZF7372 and R610 10.1.2, R700 10.3.1, H510 10.5.1, R610 200.15: WPA2, WPA3 and 802.1X clients joined with the
controller cut off, a wrong password was refused. The ZF7962 and the R610 (10.1.2 and 200.15) also after a loss of power in the meantime.

H510 10.5.1, cut off:

- 802.11r between its bands, WPA2, WPA3 and 802.1X: eleven moves, each done in 0.32 to 0.37 s, ten with traffic straight after.
- Group keys with `group_rekey=60`: three clients on WPA2 and WPA3 got each new key, and the ARP requests between them were answered afterwards.
- A blocked device, a wrong password and a device not approved were refused and stood in the controller's history after its return.
- Controller back, configuration unchanged: WPA2, WPA3 and 802.1X clients stayed on, whether they had signed in at the controller or at
  the AP, also when it came back in the middle of a key change. No gap over 0.7 s in pings five times a second.
- Controller back with a network added meanwhile: set up anew, all three clients were sent away once.

H510, upgrade from 10.5.1.0.255 to .282: 6 min 32 s with the start without the program, then joined through the program by itself,
all ten networks on air a minute later.

ZF7962 9.12.3, cut off for ten minutes with `group_rekey=60`: ten renewals on ten networks, two of the clients on a VLAN of their own.
None of about 1,990 pings per client was lost.

R700 10.3.1: a WPA2 client that joined at the AP stayed on when the controller came back, with 299 of 299 pings answered.

The controller stopped, H510 10.5.1 and R700 10.3.1, once each:

- A client that asked for the first time right after it joined at its second try, 7 and 8 s later. With the program before, five tries in 23 s
  on the R700 failed.
- Cut off seconds after the radios went off for the set-up: the program had all networks set 50 and 55 s later, and a client
  joined. On the H510 without `lwac.replay` the network was not on the air. With the program below: 27 s on the H510, 36 s on the
  ZF7962 9.12.3.

H510 10.5.1, the program of v0.1.20, restarted while cut off:

- With `lwac.replay`: all networks set 27 s after the AP had its configuration, a client with a WiFi account joined 142 s after the
  restart. A network deleted meanwhile was served until the controller was back, and off within a minute of that.
- Without the file, from the cache, one network after the other: set after 23 s, a WPA2 client joined 125 s after the restart.
- A LAN port with 802.1X was so again after each start.
- Private password with a VLAN of its own, renewals each minute: a client took four in 3 minutes without the controller and stayed when it came back.

H510 10.5.1, the program after v0.1.20:

- Restarted while cut off, both radios on an automatic channel: they came back on the same ones, 6 and 60, and the networks were handed over unchanged.
- A network that was WPA2/WPA3 before and is WPA2 with a VLAN per password now: its client stayed at the controller's return. With v0.1.20
  the controller found other keys and set the networks up anew.

R700 10.3.1, the program of v0.1.20:

- Cut off two seconds after the radios went off: both networks set about 20 s later on both radios.
- Restarted while cut off: set 14 s after the AP had its configuration, a client joined 112 s after the restart; both networks handed
  over unchanged.

ZF7962 9.12.3:

- 300 ms of delay, 2 % loss and four gaps of five seconds, with a client that signs in again and again: the controller was never given
  up, seven of nine sign-ins worked.
- The file of v0.1.19 replaced while the program runs: clients stay, the new one starts with the AP.
- The program of v0.1.20, cut off two seconds after the radios went off: all networks set 33 s later, a client joined after 40 s.
- Restarted while cut off, a network deleted meanwhile, the controller back as the last network went in: nine networks handed over, the
  deleted one off a minute later.

Port 443, H510: a GET and a POST through the program got the controller's own answer, port 80 was refused. An upload that the
controller takes was not tried.

H510, another configuration at the controller's return: the AP joined through the program again 100 s later, and its networks were set up anew.

Hours, H510 10.5.1 and ZF7962 9.12.3, mesh on, the controller cut off:

- On the minute one network went off and another came on, on both radios, both with keys per VLAN. The clients of a third network stayed on.
- On the ZF7962 a client signed in to the network that had come on, on 5 GHz channel 100: address 3.4 s after its start, then 4 of 4 pings.
- A bedtime sent its device away on the minute and refused it until the end; then it signed in again. Other clients stayed on.
- The controller back: all networks and clients stayed on, on both.
- Restarted while cut off: only the networks of that hour came up, and clients signed in. At the controller's return the networks stayed. On the
  ZF7962 (mesh, radar channel 100) the controller then moved the 5 GHz radio to channel 36 and back until it listened for radar again: its
  client was off for 25 s. The client on the H510 (2.4 GHz) stayed on.

ZF7962 9.12.3 with the program of v0.1.22, mesh root, channel 100, restarted while cut off: on a channel without radar until the driver said at
127 s that it listens, on channel 100 at 130 s, a client signed in there at 161 s. At the controller's return nine networks and the client stayed, on
the same channel.

H510 10.5.1, the program of v0.1.22, renamed and moved from channel 36 to 44 while cut off: on the AP some 4 s after the controller's return, and
both clients stayed. With the password of one network changed, only that one was set up anew.

H510 10.5.1, the released program of v0.1.22, a client on a network that did not change (it stayed on in the first two):

- The AP renamed, another speed limit for one network and one deleted while cut off: the name was on the AP some 4 s after the controller's
  return, and only the network with the limit was set up anew.
- A network made and another changed one second before the cut: those two were set up anew.
- A controller that does not send the settings: 120 s after the return the AP was made to join again, did so 107 s later, and had the new name. No client was on by then.

ZF7372 10.1.2, the released program: a client signed in while cut off, and stayed on at the controller's return.

R650 200.19, the program of v0.1.22: WPA2, WPA3 and WPA2/WPA3 clients signed in without the controller on both bands, moved with 802.11r, and stayed on at
two returns. With the released program also 802.1X and private passwords, 10 of 10 pings each. A client whose private password has a VLAN of its own
signed in, but its answer to a new group key was not taken: with nobody else on the network the old key stays, else the client is sent away once
per renewal. That was with the network in VLAN 1 and the password in VLAN 96. The other way round the client could not sign in without the
controller, 2 of 2: the program did not act on message 2 of the handshake. In both cases the client's answer was right and reached the AP's loopback
interface. The kernel dropped it there, see "Clients in a VLAN on 200.19" above.

R650 200.19, the program of v0.1.23 without the modules for 10.5.1, one client on 5 GHz, cut off for four minutes: it signed in to a WPA2 network in VLAN 96, with a private password
in VLAN 96 on a network in VLAN 1, and the other way round (there 10 of 10 pings). Its answers to new group keys were taken, and it stayed on at the
controller's return. The AP's port did not have VLAN 96, so no traffic was measured there. Before, clients had also signed
in to VLAN 96 with WPA2/WPA3, as either, and with 802.1X. Not tried in a VLAN: a network with WPA3 only, 802.11r, and two clients at a time.

R610 200.15, the same program, cut off in both directions: nine of nine sign-ins, three each to a WPA2 network in VLAN 96, to one in VLAN 1, and with
a private password in VLAN 96, each with address and 4 of 4 pings. Clients took new group keys, and one stayed on at the controller's return, 232
of 232 pings. The first client tried 7 s after the cut and was refused; 7.5 s later the controller was given up, and the client signed in.
The released file: one sign-in of each kind, and 96 of 96 pings over the return.

ZF7372 10.1.2 and R700 10.3.1, the program of v0.1.23: clients signed in to networks in VLAN 1 and in VLAN 96 while cut off, and stayed on at the
controller's return. No ping was lost (on the ZF7372 measured in VLAN 96 only).

R650 10.5.1, the released file, cut off in both directions. VLAN 96 was not on the AP's port, so traffic was measured in VLAN 1 only:

- WPA2, WPA3, WPA2/WPA3 as either, 802.1X and private passwords signed in, in VLAN 96 and, with WPA2 and a private password, in VLAN 1. The first
  client was in 22 s after the cut, the controller given up after 20 s.
- A WPA2 client took two new group keys and stayed on at the controller's return, 460 of 460 pings.
- Restarted while cut off: joined through the program after 81 s, all networks there after 163 s, a WPA2 client signed in and stayed on at
  the return, 200 of 200 pings.
- A client with a private password for VLAN 1 on the network in VLAN 96 took two new group keys, 300 of 300 pings. Before, with two USB test clients
  on one PC, it had been sent away at one and was back 0.7 s later; those clients lose frames when the other one joins or leaves.
- Not tried there: 802.11r, WPA3 in VLAN 1, and more than one client at a time on separate PCs.

**Not tried on an AP:** more than 256 private passwords, keys per VLAN on 10.1.2, and clients staying on at the controller's
return on 200.15.
