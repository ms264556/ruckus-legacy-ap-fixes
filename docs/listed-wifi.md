# listed-wifi: an isolated client cannot reach an allowed Wi-Fi device

## Symptom

On ZoneDirector and Unleashed firmware up to 10.5.1 and 200.15, client isolation has a
list of devices that isolated clients may still reach. It works for a device on a
cable or on another AP. A listed device on Wi-Fi of the *same* AP does not answer,
and one that joins the isolated network itself does not even get an address.
SmartZone 7.2.1 has neither fault.

## Cause

1. The bridge refuses every frame between an isolated Wi-Fi port and another
   client port. It asks `br_ci.ko`, which has the list, only about the rest.
2. On an isolated network `br_ci.ko` takes a frame from a listed address for one
   of a client that imitates the gateway, whose address is always on the list, and
   drops it (`br_ci_is_spoofed_mac`). `br_ciwl_inspect_arp` does the same with its ARP.

SmartZone 3.6.2 has the second check too; 5.2.2, 6.1.2 and 7.2.1 have not.

## Fix

`src/common/listed_wifi.h` leaves the bridge's own refusal in place.

**It does nothing until the controller names a device**: without names every frame goes the
firmware's way alone, whatever lists the firmware has.

```sh
echo "40a5ef558e52 aabbccddeeff" > /sys/module/wlanpatch/parameters/listed_wifi
```

Up to 64 addresses of 12 hex digits; each write replaces the list. An empty list, or a text
that is no such list, switches the rule off. The names are gone after a restart of the AP.

- **Between two client ports** it looks at each frame that comes in, after the
  firmware's own checks. When the lists allow it and the listed device is named, it sends a
  copy to the device. Each isolated network must list the device at the *other* end; between
  two clients of one network either may be listed. Broadcasts are carried only for ARP and
  IPv6 neighbour discovery, so a device is not found by mDNS or SSDP this way.
- **On the isolated network itself** a named device's frames, and its ARP, are let through.
  The module cannot tell a device from a client with the gateway's address, so the
  controller has to: **never name a gateway**. DHCP, DNS and HSRP answers from such a
  device stay refused.
- **The two radios of one network** are two ports to the bridge. The module takes them
  for one network only when they are named as such, behind the devices:

  ```sh
  echo "40a5ef558e52 wlan2=wlan34" > /sys/module/wlanpatch/parameters/listed_wifi
  ```

  Without that a listed device on the other band of the same network is not reached.
  Two networks that list the same device are not one network and stay apart. Up to 32 pairs.

Everything else stays as the firmware has it. The rule needs the offsets of a few
kernel structures. `src/common/listed_wifi_layout.h` has them for each kernel, with 16
instructions of that kernel that prove them; where one is missing the rule stays off.
`dmesg` shows `listed-wifi: active` when it is on.

It is off on an R710 with 9.12.3, which has another kernel (3.4.103) than any AP
it was tested on.

## Tested

`tests/listed-wifi/run.sh` runs each module's own code on a made-up bridge.

On a ZF7372 with ZoneDirector firmware 10.1.2.0.318 (2026-12-31), pings over IPv4 and
IPv6 in both directions, client on 2.4 GHz, device on 5 GHz:

| | device on another, open network | both on the isolated network |
|---|---|---|
| no list | 0 of 24 | 0 of 24 |
| device not on the list | 0 of 24 | 0 of 24 |
| device on the list | 24 of 24 | 24 of 24 |

200 ARP broadcasts of the listed device went out to the client's radio 200 times. No frame
arrived twice.

Not yet run on an AP with any other release.
