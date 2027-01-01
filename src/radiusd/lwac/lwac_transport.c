// SPDX-License-Identifier: MIT
/*
 * lwac_transport.c - Southbound IP/UDP transport for lwac:
 *   - ppp mode (ZoneDirector 9.12.3/10.1.2/10.3.1/10.5.1): creates pppN over BSD pty (/dev/ptyp0..7)
 *     using stock slhc/ppp_generic/ppp_async modules, carries IPv4 UDP 12222/12223 + ICMP Echo.
 *   - udp mode (Unleashed 200.x): binds 127.0.0.2:12223 and 127.0.0.2:12222 with SO_NO_CHECK=1.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#ifndef SIOCBRADDBR
#define SIOCBRADDBR 0x89a0
#endif
#ifndef SIOCSIFHWADDR
#define SIOCSIFHWADDR 0x8924
#endif
#ifndef SIOCGIFHWADDR
#define SIOCGIFHWADDR 0x8927
#endif
#ifndef SKF_AD_PROTOCOL
#define SKF_AD_PROTOCOL 0
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <termios.h>
#include <unistd.h>

#include "lwac.h"

#ifndef N_PPP
#define N_PPP 3
#endif
#ifndef SO_NO_CHECK
#define SO_NO_CHECK 11
#endif
struct rmc_npioctl { int protocol; int mode; };
#ifndef PPPIOCGCHAN
#define PPPIOCGCHAN      _IOR('t', 55, int)
#define PPPIOCATTCHAN    _IOW('t', 56, int)
#define PPPIOCCONNECT    _IOW('t', 58, int)
#define PPPIOCNEWUNIT    _IOWR('t', 62, int)
#define PPPIOCSNPMODE    _IOW('t', 75, struct rmc_npioctl)
#define PPPIOCSASYNCMAP  _IOW('t', 87, int)
#define PPPIOCSXASYNCMAP _IOW('t', 79, uint32_t[8])
#define PPPIOCGFLAGS     _IOR('t', 90, int)
#define PPPIOCSFLAGS     _IOW('t', 89, int)
#endif
#define RMC_PPP_IP      0x0021
#define RMC_NPMODE_PASS 0
#define PASS_PORT       443
#define PASS_CONNECT_MS 5000
#define PASS_IDLE_MS    60000

static uint16_t ppp_fcs16(const uint8_t *buf, size_t len)
{
    uint16_t fcs = 0xffff;
    size_t i;
    int b;
    for (i = 0; i < len; i++) {
        fcs ^= buf[i];
        for (b = 0; b < 8; b++)
            fcs = (fcs & 1) ? (uint16_t)((fcs >> 1) ^ 0x8408) : (uint16_t)(fcs >> 1);
    }
    return fcs;
}

static uint16_t ip_csum(const uint8_t *hdr, size_t len)
{
    uint32_t sum = 0;
    size_t i;
    for (i = 0; i + 1 < len; i += 2)
        sum += ((uint32_t)hdr[i] << 8) | hdr[i + 1];
    if (len & 1)
        sum += (uint32_t)hdr[len - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static uint16_t l4_csum(uint32_t saddr, uint32_t daddr, uint8_t proto,
                        const uint8_t *buf, size_t len)
{
    uint32_t sum = 0;
    const uint8_t *sa = (const uint8_t *)&saddr;
    const uint8_t *da = (const uint8_t *)&daddr;
    size_t i;
    sum += ((uint32_t)sa[0] << 8) | sa[1];
    sum += ((uint32_t)sa[2] << 8) | sa[3];
    sum += ((uint32_t)da[0] << 8) | da[1];
    sum += ((uint32_t)da[2] << 8) | da[3];
    sum += (uint32_t)proto;
    sum += (uint32_t)len;
    for (i = 0; i + 1 < len; i += 2)
        sum += ((uint32_t)buf[i] << 8) | buf[i + 1];
    if (len & 1)
        sum += (uint32_t)buf[len - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static void try_insmod(const char *path)
{
    int fd = open(path, O_RDONLY);
    off_t sz;
    uint8_t *img;
    ssize_t got = 0;
    if (fd < 0)
        return;
    sz = lseek(fd, 0, SEEK_END);
    if (sz <= 0 || sz > 512 * 1024 || lseek(fd, 0, SEEK_SET) < 0) {
        close(fd);
        return;
    }
    img = malloc((size_t)sz);
    if (!img) {
        close(fd);
        return;
    }
    while (got < sz) {
        ssize_t n = read(fd, img + got, (size_t)(sz - got));
        if (n <= 0)
            break;
        got += n;
    }
    close(fd);
    if (got == sz) {
        long rc = syscall(SYS_init_module, img, (unsigned long)sz, "");
        if (rc != 0 && errno != EEXIST)
            lwac_log(2, "insmod %s failed: %s", path, strerror(errno));
    }
    free(img);
}

static void load_ppp_modules(void)
{
    static const char *const mods[] = {
        "/lib/modules/3.14.43/kernel/lib/crc-ccitt.ko",
        "/lib/modules/3.14.43/kernel/drivers/net/slip/slhc.ko",
        "/lib/modules/3.14.43/kernel/drivers/net/ppp/ppp_generic.ko",
        "/lib/modules/3.14.43/kernel/drivers/net/ppp/ppp_async.ko",
        "/lib/modules/2.6.32.24/kernel/drivers/net/slhc.ko",
        "/lib/modules/2.6.32.24/kernel/drivers/net/ppp_generic.ko",
        "/lib/modules/2.6.32.24/kernel/drivers/net/ppp_async.ko",
#ifdef __arm__ /* R650 with 10.5.1, only ARM APs have this kernel */
        "/lib/modules/4.4.60/kernel/drivers/net/slip/slhc.ko",
        "/lib/modules/4.4.60/kernel/drivers/net/ppp/ppp_generic.ko",
        "/lib/modules/4.4.60/kernel/drivers/net/ppp/ppp_async.ko",
#endif
        NULL
    };
    int i;
    for (i = 0; mods[i]; i++)
        try_insmod(mods[i]);
}

static int cfg_p2p_if(const char *ifname, const char *local_ip, const char *peer_ip)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    struct sockaddr_in *a;
    if (s < 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ifname);
    a = (struct sockaddr_in *)&ifr.ifr_addr;
    a->sin_family = AF_INET;
    if (inet_pton(AF_INET, local_ip, &a->sin_addr) != 1 || ioctl(s, SIOCSIFADDR, &ifr) < 0)
        goto fail;
    if (inet_pton(AF_INET, peer_ip, &a->sin_addr) != 1 || ioctl(s, SIOCSIFDSTADDR, &ifr) < 0)
        goto fail;
    ifr.ifr_mtu = 1500;
    if (ioctl(s, SIOCSIFMTU, &ifr) < 0)
        goto fail;
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0)
        goto fail;
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING | IFF_POINTOPOINT | IFF_NOARP;
    if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0)
        goto fail;
    close(s);
    return 0;
fail:
    lwac_log(1, "cfg %s failed: %s", ifname, strerror(errno));
    close(s);
    return -1;
}

static int open_ppp(struct lwac_ppp_ctx *p, const char *local_ip, const char *peer_ip)
{
    char pty_path[32], tty_path[32];
    struct termios t;
    struct rmc_npioctl npi;
    int i, ldisc = N_PPP, chan = -1, unit = -1, flags = 0;
    uint32_t accm = 0, xaccm[8] = {0};

    load_ppp_modules();
    memset(p, 0, sizeof(*p));
    p->rx_in = 1; /* Linux ppp_async may omit leading 0x7e on the first frame */
    p->pty_m = p->pty_s = p->chan_fd = p->unit_fd = p->raw_fd = -1;
    for (i = 0; i < 8; i++) {
        snprintf(pty_path, sizeof(pty_path), "/dev/ptyp%d", i);
        snprintf(tty_path, sizeof(tty_path), "/dev/ttyp%d", i);
        p->pty_m = open(pty_path, O_RDWR | O_NOCTTY | O_NONBLOCK);
        if (p->pty_m >= 0)
            break;
    }
    if (p->pty_m < 0) {
        lwac_log(1, "open /dev/ptyp* failed: %s", strerror(errno));
        return -1;
    }
    p->pty_s = open(tty_path, O_RDWR | O_NOCTTY);
    if (p->pty_s < 0)
        goto fail;
    if (tcgetattr(p->pty_s, &t) < 0)
        goto fail;
    cfmakeraw(&t);
    t.c_cflag |= CLOCAL | CREAD;
    cfsetispeed(&t, B115200);
    cfsetospeed(&t, B115200);
    if (tcsetattr(p->pty_s, TCSANOW, &t) < 0)
        goto fail;
    if (ioctl(p->pty_s, TIOCSETD, &ldisc) < 0)
        goto fail;
    if (ioctl(p->pty_s, PPPIOCGCHAN, &chan) < 0)
        goto fail;
    p->chan_fd = open("/dev/ppp", O_RDWR);
    if (p->chan_fd < 0 || ioctl(p->chan_fd, PPPIOCATTCHAN, &chan) < 0)
        goto fail;
    ioctl(p->chan_fd, PPPIOCSASYNCMAP, &accm);
    ioctl(p->chan_fd, PPPIOCSXASYNCMAP, xaccm);
    if (ioctl(p->chan_fd, PPPIOCGFLAGS, &flags) == 0) {
        flags &= ~(0x00000001 | 0x00000002);
        ioctl(p->chan_fd, PPPIOCSFLAGS, &flags);
    }
    p->unit_fd = open("/dev/ppp", O_RDWR);
    if (p->unit_fd < 0 || ioctl(p->unit_fd, PPPIOCNEWUNIT, &unit) < 0)
        goto fail;
    if (ioctl(p->chan_fd, PPPIOCCONNECT, &unit) < 0)
        goto fail;
    npi.protocol = RMC_PPP_IP;
    npi.mode = RMC_NPMODE_PASS;
    if (ioctl(p->unit_fd, PPPIOCSNPMODE, &npi) < 0)
        goto fail;
    snprintf(p->ifname, IFNAMSIZ, "ppp%d", unit);
    if (cfg_p2p_if(p->ifname, local_ip, peer_ip) < 0)
        goto fail;
    lwac_log(2, "transport ppp ready: %s (%s <-> %s)", p->ifname, local_ip, peer_ip);
    return 0;
fail:
    lwac_log(1, "open_ppp failed: %s", strerror(errno));
    if (p->unit_fd >= 0) close(p->unit_fd);
    if (p->chan_fd >= 0) close(p->chan_fd);
    if (p->pty_s >= 0) close(p->pty_s);
    if (p->pty_m >= 0) close(p->pty_m);
    p->pty_m = p->pty_s = p->chan_fd = p->unit_fd = -1;
    return -1;
}

#if defined(__powerpc__) || defined(__PPC__)
#define LWAC_DELIVER_RAW 1
#else
#define LWAC_DELIVER_RAW 0
#endif

/*
 * On the PowerPC APs (R700, 10.3.1.0.45, 2026-12-31) a packet that comes in on ppp0 stops the kernel: rks_acl looks up the MAC address
 * it came from (rks_acl_filter_in, rudb_find), and it has none. Sent to the AP's own address on a raw socket it comes in on lo, with
 * a MAC header. What the AP sends still comes over ppp0.
 */
static int open_raw_ip(void)
{
    int one = 1;
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0 || setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        lwac_log(1, "raw socket failed: %s", strerror(errno));
        if (fd >= 0)
            close(fd);
        return -1;
    }
    return fd;
}

static int raw_send_ip(struct lwac_ppp_ctx *p, const uint8_t *ip, size_t iplen)
{
    struct sockaddr_in a;
    if (iplen < 20)
        return -1;
    if (p->raw_fd < 0) {
        p->raw_fd = open_raw_ip();
        if (p->raw_fd < 0)
            return -1;
    }
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    memcpy(&a.sin_addr, ip + 16, 4);
    return sendto(p->raw_fd, ip, iplen, 0, (struct sockaddr *)&a, sizeof(a)) == (ssize_t)iplen ? 0 : -1;
}

static int ip_send(struct lwac_transport *t, const uint8_t *ip, size_t iplen);

static int write_proc_val(const char *path, const char *val)
{
    int fd = open(path, O_WRONLY);
    if (fd < 0)
        return -1;
    if (write(fd, val, strlen(val)) < 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

/*
 * Port-less bridge transport (rmc0): decouples the interface from lwac's lifetime so killing/restarting lwac
 * never unregisters a netdevice (fixing the ARM 3.14 ppp0 unregister_netdevice hang).
 */
static int open_bridge(struct lwac_transport *t, const char *local_ip, const char *peer_ip)
{
    static const char brname[] = "rmc0";
    static const uint8_t br_mac[6] = { 0x02, 0x52, 0x4d, 0x43, 0x00, 0x01 };
    static const uint8_t peer_mac[6] = { 0x02, 0x52, 0x4d, 0x43, 0x00, 0x02 };
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    struct sockaddr_in *a;
    struct arpreq req;
    struct sockaddr_ll ll;
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PKTTYPE)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PROTOCOL)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_IP, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xffff),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog prog = { sizeof(code) / sizeof(code[0]), code };

    if (s < 0) {
        lwac_log(1, "bridge control socket failed: %s", strerror(errno));
        return -1;
    }
    if (ioctl(s, SIOCBRADDBR, brname) < 0 && errno != EEXIST) {
        lwac_log(1, "SIOCBRADDBR %s failed: %s", brname, strerror(errno));
        close(s);
        return -1;
    }
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", brname);
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
        lwac_log(1, "SIOCGIFFLAGS %s failed: %s", brname, strerror(errno));
        close(s);
        return -1;
    }
    if (!(ifr.ifr_flags & IFF_UP)) {
        struct ifreq hw;
        static const uint8_t zero_mac[6] = { 0 };
        memset(&hw, 0, sizeof(hw));
        snprintf(hw.ifr_name, IFNAMSIZ, "%s", brname);
        if (ioctl(s, SIOCGIFHWADDR, &hw) == 0 && memcmp(hw.ifr_hwaddr.sa_data, zero_mac, 6) == 0) {
            hw.ifr_hwaddr.sa_family = ARPHRD_ETHER;
            memcpy(hw.ifr_hwaddr.sa_data, br_mac, 6);
            if (ioctl(s, SIOCSIFHWADDR, &hw) < 0)
                lwac_log(2, "SIOCSIFHWADDR %s failed: %s", brname, strerror(errno));
        }
    }
    a = (struct sockaddr_in *)&ifr.ifr_addr;
    memset(a, 0, sizeof(*a));
    a->sin_family = AF_INET;
    if (inet_pton(AF_INET, local_ip, &a->sin_addr) != 1 || ioctl(s, SIOCSIFADDR, &ifr) < 0) {
        lwac_log(1, "SIOCSIFADDR %s %s failed: %s", brname, local_ip, strerror(errno));
        close(s);
        return -1;
    }
    if (inet_pton(AF_INET, "255.255.255.252", &a->sin_addr) != 1 || ioctl(s, SIOCSIFNETMASK, &ifr) < 0) {
        lwac_log(1, "SIOCSIFNETMASK %s failed: %s", brname, strerror(errno));
        close(s);
        return -1;
    }
    ifr.ifr_mtu = 1500;
    if (ioctl(s, SIOCSIFMTU, &ifr) < 0)
        lwac_log(2, "SIOCSIFMTU %s failed: %s", brname, strerror(errno));
    if (ioctl(s, SIOCGIFFLAGS, &ifr) < 0) {
        close(s);
        return -1;
    }
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0) {
        lwac_log(1, "SIOCSIFFLAGS %s up failed: %s", brname, strerror(errno));
        close(s);
        return -1;
    }
    (void)write_proc_val("/proc/sys/net/ipv6/conf/rmc0/disable_ipv6", "1\n");
    (void)write_proc_val("/proc/sys/net/ipv4/conf/rmc0/rp_filter", "0\n");

    memset(&req, 0, sizeof(req));
    a = (struct sockaddr_in *)&req.arp_pa;
    a->sin_family = AF_INET;
    if (inet_pton(AF_INET, peer_ip, &a->sin_addr) != 1) {
        close(s);
        return -1;
    }
    req.arp_ha.sa_family = ARPHRD_ETHER;
    memcpy(req.arp_ha.sa_data, peer_mac, 6);
    req.arp_flags = ATF_COM | ATF_PERM;
    snprintf(req.arp_dev, sizeof(req.arp_dev), "%s", brname);
    if (ioctl(s, SIOCSARP, &req) < 0) {
        lwac_log(1, "SIOCSARP %s on %s failed: %s", peer_ip, brname, strerror(errno));
        close(s);
        return -1;
    }
    close(s);

    t->br_fd = socket(AF_PACKET, SOCK_DGRAM, 0);
    if (t->br_fd < 0) {
        lwac_log(1, "AF_PACKET socket for %s failed: %s", brname, strerror(errno));
        return -1;
    }
    if (setsockopt(t->br_fd, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) != 0)
        lwac_log(2, "BPF filter on %s skipped: %s", brname, strerror(errno));
    memset(&ll, 0, sizeof(ll));
    ll.sll_family = AF_PACKET;
    /* dev_queue_xmit_nit() only delivers PACKET_OUTGOING frames to ptype_all (ETH_P_ALL). */
    ll.sll_protocol = htons(ETH_P_ALL);
    ll.sll_ifindex = (int)if_nametoindex(brname);
    if (!ll.sll_ifindex || bind(t->br_fd, (struct sockaddr *)&ll, sizeof(ll)) != 0 ||
        fcntl(t->br_fd, F_SETFL, O_NONBLOCK) != 0) {
        lwac_log(1, "bind AF_PACKET %s failed: %s", brname, strerror(errno));
        close(t->br_fd);
        t->br_fd = -1;
        return -1;
    }
    t->ppp.raw_fd = open_raw_ip();
    if (t->ppp.raw_fd < 0) {
        close(t->br_fd);
        t->br_fd = -1;
        return -1;
    }
    lwac_log(2, "transport bridge ready: %s (%s <-> %s)", brname, local_ip, peer_ip);
    return 0;
}

static int ppp_send_ip(struct lwac_ppp_ctx *p, const uint8_t *ip, size_t iplen)
{
    static uint8_t frame[4096], wire[9000];
    size_t i, pos = 0;
    ssize_t off = 0;
    uint16_t fcs;
    if (LWAC_DELIVER_RAW)
        return raw_send_ip(p, ip, iplen);
    if (iplen + 4 > sizeof(frame))
        return -1;
    frame[0] = 0x00;
    frame[1] = 0x21;
    memcpy(frame + 2, ip, iplen);
    fcs = (uint16_t)~ppp_fcs16(frame, iplen + 2);
    frame[iplen + 2] = (uint8_t)(fcs & 0xff);
    frame[iplen + 3] = (uint8_t)(fcs >> 8);
    wire[pos++] = 0x7e;
    for (i = 0; i < iplen + 4; i++) {
        uint8_t b = frame[i];
        if (b == 0x7e || b == 0x7d || b < 0x20) {
            wire[pos++] = 0x7d;
            wire[pos++] = (uint8_t)(b ^ 0x20);
        } else {
            wire[pos++] = b;
        }
    }
    wire[pos++] = 0x7e;
    while ((size_t)off < pos) {
        ssize_t w = write(p->pty_m, wire + off, pos - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN) {
                usleep(200);
                continue;
            }
            return -1;
        }
        off += w;
    }
    return 0;
}

static int ip_send(struct lwac_transport *t, const uint8_t *ip, size_t iplen)
{
    if (t->mode == LWAC_MODE_BRIDGE || LWAC_DELIVER_RAW)
        return raw_send_ip(&t->ppp, ip, iplen);
    return ppp_send_ip(&t->ppp, ip, iplen);
}

static int open_udp_sock(const char *ip, uint16_t port)
{
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1;
    struct sockaddr_in a;
    if (s < 0)
        return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    /* Work around Linux 3.14 afmod.ko kudp_recvfrom rejecting CHECKSUM_PARTIAL on lo */
    setsockopt(s, SOL_SOCKET, SO_NO_CHECK, &one, sizeof(one));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &a.sin_addr) != 1 || bind(s, (struct sockaddr *)&a, sizeof(a)) < 0) {
        lwac_log(1, "bind %s:%u failed: %s", ip, (unsigned)port, strerror(errno));
        close(s);
        return -1;
    }
    return s;
}

/*
 * The AP's kernel leaves a client's VLAN on the packet that brings its frame here over lo. IP drops such a packet as one for another host
 * (net/core/dev.c, ip_rcv), so message 2 of a client in a VLAN never came (R650, 200.19). Here are those packets alone, from their IP header on: the
 * socket is bound to lo, so nothing from the air or the cable comes in by it, and the kernel leaves out everything not for our data port.
 */
static int open_tagged(uint32_t ip_n)
{
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)(SKF_AD_OFF + SKF_AD_PKTTYPE)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OTHERHOST, 0, 8),
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 9),                  /* UDP */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 16),                 /* to our address */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ntohl(ip_n), 0, 4),
        BPF_STMT(BPF_LDX | BPF_B | BPF_MSH, 0),                 /* and our data port */
        BPF_STMT(BPF_LD | BPF_H | BPF_IND, 2),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, LWAC_DATA_PORT, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 0xffff),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog prog = { sizeof(code) / sizeof(code[0]), code };
    struct sockaddr_ll a;
    /* No protocol before the filter is there */
    int s = socket(AF_PACKET, SOCK_DGRAM, 0);
    memset(&a, 0, sizeof(a));
    a.sll_family = AF_PACKET;
    a.sll_protocol = htons(ETH_P_IP);
    a.sll_ifindex = (int)if_nametoindex("lo");
    if (s < 0 || !a.sll_ifindex || setsockopt(s, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof(prog)) != 0 ||
        bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) {
        lwac_log(1, "no sign-in for clients in a VLAN: %s", strerror(errno));
        if (s >= 0) close(s);
        return -1;
    }
    return s;
}

/* The datagram for our data port in an IP packet, NULL when it is none */
static const uint8_t *data_of(const struct lwac_transport *t, const uint8_t *p, size_t len, size_t *n)
{
    size_t ihl = len >= 28 ? (size_t)(p[0] & 15) * 4 : 0, total = len >= 28 ? lw_be16(p + 2) : 0;
    if (ihl < 20 || p[0] >> 4 != 4 || total > len || total < ihl + 8 || p[9] != 17 || (lw_be16(p + 6) & 0x3fff) ||
        memcmp(p + 16, &t->peer_ip_n, 4) != 0 || lw_be16(p + ihl + 2) != LWAC_DATA_PORT || lw_be16(p + ihl + 4) != total - ihl)
        return NULL;
    *n = total - ihl - 8;
    return p + ihl + 8;
}

/* ---- The AP's connections to port 443 ---- */

static void pass_end(struct lwac_pass *p, int reset)
{
    static const struct linger now = { 1, 0 };
    if (!p->used)
        return;
    if (reset)
        setsockopt(p->fd[0], SOL_SOCKET, SO_LINGER, &now, sizeof(now));
    close(p->fd[0]);
    close(p->fd[1]);
    p->used = 0;
}

/*
 * The AP's own firmware sends the output of its commands and its reports to port 443 of the address it is joined to. In
 * ppp mode the AP's kernel ends the connection for us: see lwac_pass_turn.
 */
int lwac_pass_open(struct lwac_transport *t)
{
    struct sockaddr_in a;
    socklen_t al = sizeof(a);
    int one = 1, s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0)
        return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = t->local_ip_n;
    if (t->mode == LWAC_MODE_UDP) {
        a.sin_addr.s_addr = t->peer_ip_n;
        a.sin_port = htons(PASS_PORT);
    }
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) < 0 || listen(s, LWAC_PASSES) < 0 ||
        getsockname(s, (struct sockaddr *)&a, &al) < 0 || fcntl(s, F_SETFL, O_NONBLOCK) < 0) {
        lwac_log(1, "port 443 is not passed on: %s", strerror(errno));
        close(s);
        return -1;
    }
    t->pass_fd = s;
    t->pass_port = t->mode == LWAC_MODE_UDP ? 0 : ntohs(a.sin_port);
    return 0;
}

/*
 * A TCP packet of the AP for port 443 of our address goes back to the AP as one from our address to pass_port of its own,
 * and the answer of that port as one from our port 443. 0 when the packet was one of these.
 */
int lwac_pass_turn(const struct lwac_transport *t, uint8_t *pkt, size_t len)
{
    size_t ihl = (size_t)(pkt[0] & 0x0f) * 4;
    uint32_t from, to;
    uint8_t *tcp = pkt + ihl;
    if (!t->pass_port || lw_be16(pkt + 2) > len || lw_be16(pkt + 2) < ihl + 20 || (lw_be16(pkt + 6) & 0x3fff))
        return -1;
    len = lw_be16(pkt + 2);
    memcpy(&from, pkt + 12, 4);
    memcpy(&to, pkt + 16, 4);
    if (from != t->local_ip_n || to != t->peer_ip_n)
        return -1;
    if (lw_be16(tcp + 2) == PASS_PORT)
        lw_put_be16(tcp + 2, t->pass_port);
    else if (lw_be16(tcp) == t->pass_port)
        lw_put_be16(tcp, PASS_PORT);
    else
        return -1;
    memcpy(pkt + 12, &to, 4);
    memcpy(pkt + 16, &from, 4);
    lw_put_be16(tcp + 16, 0);
    lw_put_be16(tcp + 16, l4_csum(to, from, 6, tcp, len - ihl));
    return 0;
}

int lwac_pass_poll(const struct lwac_transport *t, struct pollfd *fds)
{
    int i, k, n = 0;
    if (t->pass_fd < 0)
        return 0;
    fds[n].fd = t->pass_fd;
    fds[n++].events = POLLIN;
    for (i = 0; i < LWAC_PASSES; i++)
        for (k = 0; k < 2; k++) {
            const struct lwac_pass *p = &t->pass[i];
            short ev = 0;
            if (p->used && p->connecting)
                ev = k ? POLLOUT : 0;
            else if (p->used)
                ev = (short)((!p->eof[k] && !p->len[k] ? POLLIN : 0) | (p->len[!k] ? POLLOUT : 0));
            /* An end with nothing to do is left out: its hang-up would be told in every round */
            fds[n].fd = ev ? p->fd[k] : -1;
            fds[n++].events = ev;
        }
    return n;
}

static void pass_accept(struct lwac_transport *t, const struct sockaddr_in *to, int64_t now_ms)
{
    struct sockaddr_in a, up;
    socklen_t al = sizeof(a);
    struct lwac_pass *p = NULL;
    int i, s = accept(t->pass_fd, (struct sockaddr *)&a, &al);
    if (s < 0)
        return;
    for (i = 0; i < LWAC_PASSES && !p; i++)
        if (!t->pass[i].used)
            p = &t->pass[i];
    if (p) {
        memset(p, 0, sizeof(*p));
        p->used = 1;
        p->fd[0] = s;
        p->fd[1] = -1;
        p->moved_ms = now_ms;
        /* In ppp mode every connection of the AP comes from our address, and nobody else's does */
        if (to && (t->mode == LWAC_MODE_UDP || a.sin_addr.s_addr == t->peer_ip_n) &&
            (p->fd[1] = socket(AF_INET, SOCK_STREAM, 0)) >= 0 &&
            fcntl(s, F_SETFL, O_NONBLOCK) == 0 && fcntl(p->fd[1], F_SETFL, O_NONBLOCK) == 0) {
            up = *to;
            up.sin_port = htons(PASS_PORT);
            p->connecting = 1;
            if (connect(p->fd[1], (struct sockaddr *)&up, sizeof(up)) == 0 || errno == EINPROGRESS)
                return;
        }
        pass_end(p, 1);
        return;
    }
    close(s);
}

/* False when the connection is over */
static int pass_move(struct lwac_pass *p, const struct pollfd *fds, int64_t now_ms)
{
    int k;
    if (p->connecting) {
        int err = 0;
        socklen_t el = sizeof(err);
        if (!fds[1].revents)
            return now_ms - p->moved_ms < PASS_CONNECT_MS;
        if (getsockopt(p->fd[1], SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err)
            return 0;
        p->connecting = 0;
        p->moved_ms = now_ms;
        return 1;
    }
    for (k = 0; k < 2; k++) {
        if (!p->len[k] && !p->eof[k] && fds[k].revents) {
            ssize_t n = read(p->fd[k], p->buf[k], sizeof(p->buf[k]));
            if (n < 0 && errno != EAGAIN && errno != EINTR)
                return 0;
            if (n == 0)
                p->eof[k] = 1;
            if (n >= 0)
                p->moved_ms = now_ms;
            if (n > 0) {
                p->at[k] = 0;
                p->len[k] = (size_t)n;
            }
        }
        if (p->len[k]) {
            ssize_t n = write(p->fd[!k], p->buf[k] + p->at[k], p->len[k]);
            if (n < 0 && errno != EAGAIN && errno != EINTR)
                return 0;
            if (n > 0) {
                p->at[k] += (size_t)n;
                p->len[k] -= (size_t)n;
                p->moved_ms = now_ms;
            }
        }
        if (p->eof[k] && !p->len[k] && !p->told[k]) {
            shutdown(p->fd[!k], SHUT_WR);
            p->told[k] = 1;
        }
    }
    return !(p->told[0] && p->told[1]) && now_ms - p->moved_ms < PASS_IDLE_MS;
}

/* to: the controller, NULL while it is away: the AP is then refused at once instead of waiting for it */
void lwac_pass_run(struct lwac_transport *t, const struct pollfd *fds, int n, const struct sockaddr_in *to, int64_t now_ms)
{
    int i;
    if (n != LWAC_PASS_FDS)
        return;
    for (i = 0; i < LWAC_PASSES; i++)
        if (t->pass[i].used && (!to || !pass_move(&t->pass[i], fds + 1 + 2 * i, now_ms)))
            pass_end(&t->pass[i], !(t->pass[i].told[0] && t->pass[i].told[1]));
    if (fds[0].revents)
        pass_accept(t, to, now_ms);
}

int lwac_transport_open(struct lwac_transport *t, enum lwac_mode mode,
                        const char *local_ip, const char *peer_ip)
{
    memset(t, 0, sizeof(*t));
    t->mode = mode;
    t->fd_ctrl = t->fd_data = t->fd_tagged = t->br_fd = -1;
    t->ppp.pty_m = t->ppp.pty_s = t->ppp.chan_fd = t->ppp.unit_fd = t->ppp.raw_fd = -1;
    if (inet_pton(AF_INET, local_ip, &t->local_ip_n) != 1 ||
        inet_pton(AF_INET, peer_ip, &t->peer_ip_n) != 1)
        return -1;
    t->pass_fd = -1;
    t->last_ap_ip_n = t->local_ip_n;
    t->last_ap_cport = LWAC_CTRL_PORT;
    t->last_ap_dport = LWAC_DATA_PORT;

    if (mode == LWAC_MODE_UDP) {
        t->fd_ctrl = open_udp_sock(peer_ip, LWAC_CTRL_PORT);
        t->fd_data = open_udp_sock(peer_ip, LWAC_DATA_PORT);
        if (t->fd_ctrl < 0 || t->fd_data < 0) {
            lwac_transport_close(t);
            return -1;
        }
        t->fd_tagged = open_tagged(t->peer_ip_n);
        lwac_log(2, "transport udp ready: %s:%u/%u (SO_NO_CHECK)", peer_ip, LWAC_CTRL_PORT, LWAC_DATA_PORT);
        return 0;
    }
    if (mode == LWAC_MODE_BRIDGE)
        return open_bridge(t, local_ip, peer_ip);
    return open_ppp(&t->ppp, local_ip, peer_ip);
}

void lwac_transport_close(struct lwac_transport *t)
{
    int i;
    for (i = 0; i < LWAC_PASSES; i++)
        pass_end(&t->pass[i], 1);
    if (t->pass_fd >= 0) { close(t->pass_fd); t->pass_fd = -1; }
    t->pass_port = 0;
    if (t->fd_ctrl >= 0) { close(t->fd_ctrl); t->fd_ctrl = -1; }
    if (t->fd_data >= 0) { close(t->fd_data); t->fd_data = -1; }
    if (t->fd_tagged >= 0) { close(t->fd_tagged); t->fd_tagged = -1; }
    if (t->br_fd >= 0) { close(t->br_fd); t->br_fd = -1; }
    if (t->ppp.unit_fd >= 0) { close(t->ppp.unit_fd); t->ppp.unit_fd = -1; }
    if (t->ppp.raw_fd >= 0) { close(t->ppp.raw_fd); t->ppp.raw_fd = -1; }
    if (t->ppp.chan_fd >= 0) { close(t->ppp.chan_fd); t->ppp.chan_fd = -1; }
    if (t->ppp.pty_s >= 0) { close(t->ppp.pty_s); t->ppp.pty_s = -1; }
    if (t->ppp.pty_m >= 0) { close(t->ppp.pty_m); t->ppp.pty_m = -1; }
}

int lwac_transport_fd(const struct lwac_transport *t, int which)
{
    if (t->mode == LWAC_MODE_UDP)
        return which == 0 ? t->fd_ctrl : which == 1 ? t->fd_data : t->fd_tagged;
    if (t->mode == LWAC_MODE_BRIDGE)
        return which == 0 ? t->br_fd : -1;
    return which == 0 ? t->ppp.pty_m : -1;
}

static size_t build_udp_ip(uint8_t *out, uint32_t saddr, uint32_t daddr,
                           uint16_t sport, uint16_t dport,
                           const uint8_t *pay, size_t plen)
{
    static uint16_t ipid = 1;
    size_t ulen = 8 + plen;
    size_t tlen = 20 + ulen;
    uint16_t csum, ucsum;
    out[0] = 0x45; out[1] = 0x00;
    lw_put_be16(out + 2, (uint16_t)tlen);
    lw_put_be16(out + 4, ipid++);
    out[6] = 0; out[7] = 0;
    out[8] = 64; out[9] = 17;
    out[10] = 0; out[11] = 0;
    memcpy(out + 12, &saddr, 4);
    memcpy(out + 16, &daddr, 4);
    csum = ip_csum(out, 20);
    lw_put_be16(out + 10, csum);
    lw_put_be16(out + 20, sport);
    lw_put_be16(out + 22, dport);
    lw_put_be16(out + 24, (uint16_t)ulen);
    out[26] = 0; out[27] = 0;
    memcpy(out + 28, pay, plen);
    ucsum = l4_csum(saddr, daddr, 17, out + 20, ulen);
    if (ucsum == 0)
        ucsum = 0xffff;
    lw_put_be16(out + 26, ucsum);
    return tlen;
}

int lwac_transport_send(struct lwac_transport *t, int is_data, const uint8_t *buf, size_t len)
{
    if (t->mode == LWAC_MODE_UDP) {
        int fd = is_data ? t->fd_data : t->fd_ctrl;
        struct sockaddr_in *dst = is_data ? &t->ap_data_addr : &t->ap_ctrl_addr;
        int have = is_data ? t->have_ap_data : t->have_ap_ctrl;
        if (!have || fd < 0)
            return -1;
        if (sendto(fd, buf, len, 0, (struct sockaddr *)dst, sizeof(*dst)) != (ssize_t)len) {
            t->tx_err++;
            return -1;
        }
        return 0;
    } else {
        static uint8_t pkt[4096];
        uint16_t sport = is_data ? LWAC_DATA_PORT : LWAC_CTRL_PORT;
        uint16_t dport = is_data ? t->last_ap_dport : t->last_ap_cport;
        size_t tlen;
        if (len + 28 > sizeof(pkt)) {
            t->tx_err++;
            return -1;
        }
        tlen = build_udp_ip(pkt, t->peer_ip_n, t->last_ap_ip_n, sport, dport, buf, len);
        {
            static int tx_ctrl_log = 0;
            if (!is_data && (tx_ctrl_log < 10 || len <= 256)) {
                char sbuf[16], dbuf[16];
                inet_ntop(AF_INET, &t->peer_ip_n, sbuf, sizeof(sbuf));
                inet_ntop(AF_INET, &t->last_ap_ip_n, dbuf, sizeof(dbuf));
                lwac_log(3, "ppp tx udp %s:%u -> %s:%u len=%zu", sbuf, (unsigned)sport, dbuf, (unsigned)dport, len);
                tx_ctrl_log++;
            }
        }
        if (ip_send(t, pkt, tlen) != 0) {
            t->tx_err++;
            return -1;
        }
        return 0;
    }
}

static void ppp_send_tcp_rst(struct lwac_transport *t, uint32_t saddr, uint32_t daddr,
                             const uint8_t *pkt, size_t len, size_t ihl)
{
    static uint16_t rst_ipid = 1;
    uint16_t sport = lw_be16(pkt + ihl);
    uint16_t dport = lw_be16(pkt + ihl + 2);
    uint32_t seq = lw_be32(pkt + ihl + 4);
    uint32_t ack = lw_be32(pkt + ihl + 8);
    size_t doff = (size_t)(pkt[ihl + 12] >> 4) * 4;
    uint8_t flags = pkt[ihl + 13];
    uint32_t out_seq, out_ack;
    uint8_t out_flags;
    uint8_t rst[40];
    uint16_t csum;

    if (flags & 0x04)
        return; /* never RST a RST */
    if (doff < 20)
        doff = 20;
    if (flags & 0x10) {
        out_seq = ack;
        out_ack = 0;
        out_flags = 0x04; /* RST */
    } else {
        uint32_t seg_len = (len > ihl + doff ? (uint32_t)(len - ihl - doff) : 0u) +
                           ((flags & 0x02) ? 1u : 0u) + ((flags & 0x01) ? 1u : 0u);
        out_seq = 0;
        out_ack = seq + seg_len;
        out_flags = 0x14; /* RST|ACK */
    }
    memset(rst, 0, sizeof(rst));
    rst[0] = 0x45; rst[1] = 0x00;
    lw_put_be16(rst + 2, 40);
    lw_put_be16(rst + 4, rst_ipid++);
    rst[8] = 64; rst[9] = 6;
    memcpy(rst + 12, &daddr, 4);
    memcpy(rst + 16, &saddr, 4);
    csum = ip_csum(rst, 20);
    lw_put_be16(rst + 10, csum);
    lw_put_be16(rst + 20, dport);
    lw_put_be16(rst + 22, sport);
    lw_put_be32(rst + 24, out_seq);
    lw_put_be32(rst + 28, out_ack);
    rst[32] = 0x50;
    rst[33] = out_flags;
    csum = l4_csum(daddr, saddr, 6, rst + 20, 20);
    lw_put_be16(rst + 36, csum);
    ip_send(t, rst, sizeof(rst));
    lwac_log(2, "ppp rx tcp -> :%u (sent RST)", (unsigned)dport);
}

static void ppp_send_icmp_port_unreach(struct lwac_transport *t, uint32_t saddr, uint32_t daddr,
                                       const uint8_t *pkt, size_t len, size_t ihl, uint16_t dport)
{
    static uint16_t icmp_ipid = 1;
    uint8_t icmp[128];
    size_t qlen = len < ihl + 8 ? len : ihl + 8;
    size_t tlen;
    uint16_t csum;

    if (qlen > sizeof(icmp) - 28)
        qlen = sizeof(icmp) - 28;
    tlen = 20 + 8 + qlen;
    memset(icmp, 0, tlen);
    icmp[0] = 0x45; icmp[1] = 0x00;
    lw_put_be16(icmp + 2, (uint16_t)tlen);
    lw_put_be16(icmp + 4, icmp_ipid++);
    icmp[8] = 64; icmp[9] = 1;
    memcpy(icmp + 12, &daddr, 4);
    memcpy(icmp + 16, &saddr, 4);
    csum = ip_csum(icmp, 20);
    lw_put_be16(icmp + 10, csum);
    icmp[20] = 3; /* Destination Unreachable */
    icmp[21] = 3; /* Port Unreachable */
    memcpy(icmp + 28, pkt, qlen);
    csum = ip_csum(icmp + 20, 8 + qlen);
    lw_put_be16(icmp + 22, csum);
    ip_send(t, icmp, tlen);
    lwac_log(2, "ppp rx udp -> :%u (sent ICMP port-unreach)", (unsigned)dport);
}

static void handle_ip_pkt(struct lwac_transport *t, const uint8_t *pkt, size_t len,
                          lwac_rx_cb cb, void *ctx)
{
    size_t ihl;
    uint32_t saddr, daddr;
    uint16_t sport, dport, ulen;
    if (len < 28 || (pkt[0] >> 4) != 4) {
        t->drop_ip++;
        return;
    }
    ihl = (size_t)(pkt[0] & 0x0f) * 4;
    if (ihl < 20 || ihl > len) {
        t->drop_ip++;
        return;
    }
    memcpy(&saddr, pkt + 12, 4);
    memcpy(&daddr, pkt + 16, 4);
    if (daddr != t->peer_ip_n)
        return;
    if (pkt[9] == 1 && ihl + 8 <= len && pkt[ihl] == 8) {
        static uint8_t echo[2048];
        if (len <= sizeof(echo)) {
            uint16_t ic, ec;
            memcpy(echo, pkt, len);
            memcpy(echo + 12, &daddr, 4);
            memcpy(echo + 16, &saddr, 4);
            echo[10] = echo[11] = 0;
            ic = ip_csum(echo, ihl);
            lw_put_be16(echo + 10, ic);
            echo[ihl] = 0;
            echo[ihl + 2] = echo[ihl + 3] = 0;
            ec = ip_csum(echo + ihl, len - ihl);
            lw_put_be16(echo + ihl + 2, ec);
            if (ip_send(t, echo, len) == 0)
                t->icmp_echo++;
        }
        return;
    }
    if (pkt[9] == 6 && ihl + 20 <= len) {
        static uint8_t turned[2048];
        if (len <= sizeof(turned)) {
            memcpy(turned, pkt, len);
            if (lwac_pass_turn(t, turned, len) == 0) {
                ip_send(t, turned, len);
                return;
            }
        }
        ppp_send_tcp_rst(t, saddr, daddr, pkt, len, ihl);
        return;
    }
    if (pkt[9] != 17 || ihl + 8 > len)
        return;
    sport = lw_be16(pkt + ihl);
    dport = lw_be16(pkt + ihl + 2);
    ulen = lw_be16(pkt + ihl + 4);
    if (ulen < 8 || ihl + ulen > len) {
        t->drop_ip++;
        return;
    }
    if (dport == LWAC_CTRL_PORT) {
        static int rx_ctrl_log = 0;
        size_t plen = (size_t)(ulen - 8);
        if (rx_ctrl_log < 10 || plen <= 256) {
            char sbuf[16], dbuf[16];
            inet_ntop(AF_INET, &saddr, sbuf, sizeof(sbuf));
            inet_ntop(AF_INET, &daddr, dbuf, sizeof(dbuf));
            lwac_log(3, "ppp rx udp %s:%u -> %s:%u len=%zu", sbuf, (unsigned)sport, dbuf, (unsigned)dport, plen);
            rx_ctrl_log++;
        }
        t->last_ap_ip_n = saddr;
        t->last_ap_cport = sport;
        cb(ctx, 0, pkt + ihl + 8, plen);
    } else if (dport == LWAC_DATA_PORT) {
        t->last_ap_ip_n = saddr;
        t->last_ap_dport = sport;
        cb(ctx, 1, pkt + ihl + 8, (size_t)(ulen - 8));
    } else {
        ppp_send_icmp_port_unreach(t, saddr, daddr, pkt, len, ihl, dport);
    }
}

void lwac_transport_read(struct lwac_transport *t, int which, lwac_rx_cb cb, void *ctx)
{
    static uint8_t buf[4096];
    if (t->mode == LWAC_MODE_BRIDGE) {
        int count;
        for (count = 0; count < 64; count++) {
            struct sockaddr_ll ll;
            socklen_t lll = sizeof(ll);
            ssize_t n = recvfrom(t->br_fd, buf, sizeof(buf), 0, (struct sockaddr *)&ll, &lll);
            if (n <= 0)
                break;
            if (ll.sll_pkttype != PACKET_OUTGOING || ll.sll_protocol != htons(ETH_P_IP))
                continue;
            handle_ip_pkt(t, buf, (size_t)n, cb, ctx);
        }
    } else if (t->mode == LWAC_MODE_UDP && which == 2) {
        ssize_t n = recv(t->fd_tagged, buf, sizeof(buf), 0);
        size_t len = 0;
        const uint8_t *d = n > 0 ? data_of(t, buf, (size_t)n, &len) : NULL;
        if (d && len)
            cb(ctx, 1, d, len);
    } else if (t->mode == LWAC_MODE_UDP) {
        int fd = which == 0 ? t->fd_ctrl : t->fd_data;
        struct sockaddr_in src;
        socklen_t sl = sizeof(src);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &sl);
        if (n <= 0)
            return;
        if (which == 0) {
            t->ap_ctrl_addr = src;
            t->have_ap_ctrl = 1;
        } else {
            t->ap_data_addr = src;
            t->have_ap_data = 1;
        }
        cb(ctx, which, buf, (size_t)n);
    } else {
        struct lwac_ppp_ctx *p = &t->ppp;
        ssize_t n = read(p->pty_m, buf, sizeof(buf));
        ssize_t i;
        if (n <= 0)
            return;
        for (i = 0; i < n; i++) {
            uint8_t b = buf[i];
            if (b == 0x7e) {
                if (p->rx_in && p->rx_len >= 4) {
                    if (ppp_fcs16(p->rx, p->rx_len) != 0xf0b8) {
                        t->drop_fcs++;
                    } else {
                        const uint8_t *f = p->rx;
                        size_t fl = p->rx_len - 2;
                        if (fl >= 2 && f[0] == 0xff && f[1] == 0x03) {
                            f += 2;
                            fl -= 2;
                        }
                        if (fl >= 1 && f[0] == 0x21)
                            handle_ip_pkt(t, f + 1, fl - 1, cb, ctx);
                        else if (fl >= 2 && f[0] == 0x00 && f[1] == 0x21)
                            handle_ip_pkt(t, f + 2, fl - 2, cb, ctx);
                    }
                }
                p->rx_len = 0;
                p->rx_esc = 0;
                p->rx_in = 1;
                continue;
            }
            if (!p->rx_in)
                continue;
            if (b == 0x7d) {
                p->rx_esc = 1;
                continue;
            }
            if (p->rx_esc) {
                b ^= 0x20;
                p->rx_esc = 0;
            }
            if (p->rx_len < sizeof(p->rx))
                p->rx[p->rx_len++] = b;
            else {
                p->rx_in = 0;
                p->rx_len = 0;
            }
        }
    }
}
