// SPDX-License-Identifier: MIT
/*
 * rmc-arp-relay <bridge>: hands the ARP frames an AP sends from its own bridge
 * interface to the bridge's WLANs itself.
 *
 * The client isolation of ZoneDirector 9.12.3, 10.1.2 and 10.3.1 (br_ci) drops
 * every ARP frame from the bridge to an isolated WLAN that has a list of allowed
 * devices ("ARPs from bridge blocked"). On an AP that is its clients' gateway
 * neither its answers nor its questions reach them then. This program sends
 * them on each wlan port, past the bridge. Only frames the AP itself sent are
 * taken, so clients see nothing of each other. A WLAN that is not isolated
 * gets them twice, which ARP allows.
 */
#include <dirent.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <arpa/inet.h>

int main(int argc, char **argv)
{
	/* Outgoing, and ARP: nothing else wakes the program. */
	struct sock_filter code[] = {
		BPF_STMT(BPF_LD | BPF_B | BPF_ABS, SKF_AD_OFF + SKF_AD_PKTTYPE),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PACKET_OUTGOING, 0, 3),
		BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 12),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ETH_P_ARP, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, 128),
		BPF_STMT(BPF_RET | BPF_K, 0),
	};
	struct sock_fprog prog = { sizeof code / sizeof *code, code };
	struct sockaddr_ll at = { .sll_family = AF_PACKET };
	unsigned char f[128];
	char ports[64];
	ssize_t n;
	int in, out;

	if (argc != 2 || snprintf(ports, sizeof ports, "/sys/class/net/%s/brif", argv[1]) >= (int)sizeof ports) {
		fprintf(stderr, "usage: rmc-arp-relay <bridge>\n");
		return 2;
	}
	/* Without a protocol until the filter is on: nothing unfiltered is queued. */
	in = socket(AF_PACKET, SOCK_RAW, 0);
	out = socket(AF_PACKET, SOCK_RAW, 0);
	at.sll_ifindex = if_nametoindex(argv[1]);
	at.sll_protocol = htons(ETH_P_ALL);
	if (in < 0 || out < 0 || !at.sll_ifindex || setsockopt(in, SOL_SOCKET, SO_ATTACH_FILTER, &prog, sizeof prog)
	    || bind(in, (struct sockaddr *)&at, sizeof at)) {
		perror("rmc-arp-relay");
		return 1;
	}
	at.sll_protocol = htons(ETH_P_ARP);
	at.sll_halen = ETH_ALEN;
	for (;;) {
		struct dirent *e;
		DIR *d;

		n = recv(in, f, sizeof f, 0);
		if (n < 0) {
			/* The bridge went down: said once, the socket goes on. */
			sleep(1);
			continue;
		}
		if (n < 42 || !(d = opendir(ports)))
			continue;
		memcpy(at.sll_addr, f, ETH_ALEN);
		while ((e = readdir(d)))
			if (!strncmp(e->d_name, "wlan", 4) && (at.sll_ifindex = if_nametoindex(e->d_name)))
				sendto(out, f, n, MSG_DONTWAIT, (struct sockaddr *)&at, sizeof at);
		closedir(d);
	}
}
