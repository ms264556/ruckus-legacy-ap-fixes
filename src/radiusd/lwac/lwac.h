// SPDX-License-Identifier: MIT
/*
 * lwac.h - Always-local terminating LWAPP proxy and offline authenticator role for rmc-radiusd.
 *
 * Southbound (apmgr <-> lwac):
 *   - ZD APs (9.12.3, 10.1.2, 10.3.1, 10.5.1): point-to-point ppp0 (169.254.18.1 <-> 169.254.18.2)
 *     using stock slhc/ppp_generic/ppp_async modules and BSD ptys, avoiding afmod.ko port collision on 12222/12223.
 *   - Unleashed APs (200.x): loopback UDP on 127.0.0.2:12222/12223 with SO_NO_CHECK=1 (works around Linux 3.14
 *     afmod.ko kudp_recvfrom rejecting CHECKSUM_PARTIAL).
 *
 * Northbound (lwac <-> RuckusMiniController):
 *   - Ephemeral UDP sockets to upstream controller port 12223 (control) and 12222 (data).
 *   - Caches exact pre-built 0x0b Configure Response and 0x25 WLAN Configure Request blobs to flash so no per-firmware
 *     SysInfo/VAP layout builders are needed on the AP.
 *   - Suppresses identical 0x0b/0x25 pushes on reconnect for zero BSS rebuild, and handles Open/WPA2-PSK/WPA3-SAE/DPSK
 *     station authentication locally on 12222/0x27 whenever upstream is unavailable.
 */
#ifndef RMC_LWAC_H
#define RMC_LWAC_H

#include <net/if.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* Ports & addresses */
#define LWAC_CTRL_PORT        12223
#define LWAC_DATA_PORT        12222
#define LWAC_DEF_LOCAL_IP     "169.254.18.1"
#define LWAC_DEF_PEER_IP      "169.254.18.2"
#define LWAC_DEF_UDP_IP       "127.0.0.2"
#define LWAC_DEF_CACHE_PATH   "/writable/rmc-radiusd/lwac.cache"
#define LWAC_DEF_AUTH_PATH    "/writable/rmc-radiusd/lwac-auth.conf"

/* Limits (sized for ZF7962 15 MB free RAM) */
#define LWAC_MAX_PAYLOAD      65536
#define LWAC_MAX_CFG_RESP     32768
#define LWAC_MAX_CFG_REQ      4096
#define LWAC_MAX_WLANS        16
#define LWAC_MAX_WLAN_BLOB    4096
#define LWAC_MAX_STAS         64
#define LWAC_MAX_DPSK         256
#define LWAC_MAX_MACS         2048    /* blocked devices and the approved ones of all networks */
#define LWAC_MAX_EAP_PKT      1600
#define LWAC_DEF_REPLAY_PATH  "/writable/rmc-radiusd/lwac.replay"
#define LWAC_DEF_SCRIPT_PATH  "/writable/rmc-radiusd/lwac.sh"
#define LWAC_MAX_AID          512
#define LWAC_MAX_VLAN_KEYS    160
#define LWAC_MAX_EAPOL        448
#define LWAC_FTE_LEN          100
#define LWAC_MAX_FRAGS        64
#define LWAC_FRAG_CHUNK       985
#define LWAC_FRAG_HDR_LEN     11
#define LWAC_CTRL_HDR_LEN     14
#define LWAC_CCM_TAG_LEN      12
#define LWAC_CCM_NONCE_LEN    13
#define LWAC_DATA_HDR_LEN     6
#define LWAC_MAC_LEN          6
#define LWAC_PMK_LEN          32
#define LWAC_MAX_SSID         32
#define LWAC_MAX_PASS         64
#define LWAC_MAX_RSN          64
#define LWAC_MAX_HT_CAP       32
#define LWAC_MAX_FT           128
#define LWAC_MAX_RATES        24

/* LWAPP control flags & message types */
#define LWAPP_CTRL_FLAGS      0x04
#define LWAPP_MSG_DISC_REQ    0x01
#define LWAPP_MSG_DISC_RESP   0x02
#define LWAPP_MSG_JOIN_REQ    0x03
#define LWAPP_MSG_JOIN_RESP   0x04
#define LWAPP_MSG_JOIN_ACK    0x05
#define LWAPP_MSG_JOIN_CFM    0x06
#define LWAPP_MSG_CFG_REQ     0x0a
#define LWAPP_MSG_CFG_RESP    0x0b
#define LWAPP_MSG_CFG_UPD_REQ 0x0c
#define LWAPP_MSG_CFG_UPD_RSP 0x0d
#define LWAPP_MSG_WTP_EVT_REQ 0x0e
#define LWAPP_MSG_WTP_EVT_RSP 0x0f
#define LWAPP_MSG_CHG_ST_REQ  0x10
#define LWAPP_MSG_CHG_ST_RSP  0x11
#define LWAPP_MSG_ECHO_REQ    0x16
#define LWAPP_MSG_ECHO_RSP    0x17
#define LWAPP_MSG_IMG_REQ     0x18
#define LWAPP_MSG_IMG_RSP     0x19
#define LWAPP_MSG_RESET_REQ   0x1a
#define LWAPP_MSG_RESET_RSP   0x1b
#define LWAPP_MSG_KEY_UPD_REQ 0x1e
#define LWAPP_MSG_KEY_UPD_RSP 0x1f
#define LWAPP_MSG_WLAN_REQ    0x25
#define LWAPP_MSG_WLAN_RSP    0x26
#define LWAPP_MSG_MOB_REQ     0x27
#define LWAPP_MSG_MOB_RSP     0x28
#define LWAPP_MSG_CLI_LIM_REQ 0x29
#define LWAPP_MSG_CLI_LIM_RSP 0x2a
#define LWAPP_MSG_KEY_UPD_ACK 0xc8
#define LWAPP_MSG_KEY_UPD_CFM 0xc9
#define LWAPP_MSG_KEY_UPD_TRG 0xca
#define LWAPP_MSG_REMOTE_IPC  0xfe
/*
 * Ours, to our controller only: reports of the time it was away. Before each one's elements an element of ours with its
 * age in ms (4) and its message type (1). A message without any ends them.
 */
#define LWAC_MSG_STORED       0xf0
#define LWAC_EL_STORED        0xf0
#define LWAC_STORED_HDR       8

/* LWAPP elements */
#define LWAPP_EL_RESULT       1
#define LWAPP_EL_AC_ADDR      2
#define LWAPP_EL_WTP_DESC     3
#define LWAPP_EL_WTP_RADIO    4
#define LWAPP_EL_WTP_NAME     5
#define LWAPP_EL_AC_DESC      6
#define LWAPP_EL_ADD_WLAN     7
#define LWAPP_EL_WLAN_RADIO   8
#define LWAPP_EL_TX_POWER     12
#define LWAPP_EL_CHG_STATE    26
#define LWAPP_EL_ADD_MOBILE   29
#define LWAPP_EL_DEL_MOBILE   30
#define LWAPP_EL_AC_NAME      31
#define LWAPP_EL_DEL_WLAN     28
#define LWAPP_EL_UPD_WLAN     34
#define LWAPP_EL_LOC_DATA     35
#define LWAPP_EL_SESSION_ID   45
#define LWAPP_EL_BOARD_DATA   50
#define LWAPP_EL_MGR_CTRL_V4  99
#define LWAPP_EL_VENDOR       104
#define LWAPP_EL_WNONCE       107
#define LWAPP_EL_ANONCE       108
#define LWAPP_EL_PSK_MIC      109
#define LWAPP_EL_XNONCE       111
#define LWAPP_EL_MGR_CTRL_V6  142
#define LWAPP_EL_MGR_DATA_V4  143
#define LWAPP_EL_MGR_MGMT_V4  144
#define LWAPP_EL_MGR_MGMT_V6  145
#define LWAPP_EL_CFG_FRAG     252
#define LWAPP_EL_UPD_MOBILE   253

/* WTP states */
enum lwac_wtp_state {
    LWAC_ST_IDLE = 0,
    LWAC_ST_DISCOVERY = 1,
    LWAC_ST_JOIN = 3,
    LWAC_ST_JOIN_CFM = 4,
    LWAC_ST_CONFIG = 5,
    LWAC_ST_RUN = 7,
};

/* Transport mode */
enum lwac_mode {
    LWAC_MODE_PPP = 0,
    LWAC_MODE_UDP = 1,
};

/* Firmware wire profile for station (0x27) & SysInfo (0x550/0x551) offsets */
enum lwac_profile {
    LWAC_PROF_ZD1051 = 0,
    LWAC_PROF_UL20015,
    LWAC_PROF_ZD1012,
    LWAC_PROF_ZD1031,
    LWAC_PROF_ZD9123,
    LWAC_PROF_ZD983,
    LWAC_PROF_ZD983_EARLY,
};

/* WLAN AKM / security modes */
enum lwac_akm {
    LWAC_AKM_OPEN = 0,
    LWAC_AKM_DOT1X = 1,
    LWAC_AKM_PSK = 2,
    LWAC_AKM_FT_DOT1X = 3,
    LWAC_AKM_FT_PSK = 4,
    LWAC_AKM_DOT1X_SHA256 = 5,
    LWAC_AKM_PSK_SHA256 = 6,
    LWAC_AKM_SAE = 8,
    LWAC_AKM_FT_SAE = 9,
};

enum lwac_wlan_sec {
    LWAC_SEC_OPEN = 0,
    LWAC_SEC_PSK = 1,
    LWAC_SEC_SAE = 2,
    LWAC_SEC_PSK_SAE = 3,
    LWAC_SEC_DPSK = 4,
    LWAC_SEC_DOT1X = 5,
};

/* Monotonic clock helper (never wall clock - AP clock jumps on NTP/ZD sync) */
int64_t lwac_mono_ms(void);
void lwac_log(int lvl, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void lwac_rand(uint8_t *buf, size_t len);
uint32_t lwac_crc32(const uint8_t *buf, size_t len);
void lwac_sha256(const uint8_t *buf, size_t len, uint8_t out[32]);

/* Big/little endian helpers */
static inline uint16_t lw_be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }
static inline uint32_t lw_be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline uint64_t lw_be64(const uint8_t *p) { return ((uint64_t)lw_be32(p) << 32) | lw_be32(p + 4); }
static inline uint16_t lw_le16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static inline void lw_put_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static inline void lw_put_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static inline void lw_put_be64(uint8_t *p, uint64_t v) { lw_put_be32(p, (uint32_t)(v >> 32)); lw_put_be32(p + 4, (uint32_t)v); }
static inline void lw_put_le16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }

/* Reassembly state for element 252 fragmented post-join messages */
struct lwac_reasm {
    uint8_t active;
    uint8_t msg_type;
    uint8_t seq;
    uint8_t count;
    uint8_t got[LWAC_MAX_FRAGS];
    uint16_t part_len[LWAC_MAX_FRAGS];
    uint8_t *parts[LWAC_MAX_FRAGS];
};

void lwac_reasm_reset(struct lwac_reasm *r);
/* Returns 1 when complete (caller owns *out_buf, must free); 0 if incomplete; -1 on error. */
int lwac_reasm_add(struct lwac_reasm *r, uint8_t msg_type, uint8_t seq,
                   const uint8_t *elems, size_t elems_len,
                   uint8_t **out_buf, size_t *out_len);

/* Crypto (lwac_crypto.c) */
struct lwac_keys {
    uint8_t mic_key[16];      /* PSK_SK[16:32] (also AES-CCM key) */
    uint8_t ccm_nonce[13];    /* PSK_SK[48:61] */
    uint8_t rekey_key[32];    /* PSK_SK[32:64] */
};

int lwac_auto_psk_generate(uint8_t psk[32], uint8_t sec_info[38]);
int lwac_auto_psk_recover(const uint8_t *sec_info, size_t len, uint8_t psk[32]);
int lwac_compute_rk0(const uint8_t *psk, size_t psk_len, const uint8_t sid[4],
                     const uint8_t ap_mac[6], const uint8_t ac_mac[6], uint8_t rk0[32]);
int lwac_aes_ecb_enc16(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
int lwac_aes_ecb_dec16(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);
int lwac_derive_session_keys(const uint8_t *top_key, size_t top_len, const uint8_t sid[4],
                             const uint8_t ap_mac[6], const uint8_t ac_mac[6],
                             const uint8_t anonce_raw[16], const uint8_t xnonce_raw[16],
                             const uint8_t wnonce_wire[16], struct lwac_keys *out);
int lwac_aes_cmac128(const uint8_t key[16], const uint8_t *msg, size_t len, uint8_t out[16]);
int lwac_aes_ccm_encrypt(const uint8_t key[16], const uint8_t nonce[13],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *plain, size_t plain_len,
                         uint8_t *out, size_t tag_len);
int lwac_aes_ccm_decrypt(const uint8_t key[16], const uint8_t nonce[13],
                         const uint8_t *aad, size_t aad_len,
                         const uint8_t *cipher, size_t cipher_len,
                         uint8_t *plain, size_t tag_len);
int lwac_append_psk_mic(uint8_t *buf, size_t len, size_t cap, const uint8_t mic_key[16], size_t *out_len);
int lwac_verify_psk_mic(const uint8_t *dgram, size_t len, const uint8_t mic_key[16]);

/* Station WPA2/WPA3 crypto */
int lwac_wpa_pmk(const char *pass, const uint8_t *ssid, size_t ssid_len, uint8_t pmk[32]);
int lwac_wpa_ptk(enum lwac_akm akm, const uint8_t pmk[32],
                 const uint8_t bssid[6], const uint8_t sta[6],
                 const uint8_t anonce[32], const uint8_t snonce[32],
                 uint8_t kck[16], uint8_t kek[16], uint8_t tk[16]);
int lwac_ft_ptk(const uint8_t xxkey[32], const uint8_t *ssid, size_t ssid_len, const uint8_t mdid[2],
                const uint8_t *r0kh, size_t r0kh_len, const uint8_t r1kh[6], const uint8_t bssid[6], const uint8_t sta[6],
                const uint8_t anonce[32], const uint8_t snonce[32],
                uint8_t kck[16], uint8_t kek[16], uint8_t tk[16], uint8_t r1_name[16]);
int lwac_wpa_eapol_mic(enum lwac_akm akm, const uint8_t kck[16],
                       const uint8_t *eapol, size_t len, uint8_t out[16]);
int lwac_aes_key_wrap(const uint8_t kek[16], const uint8_t *plain, size_t plain_len, uint8_t *out);

/* WPA3-SAE (Group 19 / P-256) */
int lwac_sae_hunt_and_peck(const uint8_t mac_a[6], const uint8_t mac_b[6],
                           const uint8_t *pass, size_t pass_len, uint8_t pwe[64]);
int lwac_sae_derive_pt(const uint8_t *ssid, size_t ssid_len,
                       const uint8_t *pass, size_t pass_len,
                       const uint8_t *id, size_t id_len, uint8_t pt[64]);
int lwac_sae_pwe_from_pt(const uint8_t pt[64], const uint8_t mac_a[6], const uint8_t mac_b[6],
                         uint8_t pwe[64]);
int lwac_sae_rand_scalar(uint8_t out[32]);
int lwac_sae_is_valid_scalar(const uint8_t scalar[32]);
int lwac_sae_is_valid_element(const uint8_t elem[64]);
int lwac_sae_commit(const uint8_t pwe[64], const uint8_t rand_s[32], const uint8_t mask[32],
                    uint8_t out_scalar[32], uint8_t out_elem[64]);
int lwac_sae_shared_secret(const uint8_t pwe[64], const uint8_t rand_s[32],
                           const uint8_t peer_scalar[32], const uint8_t peer_elem[64],
                           uint8_t out_k[32]);
int lwac_sae_derive_keys(const uint8_t k[32], const uint8_t scalar_a[32], const uint8_t scalar_b[32],
                         const uint8_t *rejected_groups, size_t rejected_len,
                         uint8_t kck[32], uint8_t pmk[32], uint8_t pmkid[16]);
int lwac_sae_confirm(const uint8_t kck[32], uint16_t send_confirm,
                     const uint8_t scalar[32], const uint8_t elem[64],
                     const uint8_t peer_scalar[32], const uint8_t peer_elem[64],
                     uint8_t out[32]);

/* Transport (lwac_transport.c) */
struct lwac_ppp_ctx {
    int pty_m, pty_s, chan_fd, unit_fd;
    int raw_fd; /* PowerPC: packets for the AP go in here, see ppp_send_ip */
    char ifname[IFNAMSIZ];
    uint8_t rx[8192];
    size_t rx_len;
    int rx_esc, rx_in;
};

struct lwac_transport {
    enum lwac_mode mode;
    uint32_t local_ip_n;
    uint32_t peer_ip_n;
    /* UDP mode sockets */
    int fd_ctrl;
    int fd_data;
    struct sockaddr_in ap_ctrl_addr;
    struct sockaddr_in ap_data_addr;
    int have_ap_ctrl;
    int have_ap_data;
    /* PPP mode state */
    struct lwac_ppp_ctx ppp;
    uint32_t last_ap_ip_n;
    uint16_t last_ap_cport;
    uint16_t last_ap_dport;
    /* Stats */
    unsigned long drop_fcs, drop_ip, icmp_echo, tx_err;
};

int lwac_transport_open(struct lwac_transport *t, enum lwac_mode mode,
                        const char *local_ip, const char *peer_ip);
void lwac_transport_close(struct lwac_transport *t);
int lwac_transport_fd(const struct lwac_transport *t, int which); /* 0=primary/ctrl, 1=data (or -1) */
int lwac_transport_send(struct lwac_transport *t, int is_data, const uint8_t *buf, size_t len);
typedef void (*lwac_rx_cb)(void *ctx, int is_data, const uint8_t *buf, size_t len);
void lwac_transport_read(struct lwac_transport *t, int which, lwac_rx_cb cb, void *ctx);

/* Cache & auth config (lwac_cache.c) */
struct lwac_wlan_blob {
    uint8_t used;
    uint8_t radio;
    uint16_t wlan_id;
    uint8_t hash[32];
    uint16_t len;
    uint8_t data[LWAC_MAX_WLAN_BLOB];
    /* Extracted key info for fast GTK diff */
    uint8_t gtk_id;
    uint8_t gtk[16];
    uint8_t have_gtk;
    uint8_t igtk_id;
    uint8_t igtk[16];
    uint8_t have_igtk;
};

/* What the AP makes the group keys of a network's VLANs from (Vendor 0x17), in the message the controller sent it in */
struct lwac_vlan_keys {
    uint8_t used;
    uint8_t radio;
    uint16_t wlan_id;
    uint8_t msg_type;
    uint16_t len;
    uint8_t data[LWAC_MAX_VLAN_KEYS];
};

struct lwac_cache {
    uint8_t valid;
    uint8_t ap_mac[6];
    uint8_t ap_ver[8];
    enum lwac_profile profile;
    uint32_t cfg_resp_len;
    uint8_t cfg_resp_hash[32];
    uint8_t cfg_resp[LWAC_MAX_CFG_RESP];
    struct lwac_wlan_blob wlans[LWAC_MAX_WLANS];
    struct lwac_vlan_keys vkeys[LWAC_MAX_WLANS];
};

struct lwac_dpsk_entry {
    uint8_t has_mac;
    uint8_t mac[6];
    uint16_t vlan;
    uint8_t pmk[32];
    uint32_t up_kbps, down_kbps;   /* the password's own rate limit; both 0 leaves it to the network */
};

/* Group key of one VLAN, where clients of a network have VLANs of their own (ZdGroupKeys.For). */
struct lwac_vlan_gtk {
    uint16_t vlan;
    uint8_t gtk_id;
    uint8_t gtk[16];
};

struct lwac_wlan_auth {
    uint8_t used;
    uint8_t radio;
    uint16_t wlan_id;
    uint8_t bssid[6];
    uint8_t ssid_len;
    char ssid[LWAC_MAX_SSID + 1];
    enum lwac_wlan_sec sec;
    uint8_t pmf;                   /* 0=disabled, 1=optional, 2=required */
    uint16_t vlan;
    uint8_t has_mdid;              /* 802.11r: the two mobility domain bytes as the element carries them */
    uint8_t mdid[2];
    uint16_t before_key_vlan;      /* a VLAN without traffic until the client has its key; 0 = its own VLAN */
    uint16_t idle_timeout;
    uint8_t has_pmk;
    uint8_t pmk[32];
    uint8_t pass_len;
    char pass[LWAC_MAX_PASS + 1];
    uint8_t has_pt;
    uint8_t pt[64];
    uint8_t has_gtk;
    uint8_t gtk_id;
    uint8_t gtk[16];
    uint8_t has_igtk;
    uint8_t igtk_id;
    uint8_t igtk[16];
    uint8_t rsn_len;
    uint8_t rsn[LWAC_MAX_RSN];
    uint8_t guest;                 /* its clients are restricted until the AP's portal signs them in */
    uint8_t approved_only;         /* only macs[approved_at] and on */
    uint16_t approved_at, approved_count;
    uint16_t akms;                 /* bit n: AKM n is allowed; 0 = those of the security */
    uint16_t dpsk_count;
    struct lwac_dpsk_entry dpsk[LWAC_MAX_DPSK];
    uint16_t vgtk_count;
    struct lwac_vlan_gtk vgtk[LWAC_MAX_DPSK + 1];
};

struct lwac_auth_db {
    enum lwac_profile profile;
    int has_profile;
    int has_ac_mac;
    uint8_t ac_mac[6];             /* the controller's: the AC address the AP knows, and 802.11r's key holder id */
    uint32_t radius_ip_n;          /* the AP's own RADIUS server */
    uint16_t radius_port;
    char radius_secret[64];
    uint16_t blocked_count, mac_count;   /* the blocked ones come first */
    uint8_t macs[LWAC_MAX_MACS][6];
    struct lwac_wlan_auth wlans[LWAC_MAX_WLANS];
};

int lwac_cache_load(struct lwac_cache *c, const char *path);
int lwac_cache_save(const struct lwac_cache *c, const char *path);
int lwac_cache_set_cfg_resp(struct lwac_cache *c, const uint8_t *payload, size_t len);
int lwac_cache_upsert_wlan(struct lwac_cache *c, uint8_t radio, uint16_t wlan_id,
                           const uint8_t *payload, size_t len, int *out_changed, int *out_gtk_only);
int lwac_cache_update_wlan_key(struct lwac_cache *c, uint8_t radio, uint16_t wlan_id,
                               const uint8_t *payload, size_t len, int *out_changed);
int lwac_cache_note_vlan_keys(struct lwac_cache *c, uint8_t msg_type, const uint8_t *payload, size_t len);
struct lwac_app;
int lwac_cache_remove_wlan(struct lwac_cache *c, uint8_t radio, uint16_t wlan_id);
void lwac_sync_wlan_keys(struct lwac_app *app, uint8_t radio, uint16_t wlan_id,
                         const uint8_t *payload, size_t len);
int lwac_auth_load(struct lwac_auth_db *db, const char *path);
int lwac_auth_admits(const struct lwac_auth_db *db, const struct lwac_wlan_auth *w, const uint8_t mac[6]);
struct lwac_wlan_auth *lwac_auth_find_bssid(struct lwac_auth_db *db, const uint8_t bssid[6]);
struct lwac_wlan_auth *lwac_auth_find_id(struct lwac_auth_db *db, uint8_t radio, uint16_t wlan_id);

/* Profile helper */
enum lwac_profile lwac_profile_from_str(const char *s);
enum lwac_profile lwac_profile_from_ver(const uint8_t ver[8]);
const char *lwac_profile_name(enum lwac_profile p);
int lwac_sysinfo_keep_ac_offset(enum lwac_profile p, int *off_550, int *off_551);
/* Rewrites SysInfo 0x550=0, 0x551=1 in-place inside a 0x0b/0x0c element block (returns 1 if patched). */
int lwac_patch_sysinfo_keep_ac(uint8_t *elems, size_t len, enum lwac_profile p);
/* SHA-256 of 0x0b Configure Response with the 4-byte SysInfo.Time (sp+0x0c) masked out. */
void lwac_hash_cfg_resp(const uint8_t *elems, size_t len, uint8_t out_hash[32]);

/* Station authenticator (lwac_sta.c) */
enum lwac_sta_state {
    LWAC_STA_FREE = 0,
    LWAC_STA_SAE_COMMITTED,
    LWAC_STA_ASSOCIATED,
    LWAC_STA_EAP,
    LWAC_STA_M1_SENT,
    LWAC_STA_M3_SENT,
    LWAC_STA_JOINED,
};

struct lwac_sta_entry {
    enum lwac_sta_state state;
    uint8_t mac[6];
    uint8_t bssid[6];
    uint8_t radio;
    uint16_t wlan_id;
    uint16_t aid;
    uint16_t vlan;
    uint32_t up_kbps, down_kbps;
    enum lwac_akm akm;
    uint8_t pmf;
    uint8_t h2e;
    uint8_t sae_rand[32];
    uint8_t sae_pwe[64];
    uint8_t sae_scalar[32];
    uint8_t sae_elem[64];
    uint8_t sae_peer_scalar[32];
    uint8_t sae_peer_elem[64];
    uint8_t sae_kck[32];
    uint8_t sae_pmk[32];
    uint8_t sae_pmkid[16];
    uint16_t sae_send_confirm;
    uint8_t have_sae_pmk;
    uint8_t sae_fresh;             /* confirmed, and no association since */
    struct lwac_eap *eap;
    uint8_t pmk[32];
    uint8_t anonce[32];
    uint8_t kck[16];
    uint8_t kek[16];
    uint8_t tk[16];
    uint64_t replay;
    uint64_t m3_from;
    uint8_t retries;
    int64_t next_retry_ms;
    int64_t last_seen_ms;
    uint8_t sta_rsn_len;
    uint8_t sta_rsn[LWAC_MAX_RSN];
    uint8_t ft_r1_name[16];
    uint8_t last_m3[LWAC_MAX_EAPOL];
    size_t last_m3_len;
    uint8_t last_m1[160];
    size_t last_m1_len;
};

struct lwac_app;

void lwac_sta_note_mobile(struct lwac_app *app, const uint8_t *payload, size_t len);
void lwac_sta_handle_data(struct lwac_app *app, const uint8_t *dgram, size_t len);
void lwac_sta_tick(struct lwac_app *app, int64_t now_ms);
void lwac_sta_clear(struct lwac_app *app);
int lwac_sta_reload_auth(struct lwac_app *app);
void lwac_sta_start_4way(struct lwac_app *app, struct lwac_wlan_auth *w, struct lwac_sta_entry *s);
void lwac_sta_drop(struct lwac_app *app, const struct lwac_wlan_auth *w, struct lwac_sta_entry *s, uint16_t reason);
int lwac_send_eapol(struct lwac_app *app, uint8_t radio, uint16_t wlan_id, const uint8_t dst[6], const uint8_t bssid[6],
                    const uint8_t *eapol, size_t eapol_len);
int lwac_build_restriction(enum lwac_profile prof, const struct lwac_wlan_auth *w, const uint8_t sta_mac[6],
                           uint8_t *out, size_t cap_out, size_t *out_len);

/* 802.1X (lwac_eap.c) */
void lwac_eap_start(struct lwac_app *app, struct lwac_sta_entry *s);
void lwac_eap_rx(struct lwac_app *app, const struct lwac_wlan_auth *w, struct lwac_sta_entry *s, const uint8_t *eapol, size_t len);
void lwac_eap_from_server(struct lwac_app *app, const uint8_t *buf, size_t len);
void lwac_eap_read(struct lwac_app *app);
void lwac_eap_tick(struct lwac_app *app, struct lwac_sta_entry *s, int64_t now_ms);
void lwac_eap_free(struct lwac_sta_entry *s);

/* The controller's messages and commands of a join, after a restart without it (lwac_replay.c) */
int lwac_replay_start(struct lwac_app *app);
int lwac_replay_answer(struct lwac_app *app, uint8_t msg_type, uint8_t seq);
void lwac_replay_tick(struct lwac_app *app, int64_t now_ms);

/* The AP's reports while the controller is away (lwac_store.c) */
void lwac_store_report(struct lwac_app *app, uint8_t type, const uint8_t *p, size_t len, int64_t now_ms);
void lwac_store_confirmed(struct lwac_app *app, int64_t sent_ms);
void lwac_store_begin(struct lwac_app *app);
void lwac_store_change_state(struct lwac_app *app);
void lwac_store_tick(struct lwac_app *app, int64_t now_ms);
int lwac_build_add_mobile(enum lwac_profile prof, const struct lwac_wlan_auth *w,
                          const uint8_t sta_mac[6], uint16_t aid,
                          uint16_t cap, uint16_t listen_iv, uint8_t wmm_present, uint8_t qos_info,
                          const uint8_t *rates_elem, size_t rates_len,
                          const uint8_t *ht_elem, size_t ht_len,
                          const uint8_t *rsn_elem, size_t rsn_len,
                          const uint8_t *ft_elem, size_t ft_len,
                          uint8_t *out, size_t cap_out, size_t *out_len);
int lwac_build_update_mobile_key(enum lwac_profile prof, const struct lwac_wlan_auth *w,
                                 const uint8_t sta_mac[6], const uint8_t tk[16],
                                 uint32_t up_kbps, uint32_t down_kbps,
                                 uint8_t *out, size_t cap_out, size_t *out_len);
int lwac_build_delete_mobile(const struct lwac_wlan_auth *w, const uint8_t sta_mac[6],
                             uint16_t aid, uint16_t reason,
                             uint8_t *out, size_t cap_out, size_t *out_len);

/* Southbound AC state (lwac_proto.c) */
struct lwac_sb {
    enum lwac_wtp_state state;
    uint8_t ap_mac[6];
    uint8_t ac_mac[6];
    uint8_t ap_ver[8];
    uint8_t sid[4];
    uint32_t sid_u32;
    uint8_t auto_psk[32];
    uint8_t sec_info[38];
    uint8_t anonce[16];
    uint8_t xnonce[16];
    int have_xnonce;
    int keyed;
    struct lwac_keys keys;
    uint8_t out_seq;
    int64_t last_rx_ms;
    int64_t last_echo_ms;
    struct lwac_reasm reasm;
    /* Captured raw apmgr messages for northbound replay */
    uint8_t disc_req[2048];
    size_t disc_req_len;
    uint8_t join_req[2048];
    size_t join_req_len;
    uint8_t cfg_req[LWAC_MAX_CFG_REQ];
    size_t cfg_req_len;
    uint8_t chg_st_req[2048];
    size_t chg_st_req_len;
    /* Applied config hashes (for zero-drop diff on upstream reconnect) */
    int applied_cfg_valid;
    uint8_t applied_cfg_hash[32];
    int applied_wlan_valid[LWAC_MAX_WLANS];
    uint8_t applied_wlan_radio[LWAC_MAX_WLANS];
    uint16_t applied_wlan_id[LWAC_MAX_WLANS];
    uint8_t applied_wlan_hash[LWAC_MAX_WLANS][32];
    /* In-flight Add WLAN waiting for southbound 0x26 Result=0 before committing */
    int pend_wlan_valid;
    uint8_t pend_wlan_seq;
    uint8_t pend_wlan_radio;
    uint16_t pend_wlan_id;
    uint8_t pend_wlan_hash[32];
    int offline_replayed;
};

int lwac_sb_send_encrypted(struct lwac_app *app, uint8_t msg_type, uint8_t seq,
                           const uint8_t *payload, size_t payload_len);
int lwac_sb_send_mob_req(struct lwac_app *app, const uint8_t *elems, size_t elems_len);
void lwac_sb_handle_ctrl(struct lwac_app *app, const uint8_t *dgram, size_t len);
void lwac_sb_handle_data(struct lwac_app *app, const uint8_t *dgram, size_t len);
void lwac_sb_replay_offline_config(struct lwac_app *app);
void lwac_sb_commit_applied_wlan(struct lwac_sb *sb, uint8_t radio, uint16_t wid,
                                 const uint8_t hash[32]);
int lwac_build_disc_resp(const struct lwac_sb *sb, uint8_t seq, const uint8_t sid[4],
                         uint32_t peer_ip_n, uint8_t *out, size_t cap, size_t *out_len);

/* Northbound proxy state (lwac_proxy.c) */
struct lwac_nb {
    int fd_ctrl;
    int fd_data;
    struct sockaddr_in up_ctrl;
    struct sockaddr_in up_data;
    int enabled;
    enum lwac_wtp_state state;
    uint8_t ap_mac[6];
    uint8_t ac_mac[6];
    uint8_t sid[4];
    uint32_t sid_u32;
    uint8_t auto_psk[32];
    uint8_t anonce_raw[16];
    uint8_t xnonce_raw[16];
    uint8_t wnonce_raw[16];
    uint8_t wnonce_wire[16];
    int keyed;
    struct lwac_keys keys;
    uint8_t seq;
    int online;                     /* 1 when upstream is in RUN and answering Echo */
    int missed_echo;
    int64_t next_action_ms;
    int64_t last_rx_ms;
    int64_t last_echo_sent_ms;
    int64_t backoff_ms;
    struct lwac_reasm reasm;
};

int lwac_nb_open(struct lwac_nb *nb, const char *upstream_ip);
void lwac_nb_close(struct lwac_nb *nb);
void lwac_nb_reset(struct lwac_nb *nb);
void lwac_nb_kick(struct lwac_nb *nb);
void lwac_nb_handle_ctrl(struct lwac_app *app, const uint8_t *dgram, size_t len);
void lwac_nb_handle_data(struct lwac_app *app, const uint8_t *dgram, size_t len);
void lwac_nb_tick(struct lwac_app *app, int64_t now_ms);
int lwac_nb_send_encrypted(struct lwac_app *app, uint8_t msg_type, uint8_t seq,
                           const uint8_t *payload, size_t payload_len);
int lwac_nb_send_data(struct lwac_app *app, const uint8_t *dgram, size_t len);

/* Top-level application context */
struct lwac_store {                 /* lwac_store.c */
    uint8_t *buf;
    size_t size, head, used, count;
    int sending, state_held;
    int64_t next_ms;
};

struct lwac_app {
    enum lwac_mode mode;
    const char *local_ip;
    const char *peer_ip;
    const char *upstream_ip;
    const char *cache_path;
    const char *auth_path;
    const char *replay_path;
    const char *script_path;
    int log_level;
    int offline_grace_ms;           /* Wait before offline config replay if upstream unreachable on boot */
    int64_t sb_cfg_req_at_ms;
    int pending_cfg_resp;
    uint8_t pending_cfg_seq;
    struct lwac_transport tr;
    struct lwac_sb sb;
    struct lwac_nb nb;
    struct lwac_cache cache;
    struct lwac_auth_db auth;
    struct lwac_sta_entry stas[LWAC_MAX_STAS];
    uint16_t next_aid;
    int radius_fd;                  /* 0 or -1 = none yet */
    uint8_t radius_id;
    uint8_t *replay;                /* being sent */
    size_t replay_len, replay_at;
    uint8_t replay_seq, replay_tries;
    int64_t replay_sent_ms;
    struct lwac_store store;
    int script_runs, script_pid;
    int64_t script_at_ms;
    /* Association ids of the clients the controller let in: a client let in offline must not get one of theirs. */
    struct { uint8_t mac[6]; uint8_t radio; } aids[LWAC_MAX_AID + 1];
    /* Optional test hook: if non-NULL, overrides southbound/northbound packet sends in unit tests */
    int (*test_sb_send)(void *ctx, int is_data, const uint8_t *buf, size_t len);
    int (*test_nb_send)(void *ctx, int is_data, const uint8_t *buf, size_t len);
    int (*test_radius_send)(void *ctx, const uint8_t *buf, size_t len);
    void *test_ctx;
};

int rmc_lwac_main(int argc, char *argv[]);

#endif
