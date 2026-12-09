/*
 * itlwm-eapd: WPA/WPA2-Enterprise (802.1X) supplicant helper for itlwm.
 *
 * itlwm (the kernel driver) only does the EAPOL-Key (4-way) handshake. This
 * daemon runs the EAP exchange itself (hostap's EAP peer: PEAP/TTLS/TLS...)
 * on top of the EAPOL frames the driver forwards, and gives the resulting PMK
 * back to the driver, which then completes the 4-way handshake.
 *
 * Configuration is read from stdin (one key=value per line, ended by "go" or
 * EOF) so credentials never show up in the process list:
 *   method=PEAP|TTLS|TLS     identity=...    password=...
 *   phase2=auth=MSCHAPV2     anonymous_identity=...
 *   ca_cert=/path/ca.pem     domain_suffix_match=example.com
 *   client_cert=... private_key=... private_key_passwd=...
 *   pin_sha256=<hex>   accept only the server certificate with this SHA-256
 *   probe=1            print "CERT <sha256> <subject>" and exit before any
 *                      inner authentication (password is never sent)
 *
 * stdout: "STATUS <text>" lines; last one is SUCCESS, FAILURE or TIMEOUT.
 */
#include "includes.h"
#include "common.h"
#include "eloop.h"
#include "eap_peer/eap.h"
#include "eap_peer/eap_config.h"
#include "eap_peer/eap_methods.h"
#include "eapol_supp/eapol_supp_sm.h"
#include "rsn_supp/wpa.h"
#include "crypto/tls.h"
#include "common/ieee802_1x_defs.h"

#include <sys/stat.h>
#include <IOKit/IOKitLib.h>
#include "../ClientKit/Api.h"

int eap_register_methods(void);

#define POLL_INTERVAL_US 10000
#define AUTH_TIMEOUT_SEC 60
#define EAPOL_VERSION_SUPP 2

struct eapd {
    io_connect_t con;
    struct eapol_sm *sm;
    struct eap_peer_config conf;
    u8 bssid[ETH_ALEN];
    bool have_bssid;
    bool authenticated;
    bool probe;              /* only learn the server certificate, never send credentials */
    char pin[65];            /* expected SHA-256 of the server certificate (hex), or "" */
    bool rx_seen;
    int start_sent;
};

static struct eapd D;

static void status(const char *s)
{
    printf("STATUS %s\n", s);
    fflush(stdout);
}

/* Short per-frame trace, so a stuck exchange can be diagnosed from the STATUS lines. */
static void trace(const char *dir, const u8 *buf, size_t len, int kr)
{
    static int n;
    char line[96];

    if (n++ >= 60 || len < 4)
        return;
    if (buf[1] == IEEE802_1X_TYPE_EAP_PACKET && len >= 9)
        snprintf(line, sizeof(line), "%s EAP code=%u id=%u type=%u len=%zu kr=%d",
                 dir, buf[4], buf[5], buf[8], len, kr);
    else
        snprintf(line, sizeof(line), "%s EAPOL type=%u len=%zu kr=%d", dir, buf[1], len, kr);
    status(line);
}

static kern_return_t ioc(int ctl, bool get, void *data, size_t len)
{
    return _nake_ioctl(D.con, &ctl, get, data, len);
}

static int eapol_tx(const u8 *buf, size_t len)
{
    struct ioctl_eapol f;

    if (len > EAPOL_MAX_FRAME_LEN)
        return -1;
    memset(&f, 0, sizeof(f));
    f.version = IOCTL_VERSION;
    f.len = (unsigned)len;
    memcpy(f.data, buf, len);
    kern_return_t kr = ioc(IOCTL_80211_EAPOL_TX, false, &f, sizeof(f));
    trace("tx", buf, len, (int)kr);
    return kr == KERN_SUCCESS ? 0 : -1;
}

/* eapol_ctx->eapol_send: wrap EAP packet / Start / Logoff in an EAPOL header */
static int eapd_eapol_send(void *ctx, int type, const u8 *buf, size_t len)
{
    u8 frame[EAPOL_MAX_FRAME_LEN];

    if (len + 4 > sizeof(frame))
        return -1;
    frame[0] = EAPOL_VERSION_SUPP;
    frame[1] = (u8)type;
    WPA_PUT_BE16(frame + 2, (u16)len);
    memcpy(frame + 4, buf, len);
    return eapol_tx(frame, len + 4);
}

static void eapd_set_config_blob(void *ctx, struct wpa_config_blob *blob)
{
    os_free(blob);
}

static const struct wpa_config_blob *eapd_get_config_blob(void *ctx, const char *name)
{
    return NULL;
}

/* Server certificate seen during the TLS handshake (leaf is depth 0). */
static void eapd_cert_cb(void *ctx, struct tls_cert_data *cert, const char *cert_hash)
{
    char hex[65];

    if (cert->depth != 0 || !cert->hash || cert->hash_len != 32)
        return;
    wpa_snprintf_hex(hex, sizeof(hex), cert->hash, 32);
    if (D.probe) {
        printf("CERT %s %s\n", hex, cert->subject ? cert->subject : "");
        fflush(stdout);
        exit(0);
    }
    if (D.pin[0] && strcasecmp(D.pin, hex) != 0) {
        status("server certificate does not match the trusted one");
        printf("FAILURE\n");
        fflush(stdout);
        exit(1);
    }
}

static void eapd_cb(struct eapol_sm *eapol, enum eapol_supp_result result, void *ctx)
{
    struct ioctl_pmk pmk;

    if (result != EAPOL_SUPP_RESULT_SUCCESS) {
        status("EAP authentication failed");
        printf("FAILURE\n");
        fflush(stdout);
        eloop_terminate();
        return;
    }
    memset(&pmk, 0, sizeof(pmk));
    pmk.version = IOCTL_VERSION;
    if (eapol_sm_get_key(eapol, pmk.pmk, sizeof(pmk.pmk)) != 0) {
        status("EAP succeeded but produced no key material");
        printf("FAILURE\n");
        fflush(stdout);
        eloop_terminate();
        return;
    }
    if (ioc(IOCTL_80211_PMK, false, &pmk, sizeof(pmk)) != KERN_SUCCESS) {
        status("driver rejected the PMK (not associated?)");
        printf("FAILURE\n");
        fflush(stdout);
        eloop_terminate();
        return;
    }
    os_memset(&pmk, 0, sizeof(pmk));
    if (!D.authenticated) {
        D.authenticated = true;
        status("EAP authentication succeeded, PMK installed");
        printf("SUCCESS\n");
        fflush(stdout);
    }
}

static bool link_assoc(void)
{
    struct ioctl_state st;

    memset(&st, 0, sizeof(st));
    if (ioc(IOCTL_80211_STATE, true, &st, sizeof(st)) != KERN_SUCCESS)
        return false;
    return st.state >= ITL80211_S_ASSOC;
}

static bool read_bssid(u8 *out)
{
    struct ioctl_nw_bssid b;

    memset(&b, 0, sizeof(b));
    if (ioc(IOCTL_80211_NW_BSSID, true, &b, sizeof(b)) != KERN_SUCCESS)
        return false;
    memcpy(out, b.bssid, ETH_ALEN);
    return true;
}

static void poll_timeout(void *eloop_ctx, void *timeout_ctx)
{
    struct ioctl_eapol f;
    u8 bssid[ETH_ALEN];
    bool assoc = link_assoc();

    if (!assoc) {
        if (D.have_bssid) {
            status("link lost");
            printf("FAILURE\n");
            fflush(stdout);
            eloop_terminate();
            return;
        }
    } else if (!D.have_bssid) {
        if (read_bssid(bssid)) {
            memcpy(D.bssid, bssid, ETH_ALEN);
            D.have_bssid = true;
            status("associated, starting EAP");
            eapol_sm_notify_portEnabled(D.sm, true);
        }
    } else if (read_bssid(bssid) && memcmp(bssid, D.bssid, ETH_ALEN) != 0) {
        status("roamed to another AP");
        printf("FAILURE\n");
        fflush(stdout);
        eloop_terminate();
        return;
    }

    if (D.have_bssid) {
        for (;;) {
            memset(&f, 0, sizeof(f));
            if (ioc(IOCTL_80211_EAPOL_RX, true, &f, sizeof(f)) != KERN_SUCCESS || f.len < 4)
                break;
            D.rx_seen = true;
            trace("rx", f.data, f.len, 0);
            eapol_sm_rx_eapol(D.sm, D.bssid, f.data, f.len, FRAME_ENCRYPTION_UNKNOWN);
        }
    }
    eloop_register_timeout(0, POLL_INTERVAL_US, poll_timeout, NULL, NULL);
}

/* Many APs start with EAP-Request/Identity, a few wait for EAPOL-Start. */
static void start_timeout(void *eloop_ctx, void *timeout_ctx)
{
    if (D.have_bssid && !D.rx_seen) {
        static const u8 start[4] = { EAPOL_VERSION_SUPP, IEEE802_1X_TYPE_EAPOL_START, 0, 0 };
        eapol_tx(start, sizeof(start));
    }
    if (!D.rx_seen && ++D.start_sent < 5)
        eloop_register_timeout(2, 0, start_timeout, NULL, NULL);
}

static void auth_timeout(void *eloop_ctx, void *timeout_ctx)
{
    if (!D.authenticated) {
        status("timed out");
        printf("TIMEOUT\n");
        fflush(stdout);
        eloop_terminate();
    }
}

static void term_handler(int sig, void *signal_ctx)
{
    eloop_terminate();
}

static u8 *dup_str(const char *s, size_t *len)
{
    *len = strlen(s);
    return (u8 *)os_strdup(s);
}

/* Reads credentials from stdin; returns 0 on success. */
static int read_config(struct eap_peer_config *c)
{
    char line[512];
    char method[16] = "PEAP";
    int type;
    struct eap_method_type *m;

    while (fgets(line, sizeof(line), stdin)) {
        char *v = strchr(line, '=');
        size_t n = strlen(line);

        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (strcmp(line, "go") == 0)
            break;
        if (!v)
            continue;
        *v++ = '\0';
        if (!strcmp(line, "method"))
            snprintf(method, sizeof(method), "%s", v);
        else if (!strcmp(line, "identity"))
            c->identity = dup_str(v, &c->identity_len);
        else if (!strcmp(line, "anonymous_identity"))
            c->anonymous_identity = dup_str(v, &c->anonymous_identity_len);
        else if (!strcmp(line, "password"))
            c->password = dup_str(v, &c->password_len);
        else if (!strcmp(line, "phase2"))
            c->phase2 = os_strdup(v);
        else if (!strcmp(line, "ca_cert"))
            c->cert.ca_cert = os_strdup(v);
        else if (!strcmp(line, "domain_suffix_match"))
            c->cert.domain_suffix_match = os_strdup(v);
        else if (!strcmp(line, "pin_sha256"))
            snprintf(D.pin, sizeof(D.pin), "%s", v);
        else if (!strcmp(line, "probe"))
            D.probe = !strcmp(v, "1");
        else if (!strcmp(line, "client_cert"))
            c->cert.client_cert = os_strdup(v);
        else if (!strcmp(line, "private_key"))
            c->cert.private_key = os_strdup(v);
        else if (!strcmp(line, "private_key_passwd"))
            c->cert.private_key_passwd = os_strdup(v);
    }
    memset_s(line, sizeof(line), 0, sizeof(line));

    if (!strcasecmp(method, "PEAP"))
        type = EAP_TYPE_PEAP;
    else if (!strcasecmp(method, "TTLS"))
        type = EAP_TYPE_TTLS;
    else if (!strcasecmp(method, "TLS"))
        type = EAP_TYPE_TLS;
    else
        return -1;
    if (!c->identity)
        return -1;
    if (type != EAP_TYPE_TLS && !D.probe && (!c->password || !c->phase2))
        return -1;
    /* never run unauthenticated against an unknown server */
    if (!D.probe && !c->cert.ca_cert && !D.pin[0])
        return -1;
    if (D.probe && !c->password) {
        /* placeholder so the EAP method starts; it is never transmitted */
        c->password = dup_str("probe", &c->password_len);
        if (!c->phase2)
            c->phase2 = os_strdup("auth=MSCHAPV2");
    }
    m = os_calloc(2, sizeof(*m));
    if (!m)
        return -1;
    m[0].vendor = EAP_VENDOR_IETF;
    m[0].method = type;
    m[1].vendor = EAP_VENDOR_IETF;
    m[1].method = EAP_TYPE_NONE;
    c->eap_methods = m;
    c->fragment_size = 1300;
    return 0;
}

int main(int argc, char **argv)
{
    struct eapol_ctx *ctx;
    struct eapol_config conf;
    struct tls_config tconf;

    setvbuf(stdout, NULL, _IOLBF, 0);
    memset(&D, 0, sizeof(D));
    if (getenv("ITLWM_EAPD_DEBUG")) {
        /* Opt-in protocol trace for diagnosing a failing login. Per-user, mode 0600, rewritten every run.
         * It contains the user name and the tunnelled exchange, so it is off by default. */
        const char *tmp = getenv("TMPDIR");
        char path[512];
        snprintf(path, sizeof(path), "%s/itlwm-eapd.log", tmp && *tmp ? tmp : "/tmp");
        umask(077);
        unlink(path);
        wpa_debug_level = MSG_DEBUG;
        wpa_debug_open_file(path);
    }
    if (read_config(&D.conf) != 0) {
        status("invalid configuration");
        printf("FAILURE\n");
        return 2;
    }
    if (!open_adapter(&D.con)) {
        status("itlwm kext not found");
        printf("FAILURE\n");
        return 2;
    }
    {
        struct ioctl_eapol probe;
        kern_return_t pr = ioc(IOCTL_80211_EAPOL_RX, true, &probe, sizeof(probe));
        if (pr != KERN_SUCCESS && pr != kIONoScanResult) {
            status("itlwm.kext has no 802.1X support, update it");
            printf("FAILURE\n");
            return 2;
        }
    }
    if (eloop_init()) {
        printf("FAILURE\n");
        return 2;
    }
    if (eap_register_methods()) {
        status("cannot register EAP methods");
        printf("FAILURE\n");
        return 2;
    }
    ctx = os_zalloc(sizeof(*ctx));
    if (!ctx)
        return 2;
    ctx->ctx = &D;
    ctx->msg_ctx = &D;
    ctx->cb = eapd_cb;
    ctx->cb_ctx = &D;
    ctx->eapol_send_ctx = &D;
    ctx->eapol_send = eapd_eapol_send;
    ctx->set_config_blob = eapd_set_config_blob;
    ctx->get_config_blob = eapd_get_config_blob;
    ctx->cert_cb = eapd_cert_cb;
    ctx->cert_in_cb = 1; /* the certificate hash is only computed when the cert is passed along */
    D.sm = eapol_sm_init(ctx);
    if (!D.sm)
        return 2;
    memset(&conf, 0, sizeof(conf));
    conf.fast_reauth = 1;
    /* No EAPOL-Key in this state machine (the kext does the 4-way handshake): let EAP success
     * authorize the port, otherwise the result callback never fires. */
    conf.accept_802_1x_keys = 1;
    conf.required_keys = 0;
    eapol_sm_notify_config(D.sm, &D.conf, &conf);
    eapol_sm_notify_portValid(D.sm, false);
    (void)tconf;

    eloop_register_signal_terminate(term_handler, NULL);
    eloop_register_timeout(0, POLL_INTERVAL_US, poll_timeout, NULL, NULL);
    eloop_register_timeout(2, 0, start_timeout, NULL, NULL);
    eloop_register_timeout(AUTH_TIMEOUT_SEC, 0, auth_timeout, NULL, NULL);
    status("waiting for association");
    eloop_run();

    eapol_sm_deinit(D.sm);
    eloop_destroy();
    close_adapter(D.con);
    return D.authenticated ? 0 : 1;
}
