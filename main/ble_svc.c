#include "ble_svc.h"
#include "runtime.h"

#include <stdio.h>
#include <string.h>

#include <inttypes.h>

#include "driver/gpio.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "host/ble_gap.h"
#include "host/ble_hs.h"
#include "host/ble_sm.h"
#include "host/ble_store.h"
#include "host/ble_uuid.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"

/* 128-bit UUIDs, little-endian byte order for NimBLE.
 * 8a1c0001-4e57-4b21-9c30-5f1a2b3c4d5e  service
 * 8a1c0002-4e57-4b21-9c30-5f1a2b3c4d5e  alert notify
 * 8a1c0003-4e57-4b21-9c30-5f1a2b3c4d5e  status read
 * 8a1c0004-4e57-4b21-9c30-5f1a2b3c4d5e  config read and write
 * 8a1c0005-4e57-4b21-9c30-5f1a2b3c4d5e  alert history read
 */
static const ble_uuid128_t UUID_SVC =
    BLE_UUID128_INIT(0x5e, 0x4d, 0x3c, 0x2b, 0x1a, 0x5f, 0x30, 0x9c,
                     0x21, 0x4b, 0x57, 0x4e, 0x01, 0x00, 0x1c, 0x8a);
static const ble_uuid128_t UUID_ALERT =
    BLE_UUID128_INIT(0x5e, 0x4d, 0x3c, 0x2b, 0x1a, 0x5f, 0x30, 0x9c,
                     0x21, 0x4b, 0x57, 0x4e, 0x02, 0x00, 0x1c, 0x8a);
static const ble_uuid128_t UUID_STATUS =
    BLE_UUID128_INIT(0x5e, 0x4d, 0x3c, 0x2b, 0x1a, 0x5f, 0x30, 0x9c,
                     0x21, 0x4b, 0x57, 0x4e, 0x03, 0x00, 0x1c, 0x8a);
static const ble_uuid128_t UUID_CONFIG =
    BLE_UUID128_INIT(0x5e, 0x4d, 0x3c, 0x2b, 0x1a, 0x5f, 0x30, 0x9c,
                     0x21, 0x4b, 0x57, 0x4e, 0x04, 0x00, 0x1c, 0x8a);
static const ble_uuid128_t UUID_HISTORY =
    BLE_UUID128_INIT(0x5e, 0x4d, 0x3c, 0x2b, 0x1a, 0x5f, 0x30, 0x9c,
                     0x21, 0x4b, 0x57, 0x4e, 0x05, 0x00, 0x1c, 0x8a);

static const char *TAG = "ble";

#define BLE_WRITE_MAX 240
#define BLE_READ_MAX 1800

static SemaphoreHandle_t s_mu;
static ble_svc_cbs_t s_cbs;
static uint16_t s_alert_handle;
static uint16_t s_status_handle;
static uint16_t s_config_handle;
static uint16_t s_history_handle;
static uint16_t s_conn = BLE_HS_CONN_HANDLE_NONE;
static int s_notify;
static uint8_t s_own_addr_type;
static char s_name[21];
static int s_store_ready;

void ble_store_config_init(void);

/* BOOT is GPIO0, the strapping button. Held low at startup means erase
 * NimBLE's bond namespace only. The watch config namespace is left alone.
 * FPGA pins are not touched. */
static void maybe_clear_bonds(void)
{
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << GPIO_NUM_0,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type = GPIO_INTR_DISABLE,
    };
    nvs_handle_t h;
    esp_err_t err;

    gpio_config(&io);
    if (gpio_get_level(GPIO_NUM_0) != 0) {
        return;
    }
    err = nvs_open("nimble_bond", NVS_READONLY, &h);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGW(TAG, "BOOT held, no BLE bonds stored");
        return;
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "BOOT held, bond store not opened: %s", esp_err_to_name(err));
        return;
    }
    nvs_close(h);
    err = nvs_open("nimble_bond", NVS_READWRITE, &h);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "BOOT held, bond store not opened: %s", esp_err_to_name(err));
        return;
    }
    nvs_erase_all(h);
    nvs_commit(h);
    nvs_close(h);
    ESP_LOGW(TAG, "BOOT held, BLE bonds erased");
}

static int passkey_value(uint32_t *out)
{
    uint32_t key = runtime_passkey();
    if (key > 999999) {
        return -1;
    }
    *out = key;
    return 0;
}

void ble_svc_clear_bonds(void)
{
    nvs_handle_t h;
    esp_err_t err = nvs_open("nimble_bond", NVS_READWRITE, &h);
    if (err == ESP_OK) {
        nvs_erase_all(h);
        nvs_commit(h);
        nvs_close(h);
    }
    if (s_store_ready && ble_store_clear() != 0) {
        ESP_LOGW(TAG, "bond store clear returned an error; NVS was still erased");
    }
    ESP_LOGW(TAG, "BLE bonds cleared, the phone has to pair again");
}

/* Config reads and writes need an encrypted, MITM-authenticated link.
 * The stack also enforces the characteristic flags before this runs. */
static int require_paired(uint16_t conn_handle)
{
    struct ble_gap_conn_desc desc;
    if (ble_gap_conn_find(conn_handle, &desc) != 0 || !desc.sec_state.authenticated) {
        return BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
    }
    if (!desc.sec_state.encrypted) {
        return BLE_ATT_ERR_INSUFFICIENT_ENC;
    }
    return 0;
}

static int append_full(struct os_mbuf *om, const char *text)
{
    size_t len = strlen(text);
    int rc = os_mbuf_append(om, text, len);
    return rc == 0 ? 0 : BLE_ATT_ERR_INSUFFICIENT_RES;
}

static int read_into(struct os_mbuf *om, int (*fn)(char *, size_t, void *))
{
    /* GATT access runs on the NimBLE host task, one call at a time. */
    static char buf[BLE_READ_MAX];
    int n;
    if (fn == NULL) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    n = fn(buf, sizeof(buf), s_cbs.ctx);
    if (n < 0 || (size_t)n >= sizeof(buf)) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    buf[n] = '\0';
    return append_full(om, buf);
}

static int gatt_access(uint16_t conn_handle, uint16_t attr_handle,
                       struct ble_gatt_access_ctxt *ctxt, void *arg)
{
    (void)conn_handle;
    (void)arg;
    if (ctxt->op == BLE_GATT_ACCESS_OP_READ_CHR) {
        if (attr_handle == s_status_handle) {
            return read_into(ctxt->om, s_cbs.read_status);
        }
        if (attr_handle == s_alert_handle) {
            return read_into(ctxt->om, s_cbs.read_alert);
        }
        if (attr_handle == s_config_handle) {
            int sec = require_paired(conn_handle);
            if (sec != 0) {
                return sec;
            }
            return read_into(ctxt->om, s_cbs.read_config);
        }
        if (attr_handle == s_history_handle) {
            int sec = require_paired(conn_handle);
            if (sec != 0) {
                return sec;
            }
            return read_into(ctxt->om, s_cbs.read_history);
        }
        return BLE_ATT_ERR_UNLIKELY;
    }
    if (ctxt->op == BLE_GATT_ACCESS_OP_WRITE_CHR && attr_handle == s_config_handle) {
        char buf[BLE_WRITE_MAX + 1];
        char err[64];
        uint16_t len = 0;
        int rc;
        int sec;
        if (s_cbs.write_config == NULL) {
            return BLE_ATT_ERR_UNLIKELY;
        }
        sec = require_paired(conn_handle);
        if (sec != 0) {
            return sec;
        }
        rc = ble_hs_mbuf_to_flat(ctxt->om, buf, BLE_WRITE_MAX, &len);
        if (rc != 0 || len > BLE_WRITE_MAX) {
            return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        }
        buf[len] = '\0';
        err[0] = '\0';
        if (s_cbs.write_config(buf, err, sizeof(err), s_cbs.ctx) != 0) {
            ESP_LOGW(TAG, "config write rejected: %s", err[0] ? err : "bad config");
            return BLE_ATT_ERR_UNLIKELY;
        }
        ESP_LOGI(TAG, "config updated");
        return 0;
    }
    return BLE_ATT_ERR_UNLIKELY;
}

static const struct ble_gatt_svc_def s_svcs[] = {
    {
        .type = BLE_GATT_SVC_TYPE_PRIMARY,
        .uuid = &UUID_SVC.u,
        .characteristics = (struct ble_gatt_chr_def[]){
            {
                .uuid = &UUID_ALERT.u,
                .access_cb = gatt_access,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_NOTIFY,
            },
            {
                .uuid = &UUID_STATUS.u,
                .access_cb = gatt_access,
                .flags = BLE_GATT_CHR_F_READ,
            },
            {
                .uuid = &UUID_CONFIG.u,
                .access_cb = gatt_access,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN |
                         BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_NO_RSP |
                         BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN,
            },
            {
                .uuid = &UUID_HISTORY.u,
                .access_cb = gatt_access,
                .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN,
            },
            {0},
        },
    },
    {0},
};

static void on_register(struct ble_gatt_register_ctxt *ctxt, void *arg)
{
    (void)arg;
    if (ctxt->op != BLE_GATT_REGISTER_OP_CHR) {
        return;
    }
    if (ble_uuid_cmp(ctxt->chr.chr_def->uuid, &UUID_ALERT.u) == 0) {
        s_alert_handle = ctxt->chr.val_handle;
    } else if (ble_uuid_cmp(ctxt->chr.chr_def->uuid, &UUID_STATUS.u) == 0) {
        s_status_handle = ctxt->chr.val_handle;
    } else if (ble_uuid_cmp(ctxt->chr.chr_def->uuid, &UUID_CONFIG.u) == 0) {
        s_config_handle = ctxt->chr.val_handle;
    } else if (ble_uuid_cmp(ctxt->chr.chr_def->uuid, &UUID_HISTORY.u) == 0) {
        s_history_handle = ctxt->chr.val_handle;
    }
}

static int start_adv(void);
static int gap_event(struct ble_gap_event *event, void *arg);

static int start_adv(void)
{
    struct ble_hs_adv_fields fields;
    struct ble_hs_adv_fields rsp;
    struct ble_gap_adv_params adv;
    int rc;

    memset(&fields, 0, sizeof(fields));
    fields.flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP;
    fields.name = (uint8_t *)s_name;
    fields.name_len = strlen(s_name);
    fields.name_is_complete = 1;
    rc = ble_gap_adv_set_fields(&fields);
    if (rc != 0) {
        ESP_LOGE(TAG, "adv fields failed: %d", rc);
        return rc;
    }

    memset(&rsp, 0, sizeof(rsp));
    rsp.uuids128 = &UUID_SVC;
    rsp.num_uuids128 = 1;
    rsp.uuids128_is_complete = 1;
    rc = ble_gap_adv_rsp_set_fields(&rsp);
    if (rc != 0) {
        ESP_LOGW(TAG, "scan response not set: %d", rc);
    }

    memset(&adv, 0, sizeof(adv));
    adv.conn_mode = BLE_GAP_CONN_MODE_UND;
    adv.disc_mode = BLE_GAP_DISC_MODE_GEN;
    rc = ble_gap_adv_start(s_own_addr_type, NULL, BLE_HS_FOREVER, &adv, gap_event, NULL);
    if (rc != 0) {
        ESP_LOGE(TAG, "adv start failed: %d", rc);
    }
    return rc;
}

static int gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            xSemaphoreTake(s_mu, portMAX_DELAY);
            s_conn = event->connect.conn_handle;
            s_notify = 0;
            xSemaphoreGive(s_mu);
            ESP_LOGI(TAG, "phone connected");
        } else {
            start_adv();
        }
        return 0;
    case BLE_GAP_EVENT_DISCONNECT:
        xSemaphoreTake(s_mu, portMAX_DELAY);
        s_conn = BLE_HS_CONN_HANDLE_NONE;
        s_notify = 0;
        xSemaphoreGive(s_mu);
        ESP_LOGI(TAG, "phone disconnected, reason %d", event->disconnect.reason);
        start_adv();
        return 0;
    case BLE_GAP_EVENT_SUBSCRIBE:
        if (event->subscribe.attr_handle == s_alert_handle) {
            xSemaphoreTake(s_mu, portMAX_DELAY);
            s_notify = event->subscribe.cur_notify ? 1 : 0;
            s_conn = event->subscribe.conn_handle;
            xSemaphoreGive(s_mu);
            ESP_LOGI(TAG, "alert notify %s", event->subscribe.cur_notify ? "on" : "off");
        }
        return 0;
    case BLE_GAP_EVENT_MTU:
        ESP_LOGI(TAG, "mtu %u", event->mtu.value);
        return 0;
    case BLE_GAP_EVENT_ADV_COMPLETE:
        start_adv();
        return 0;
    case BLE_GAP_EVENT_ENC_CHANGE: {
        struct ble_gap_conn_desc desc;
        if (event->enc_change.status != 0) {
            ESP_LOGW(TAG, "encryption failed: %d", event->enc_change.status);
            return 0;
        }
        if (ble_gap_conn_find(event->enc_change.conn_handle, &desc) != 0) {
            return 0;
        }
        ESP_LOGI(TAG, "link encrypted=%d authenticated=%d bonded=%d",
                 desc.sec_state.encrypted, desc.sec_state.authenticated, desc.sec_state.bonded);
        return 0;
    }
    case BLE_GAP_EVENT_PASSKEY_ACTION: {
        struct ble_sm_io pkey;
        uint32_t key = 0;
        int rc;
        memset(&pkey, 0, sizeof(pkey));
        pkey.action = event->passkey.params.action;
        if (event->passkey.params.action != BLE_SM_IOACT_DISP || passkey_value(&key) != 0) {
            ESP_LOGW(TAG, "pairing refused, action %u", event->passkey.params.action);
            if (event->passkey.params.action == BLE_SM_IOACT_NUMCMP) {
                pkey.numcmp_accept = 0;
                ble_sm_inject_io(event->passkey.conn_handle, &pkey);
            }
            return 0;
        }
        pkey.passkey = key;
        ESP_LOGI(TAG, "pairing: type passkey %06" PRIu32 " on the phone", key);
        rc = ble_sm_inject_io(event->passkey.conn_handle, &pkey);
        if (rc != 0) {
            ESP_LOGW(TAG, "passkey not accepted: %d", rc);
        }
        return 0;
    }
    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        struct ble_gap_conn_desc desc;
        if (ble_gap_conn_find(event->repeat_pairing.conn_handle, &desc) == 0) {
            ble_store_util_delete_peer(&desc.peer_id_addr);
        }
        ESP_LOGI(TAG, "phone asked to pair again, old bond dropped");
        return BLE_GAP_REPEAT_PAIRING_RETRY;
    }
    default:
        return 0;
    }
}

static void on_reset(int reason)
{
    ESP_LOGE(TAG, "host reset, reason %d", reason);
}

static void on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        ESP_LOGE(TAG, "no address: %d", rc);
        return;
    }
    rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "address type: %d", rc);
        return;
    }
    start_adv();
    ESP_LOGI(TAG, "advertising as %s", s_name);
}

static void host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

int ble_svc_notify(const char *json)
{
    uint16_t conn;
    uint16_t handle;
    int on;
    struct os_mbuf *om;
    int rc;

    if (json == NULL || s_mu == NULL) {
        return -1;
    }
    xSemaphoreTake(s_mu, portMAX_DELAY);
    conn = s_conn;
    handle = s_alert_handle;
    on = s_notify;
    xSemaphoreGive(s_mu);
    if (!on || conn == BLE_HS_CONN_HANDLE_NONE || handle == 0) {
        return -1;
    }
    om = ble_hs_mbuf_from_flat(json, strlen(json));
    if (om == NULL) {
        return -1;
    }
    rc = ble_gatts_notify_custom(conn, handle, om);
    if (rc != 0) {
        ESP_LOGW(TAG, "notify not sent: %d", rc);
        return -1;
    }
    return 0;
}

int ble_svc_start(const char *name, const ble_svc_cbs_t *cbs)
{
    esp_err_t err;
    int rc;
    size_t n;

    if (cbs == NULL) {
        return -1;
    }
    s_cbs = *cbs;
    s_mu = xSemaphoreCreateMutex();
    if (s_mu == NULL) {
        return -1;
    }
    n = name != NULL ? strlen(name) : 0;
    if (n == 0) {
        name = "ShrikeFi-Watch";
        n = strlen(name);
    }
    if (n > 20) {
        n = 20;
    }
    memcpy(s_name, name, n);
    s_name[n] = '\0';

    maybe_clear_bonds();

    err = nimble_port_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "nimble init failed: %s", esp_err_to_name(err));
        return -1;
    }
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.gatts_register_cb = on_register;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    /* DisplayOnly: the phone types the passkey. No Just Works, no legacy
     * fallback. Bonds are stored so a reboot does not ask again. */
    ble_hs_cfg.sm_io_cap = BLE_HS_IO_DISPLAY_ONLY;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 1;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_sc_only = 1;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    {
        uint32_t key = 0;
        if (passkey_value(&key) != 0) {
            ESP_LOGE(TAG, "menuconfig passkey is out of range, pairing will be refused");
        } else {
            ESP_LOGI(TAG, "BLE passkey is %06" PRIu32, key);
        }
    }

    ble_svc_gap_init();
    ble_svc_gatt_init();
    rc = ble_gatts_count_cfg(s_svcs);
    if (rc != 0) {
        ESP_LOGE(TAG, "gatt count failed: %d", rc);
        return -1;
    }
    rc = ble_gatts_add_svcs(s_svcs);
    if (rc != 0) {
        ESP_LOGE(TAG, "gatt add failed: %d", rc);
        return -1;
    }
    rc = ble_svc_gap_device_name_set(s_name);
    if (rc != 0) {
        ESP_LOGE(TAG, "name set failed: %d", rc);
        return -1;
    }
    ble_store_config_init();
    s_store_ready = 1;
    nimble_port_freertos_init(host_task);
    return 0;
}
