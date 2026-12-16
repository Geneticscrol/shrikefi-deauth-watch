#include "cli.h"

#include "ble_svc.h"
#include "runtime.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "esp_console.h"
#include "esp_log.h"
#include "esp_system.h"

static const char *TAG = "cli";

static int print_fn(int (*fn)(char *, size_t, void *), size_t cap)
{
    static char buf[8192];
    int n;
    if (cap > sizeof(buf)) {
        cap = sizeof(buf);
    }
    n = fn(buf, cap, NULL);
    if (n < 0) {
        printf("failed\n");
        return 1;
    }
    printf("%s\n", buf);
    return 0;
}

static int cmd_status(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    return print_fn(runtime_write_status, 1800);
}

static int cmd_config(int argc, char **argv)
{
    char joined[240];
    char err[64];
    size_t used = 0;
    int i;
    if (argc >= 2 && strcmp(argv[1], "get") == 0) {
        return print_fn(runtime_write_config, 800);
    }
    if (argc >= 3 && strcmp(argv[1], "set") == 0) {
        for (i = 2; i < argc; i++) {
            size_t n = strlen(argv[i]);
            if (i > 2) {
                if (used + 1 >= sizeof(joined)) {
                    printf("value too long\n");
                    return 1;
                }
                joined[used++] = ' ';
            }
            if (used + n >= sizeof(joined)) {
                printf("value too long\n");
                return 1;
            }
            memcpy(joined + used, argv[i], n);
            used += n;
        }
        joined[used] = '\0';
        err[0] = '\0';
        if (runtime_config_set_kv(joined, err, sizeof(err)) != 0) {
            printf("rejected: %s\n", err[0] ? err : "bad config");
            return 1;
        }
        printf("saved\n");
        return 0;
    }
    printf("config get\nconfig set key=value\n");
    return 1;
}

static int cmd_alerts(int argc, char **argv)
{
    if (argc == 1) {
        return print_fn(runtime_write_history, 8192);
    }
    if (argc == 2 && strcmp(argv[1], "clear") == 0) {
        runtime_alerts_clear();
        printf("cleared\n");
        return 0;
    }
    printf("alerts\nalerts clear\n");
    return 1;
}

static int cmd_passkey(int argc, char **argv)
{
    char err[64];
    if (argc == 1) {
        printf("%06" PRIu32 "\n", runtime_passkey());
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "regen") == 0) {
        err[0] = '\0';
        if (runtime_passkey_regen(err, sizeof(err)) != 0) {
            printf("%s\n", err[0] ? err : "failed");
            return 1;
        }
        printf("%06" PRIu32 "\n", runtime_passkey());
        printf("old phones stay bonded until you run: bonds clear\n");
        return 0;
    }
    printf("passkey\npasskey regen\n");
    return 1;
}

static int cmd_bonds(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "clear") == 0) {
        ble_svc_clear_bonds();
        printf("bonds cleared\n");
        return 0;
    }
    printf("bonds clear\n");
    return 1;
}

static int cmd_reboot(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    printf("rebooting\n");
    fflush(stdout);
    esp_restart();
    return 0;
}

static void add(const char *name, const char *help, const char *hint, esp_console_cmd_func_t fn)
{
    const esp_console_cmd_t cmd = {
        .command = name,
        .help = help,
        .hint = hint,
        .func = fn,
    };
    ESP_ERROR_CHECK(esp_console_cmd_register(&cmd));
}

void cli_start(void)
{
    esp_console_repl_t *repl = NULL;
    esp_console_repl_config_t repl_config = ESP_CONSOLE_REPL_CONFIG_DEFAULT();
    esp_console_dev_usb_serial_jtag_config_t hw_config = ESP_CONSOLE_DEV_USB_SERIAL_JTAG_CONFIG_DEFAULT();

    repl_config.prompt = "watch> ";
    repl_config.max_cmdline_length = 256;
    repl_config.task_stack_size = 6144;

    if (esp_console_new_repl_usb_serial_jtag(&hw_config, &repl_config, &repl) != ESP_OK) {
        ESP_LOGE(TAG, "serial CLI did not start");
        return;
    }
    add("status", "Print the monitor status JSON.", NULL, cmd_status);
    add("config", "config get, or config set key=value. A successful set is saved.",
        "get | set <key=value>", cmd_config);
    add("alerts", "alerts prints the last 32. alerts clear wipes them.",
        "[clear]", cmd_alerts);
    add("passkey", "passkey prints the six digits. passkey regen makes a new one.",
        "[regen]", cmd_passkey);
    add("bonds", "bonds clear forgets paired phones.", "clear", cmd_bonds);
    add("reboot", "Restart the board.", NULL, cmd_reboot);
    ESP_ERROR_CHECK(esp_console_register_help_command());
    if (esp_console_start_repl(repl) != ESP_OK) {
        ESP_LOGE(TAG, "serial CLI did not start");
        return;
    }
    ESP_LOGI(TAG, "serial CLI ready, type help");
}
