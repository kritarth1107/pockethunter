export type HwPart = {
  id: string;
  name: string;
  short: string;
  body: string;
  facts: { k: string; v: string }[];
};

export const HW_PARTS: HwPart[] = [
  {
    id: "oled",
    name: "SSD1306 OLED",
    short: "0.96 in · 128×64 · I2C",
    body: "Status screen. The firmware draws boot, connected, progress and DONE states into a 1-bit framebuffer and pushes it with the esp_lcd SSD1306 driver. A missing panel is not an error. The picture can be rotated 180° if a mount places the module upside down. The repository does not describe an enclosure.",
    facts: [
      { k: "Resolution", v: "128×64, 1-bpp" },
      { k: "Bus", v: "I2C, default 400 kHz" },
      { k: "Address", v: "0x3C (some modules use 0x3D)" },
      { k: "Font", v: "5×7 in a 6×8 cell, 21×8 characters" },
      { k: "Source", v: "firmware/README.md, ph_screen.c, Kconfig" },
    ],
  },
  {
    id: "i2c",
    name: "I2C to the OLED",
    short: "SDA IO7 · SCL IO8",
    body: "ESP_SDA and ESP_SCL, with 2.2 kΩ pull-ups to 3V3 on the board (R18/R19). The same nets are also routed to the CSI/DSI connectors. The OLED wiring table is VCC to 3V3, GND to GND, SDA to IO7, SCL to IO8.",
    facts: [
      { k: "SDA", v: "GPIO7" },
      { k: "SCL", v: "GPIO8" },
      { k: "Pull-ups", v: "2.2 kΩ to 3V3, on the board" },
      { k: "Source", v: "firmware/README.md pin map, schematic note S2" },
    ],
  },
  {
    id: "esp",
    name: "ESP32-P4",
    short: "DFRobot FireBeetle 2 · DFR1172",
    body: "The controller. USB 2.0 High-Speed runs on the on-chip UTMI PHY (TinyUSB rhport 1). The production signing key is an eFuse block used by the ECDSA peripheral, and that path needs chip revision v3.0 or later with ESP-IDF v5.5. The firmware README says DFRobot does not state which revision is fitted, and that the firmware has not been run on the board.",
    facts: [
      { k: "Board", v: "FireBeetle 2 ESP32-P4 (DFR1172)" },
      { k: "IDF", v: "v5.5.6 in the documented Docker image" },
      { k: "Key", v: "ECDSA P-256, eFuse on v3.0+; NVS dev key otherwise" },
      { k: "Source", v: "firmware/README.md, sdkconfig.defaults" },
    ],
  },
  {
    id: "flash",
    name: "W25Q128JV",
    short: "16 MB SPI flash",
    body: "External SPI flash named on the board schematic. The partition table keeps NVS (counter and, on a dev board, the software key), an encrypted nvs_keys partition, and two 3 MB OTA app slots. The slots are reserved because the table cannot be changed once flash encryption is on. The PH1 protocol has no signed-update command yet.",
    facts: [
      { k: "Size", v: "16 MB (CONFIG_ESPTOOLPY_FLASHSIZE_16MB)" },
      { k: "Table offset", v: "0x10000" },
      { k: "App slots", v: "ota_0 and ota_1, 0x300000 each" },
      { k: "Source", v: "partitions.csv, sdkconfig.defaults" },
    ],
  },
  {
    id: "otg",
    name: "High-Speed OTG Type-C",
    short: "Connector U8 · USB 2.0 HS",
    body: "This is the port the PC uses. USB0_P/N go to chip pins 49 and 50, the dedicated USB 2.0 HS PHY. VBUS is wired straight to VCC_5V. The device enumerates as one composite: CDC-ACM (interfaces 0 and 1) plus a single-LUN mass-storage disk. The firmware README says it is not yet verified which socket is silk-screened HIGH-SPEED USB OTG; the schematic names the connectors U5 and U8.",
    facts: [
      { k: "PHY", v: "UTMI, TinyUSB rhport 1" },
      { k: "Interfaces", v: "CDC-ACM + MSC, one LUN" },
      { k: "VBUS", v: "Straight to VCC_5V" },
      { k: "Source", v: "firmware/README.md, tusb_config.h, DEVICE-PROTOCOL.md" },
    ],
  },
  {
    id: "prog",
    name: "Programming Type-C",
    short: "Connector U5 · USB-Serial/JTAG",
    body: "USB1_P/N are GPIO25 and GPIO24. This port is the log console and the esptool/espefuse port. VBUS arrives through a 1.5 A PTC. That figure is the fuse on this port in the schematic note, not a measured current for the whole device. Either Type-C port can power the board.",
    facts: [
      { k: "Pins", v: "GPIO25 / GPIO24" },
      { k: "Role", v: "Console, flashing, provisioning" },
      { k: "VBUS", v: "Through a 1.5 A PTC" },
      { k: "Source", v: "firmware/README.md, PROVISIONING.md" },
    ],
  },
  {
    id: "led",
    name: "User LED",
    short: "GPIO3 · green LED2 · active high",
    body: "IO3 drives the green user LED through 2.2 kΩ. The firmware turns it on while a host has configured the device.",
    facts: [
      { k: "GPIO", v: "3" },
      { k: "Drive", v: "Active high, series 2.2 kΩ" },
      { k: "Meaning", v: "Lit while the USB device is configured" },
      { k: "Source", v: "Kconfig, firmware/README.md" },
    ],
  },
  {
    id: "boot",
    name: "BOOT button",
    short: "GPIO35 · active low",
    body: "IO35 is tied to GND by the BOOT button. It is active low and it is a strapping pin, with a pull-up at reset. Holding it for 2 seconds locks the protected disk sectors again, the same as the LOCK command.",
    facts: [
      { k: "GPIO", v: "35, to GND" },
      { k: "Hold", v: "2 s re-locks PH-SYSTEM" },
      { k: "Also", v: "Strapping pin" },
      { k: "Source", v: "main.c housekeeping task, Kconfig" },
    ],
  },
  {
    id: "tf",
    name: "TF slot",
    short: "SDMMC slot 0 · 4-bit · 40 MHz",
    body: "The microSD slot uses the slot-0 IO_MUX pins, which are fixed: CLK 43, CMD 44, D0–D3 on 39, 40, 41 and 42. There is no card-detect GPIO; the connector SWITCH pin is not wired to a GPIO as far as the schematic shows. The card is probed, and insertion or removal raises UNIT ATTENTION so the host re-reads the size.",
    facts: [
      { k: "CLK / CMD", v: "GPIO43 / GPIO44" },
      { k: "D0–D3", v: "GPIO39, 40, 41, 42" },
      { k: "Clock", v: "40 MHz (Kconfig: SD High Speed, 25 MB/s bus)" },
      { k: "Detect", v: "None" },
      { k: "Source", v: "firmware/README.md, Kconfig" },
    ],
  },
  {
    id: "sd",
    name: "microSD card",
    short: "Whole card is one USB disk",
    body: "The card is the evidence medium. The firmware README gives 128 GB as an example. A card smaller than the protected prefix plus 64 MiB is refused (“SD card too small”). With no usable card the disk answers NOT READY / MEDIUM NOT PRESENT and INFO reports disk=0. The card is re-probed every second, with a power cycle through the board's card power switch.",
    facts: [
      { k: "Example", v: "128 GB, as written in the firmware README" },
      { k: "Minimum", v: "Larger than sys + 64 MiB" },
      { k: "Default sys", v: "8,390,656 sectors (MBR + gap + 4 GiB)" },
      { k: "Source", v: "firmware/README.md, DEVICE-PROTOCOL.md" },
    ],
  },
  {
    id: "pwr",
    name: "Card power switch",
    short: "GPIO45 · AO3401 · LDO_VO4",
    body: "GPIO45 (net SD1_PWRN) drives the gate of an AO3401 P-MOSFET that switches ESP_3V3 to the card's VDD. A 51 kΩ pull-down leaves the card on by default; driving the pin low keeps the card on, and driving it high cuts power. The IO bank for GPIO39–48 and the 51 kΩ SD pull-ups are fed by on-chip LDO_VO4, which the driver sets to 3.3 V. UHS-I is not used: the board does not switch the bus to 1.8 V.",
    facts: [
      { k: "GPIO", v: "45, active low" },
      { k: "Switch", v: "AO3401 P-MOSFET" },
      { k: "IO supply", v: "LDO_VO4 at 3.3 V, channel 4" },
      { k: "Source", v: "Kconfig help, schematic notes in firmware/README.md" },
    ],
  },
];

export type Pin = {
  id: string;
  gpio: string;
  name: string;
  group: "sd" | "i2c" | "led" | "button" | "usb" | "unused";
  detail: string;
};

export const PINS: Pin[] = [
  { id: "g43", gpio: "GPIO43", name: "TF CLK", group: "sd", detail: "SD1_CLK. SDMMC slot 0 IO_MUX. Fixed for slot 0. Cited from the DFRobot pin table, the DFR1172 schematic, the TF-card example and ESP-IDF sdmmc_pins.h." },
  { id: "g44", gpio: "GPIO44", name: "TF CMD", group: "sd", detail: "SD1_CMD. Same sources as CLK." },
  { id: "g39", gpio: "GPIO39", name: "TF D0", group: "sd", detail: "Data line 0 of the 4-bit bus. IO bank GPIO39–48 is powered from LDO_VO4." },
  { id: "g40", gpio: "GPIO40", name: "TF D1", group: "sd", detail: "Data line 1." },
  { id: "g41", gpio: "GPIO41", name: "TF D2", group: "sd", detail: "Data line 2." },
  { id: "g42", gpio: "GPIO42", name: "TF D3", group: "sd", detail: "Data line 3." },
  { id: "g45", gpio: "GPIO45", name: "TF power", group: "sd", detail: "SD1_PWRN, gate of the AO3401. Active low. 51 kΩ pull-down, so the card is on unless the pin is driven high. The DFRobot pin table lists IO45 as EN." },
  { id: "g7", gpio: "GPIO7", name: "I2C SDA", group: "i2c", detail: "OLED SDA. 2.2 kΩ pull-up to 3V3. Also ESP_SDA on the CSI/DSI connectors." },
  { id: "g8", gpio: "GPIO8", name: "I2C SCL", group: "i2c", detail: "OLED SCL. 2.2 kΩ pull-up to 3V3." },
  { id: "g3", gpio: "GPIO3", name: "User LED", group: "led", detail: "Green LED2 through 2.2 kΩ, active high. On while a host has configured the USB device." },
  { id: "g35", gpio: "GPIO35", name: "BOOT", group: "button", detail: "To GND, active low, strapping pin. Hold 2 seconds to lock the protected sectors." },
  { id: "g24", gpio: "GPIO24", name: "USB-Serial D−", group: "usb", detail: "Programming Type-C, connector U5, with GPIO25. Not the evidence port." },
  { id: "g25", gpio: "GPIO25", name: "USB-Serial D+", group: "usb", detail: "USB-Serial/JTAG used for logs, flashing and espefuse." },
  { id: "p49", gpio: "Pin 49", name: "HS USB D+", group: "usb", detail: "USB0_P to connector U8. Dedicated USB 2.0 HS PHY, not a GPIO matrix pin." },
  { id: "p50", gpio: "Pin 50", name: "HS USB D−", group: "usb", detail: "USB0_N to connector U8. VBUS of this connector goes straight to VCC_5V." },
  { id: "na", gpio: "GPIO14–19, 54, 6", name: "Not available", group: "unused", detail: "Taken by the board's ESP32-C6 co-processor SDIO. This firmware does not use that co-processor." },
  { id: "mic", gpio: "GPIO9, GPIO12", name: "Not available", group: "unused", detail: "PDM microphone pins on this board. Not used by PocketHunter." },
  { id: "u0", gpio: "GPIO37, GPIO38", name: "Not available", group: "unused", detail: "UART0 on this board. Logs go to USB-Serial/JTAG instead." },
];

export const BOM = [
  ["DFRobot FireBeetle 2 ESP32-P4", "DFR1172", "Controller board named by the firmware", "firmware/README.md"],
  ["ESP32-P4", "v3.0+ for an eFuse ECDSA key", "SoC. v1.x can run a dev key only", "firmware/README.md"],
  ["W25Q128JV", "16 MB", "SPI flash fitted on the board", "schematic note, sdkconfig.defaults"],
  ["microSD card", "Example given: 128 GB", "Must be larger than the system partition plus 64 MiB", "firmware/README.md"],
  ["SSD1306 OLED", "0.96 in, 128×64, I2C", "Status display. Optional at runtime", "firmware/README.md"],
  ["AO3401", "P-MOSFET on the board", "Switches ESP_3V3 to card VDD", "schematic note in firmware/README.md"],
  ["Board passives", "2.2 kΩ and 51 kΩ", "I2C pull-ups, LED series resistor, SD pull-ups, GPIO45 pull-down", "firmware/README.md"],
];
