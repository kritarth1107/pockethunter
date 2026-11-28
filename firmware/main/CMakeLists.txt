idf_component_register(
    SRCS
        "main.c"
        "ph_proto.c"
        "ph_guard.c"
        "ph_util.c"
        "ph_unlock.c"
        "ph_screen.c"
        "ph_font.c"
        "ph_keys.c"
        "ph_counter.c"
        "ph_storage.c"
        "ph_display.c"
        "ph_usb.c"
    INCLUDE_DIRS "." "usb"
    PRIV_REQUIRES
        nvs_flash
        mbedtls
        efuse
        bootloader_support
        esp_timer
        esp_driver_gpio
        esp_driver_sdmmc
        sdmmc
        esp_driver_i2c
        esp_lcd
        usb
        monocypher
        espressif__tinyusb
)

# TinyUSB is configured by our tusb_config.h (main/usb): give the tinyusb library that include path.
idf_component_get_property(tusb_lib espressif__tinyusb COMPONENT_LIB)
target_include_directories(${tusb_lib} PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/usb")

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror -Wno-unused-parameter)
