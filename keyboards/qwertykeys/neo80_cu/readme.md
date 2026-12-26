# NEO80 Cu (Wired PCB)

QMK + VIA firmware for the **Qwertykeys / NEO Studio NEO80 Cu** wired PCB (hotswap ANSI and solder variants, USB `VID: 0x4E45`, `PID: 0x3830`).

## Hardware

* **MCU:** STM32F072 (128 KB flash, 16 KB SRAM)
* **Bootloader:** `stm32-dfu` (ROM DFU at `0x1FFFC800`)
* **Matrix:** 6×17 (`COL2ROW`, 5 ms debounce)
  * Rows: `C13, A1, A2, A3, A4, A5`
  * Cols: `A7, B0, B1, B2, B10, B11, B12, B13, B14, B15, A8, A9, A10, A15, B6, B7, B8`
* **Caps Lock LED:** `A0` (active-low)
* **RGB LED Strip:** 16× WS2812 on `B3` (bitbang, `RGBLIGHT_LIMIT_VAL = 80`, `RGBLIGHT_SLEEP`)
* **USB Polling Rate:** 1000 Hz (`bInterval = 1 ms`)

## Compiling

Make sure `qmk`, GNU `make`, and `arm-none-eabi-gcc` are on your `PATH`:

```sh
export PATH="$HOME/.local/arm-gnu-toolchain/bin:$HOME/.local/bin:/opt/homebrew/opt/make/libexec/gnubin:/opt/homebrew/bin:$PATH"

# VIA-enabled firmware (recommended)
qmk compile -kb qwertykeys/neo80_cu -km via

# Default keymap (without VIA)
qmk compile -kb qwertykeys/neo80_cu -km default
```

The compiled binary is written to `qwertykeys_neo80_cu_via.bin` at the repository root.

## Bootloader & Flashing (when you are ready)

Enter STM32 DFU bootloader mode using one of:

* **Bootmagic:** Unplug the keyboard, hold `Esc`, and plug it back in.
* **Physical reset:** Press the reset button / bridge the reset pads on the back of the PCB while plugged in.
* **Keycode:** Bind and press `QK_BOOT` in VIA.

Then flash the `.bin` using **QMK Toolbox** or `dfu-util` / `qmk flash -kb qwertykeys/neo80_cu -km via`.

## VIA Configuration

Load the matching JSON definition in [usevia.app](https://usevia.app/) (**Settings -> Show Design tab -> Design -> Load Draft Definition**):

* `via/Neo80_Cu_wired_ansi.json` (Wired Hotswap ANSI PCB)
* `via/Neo80_Cu_solder.json` (Wired Solder PCB)

## Reverse-Engineering Notes

See [`docs/reverse_engineering_stock_qmk.md`](../../../docs/reverse_engineering_stock_qmk.md) for the full step-by-step workflow used to extract and verify the MCU, pinout, clocks, LEDs, and keymaps from the stock `.bin` firmware.
