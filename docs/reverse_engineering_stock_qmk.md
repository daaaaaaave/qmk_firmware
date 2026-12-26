# Reverse-Engineering a Stock QMK `.bin` Firmware (STM32 / ARM)

This playbook documents the exact workflow used to recreate clean, upstream-compatible QMK + VIA firmware for the **Qwertykeys / NEO Studio NEO80 Cu** (`STM32F072`) from a live USB keyboard, official vendor VIA JSONs, and a compiled stock `.bin` — without opening the case, guessing pins, or risking a bricked PCB.

Use this process for future STM32/ARM keyboards where the vendor publishes compiled `.bin` firmware and VIA `.json` files but hasn't published QMK source code.

---

## Safety First

* **Never flash before verifying:** Keep every probe read-only until your compiled `.bin` passes a side-by-side hardware invariant check against the stock `.bin`.
* **Know your bootloader before flashing:**
  * If the stock `.bin` starts at `0x08000000` (reset handler `0x08000xxx`) and jumps to STM32 System Memory (e.g. `0x1FFFC800` for STM32F072, `0x1FFF0000` for STM32F4xx), the board uses STM32's immutable **ROM DFU bootloader** (`stm32-dfu`). You can always recover via Bootmagic or physical BOOT0/Reset pads.
  * If the reset handler is offset (e.g. `0x08002000` or `0x08004000`), there is a custom flash bootloader — make sure your QMK `bootloader` setting matches that exact offset before flashing!

---

## Phase 1: Passive USB & HID Probe (macOS)

Identify the exact board variant, VID/PID, strings, and USB interfaces without writing anything to the device:

```sh
# 1. Find the device name on the USB bus
ioreg -p IOUSB -w 0 | grep -i -E "IOUSBHostDevice"

# 2. Dump full USB & HID descriptors for the keyboard (replace "NEO80 Cu" with your device name)
ioreg -r -n "NEO80 Cu" -l -w 0 > /tmp/kbd_ioreg.txt

# 3. Quick HID summary (VID, PID, UsagePage, Usage)
hidutil list | grep -i "NEO80"
```

What to record from `/tmp/kbd_ioreg.txt`:
* `idVendor` / `idProduct` (convert decimal to 4-digit hex — e.g. `20037` = `0x4E45`, `14384` = `0x3830`)
* `USB Vendor Name` (`kUSBVendorString`) & `USB Product Name` (`kUSBProductString`)
* `bcdDevice` (`VersionNumber`) & `UsbPowerSinkAllocation` (e.g. `500` mA)
* **Interfaces:**
  * `PrimaryUsagePage = 1, PrimaryUsage = 6`: Boot Keyboard
  * `PrimaryUsagePage = 65376 (0xFF60), PrimaryUsage = 97 (0x61)`: **QMK Raw HID / VIA** (32-byte IN/OUT)
  * `PrimaryUsagePage = 1, PrimaryUsage = 2`: Shared EP (Mouse / System / Consumer / NKRO)

---

## Phase 2: Match Official Vendor JSONs & Classify Stock `.bin`

Download the vendor's official VIA `.json` definitions and compiled `.bin` firmware files (e.g., from `https://www.qwertykeys.com/pages/fw`) into a temp directory (e.g. `/tmp/stock/`).

Run this Python inspection script to match your exact `VID:PID` to the right PCB variant and extract the ARM Cortex-M vector table, USB strings, and MCU hints:

```python
import json, glob, struct, re, os

print("=== VIA JSONs ===")
for p in sorted(glob.glob("/tmp/stock/*.json")):
    d = json.load(open(p))
    print(os.path.basename(p), "=>", d.get("name"), d.get("vendorId"), d.get("productId"),
          "matrix:", d.get("matrix"), "menus:", len(d.get("menus", [])),
          "customKeycodes:", len(d.get("customKeycodes", [])))

print("\n=== Stock .bin files ===")
for p in sorted(glob.glob("/tmp/stock/*.bin")):
    b = open(p, "rb").read()
    words = struct.unpack("<8I", b[:32])
    utf16 = [u.decode("utf-16le", errors="ignore") for u in re.findall(rb"(?:[\x20-\x7e]\x00){4,}", b)]
    print(f"\n{os.path.basename(p)} ({len(b)} bytes)")
    print("  First 8 u32 (SP, Reset, NMI, HF...):", [hex(w) for w in words])
    print("  UTF-16LE strings:", utf16[:15])
```

**How to read the vector table (`First 8 u32`):**
* **`words[0]` (Initial SP):** e.g. `0x20000400` = standard ChibiOS `__main_stack_end__` (`0x20000000 + 1 KB`).
* **`words[1]` (Reset_Handler):** e.g. `0x08000191` (Flash base `0x08000000`, Thumb bit set -> no flash bootloader offset; `0x08002xxx` or `0x08004xxx` means a flash bootloader is present).
* **Enabled IRQs (`words[16..]`):** Entries that differ from `words[3]` (default unhandled handler) tell you which peripherals are active!
  * For STM32F072: `[31]` = `TIM2` (ChibiOS system tick) and `[47]` = `USB`. If no `SPI`/`DMA`/`TIM` PWM IRQ is active, WS2812 is **bitbang**.

---

## Phase 3: Disassemble the Raw `.bin` on macOS (with Literal Pool Annotation)

Xcode's `llvm-objdump` supports ARM Thumb out of the box, but needs an ELF header rather than raw binary. Wrap the `.bin` in a tiny ELF32 header at `0x08000000`, disassemble, and annotate every PC-relative `ldr rX, [pc, #imm]` with the actual 32-bit constant it loads:

```python
import struct, subprocess, re

BIN_PATH = "/tmp/stock/stock.bin"
FLASH_BASE = 0x08000000  # Adjust if bootloader offset exists
# Use thumbv6m-none-eabi / cortex-m0 for STM32F0xx / G0xx / RP2040
# Use thumbv7m-none-eabi / cortex-m3 for STM32F103
# Use thumbv7em-none-eabi / cortex-m4 for STM32F303 / F4xx / G4xx / WB32
TRIPLE = "thumbv6m-none-eabi"
MCPU = "cortex-m0"

raw = open(BIN_PATH, "rb").read()
shstrtab = b"\x00.text\x00.shstrtab\x00"
text_off = 0x100
shstr_off = (text_off + len(raw) + 3) & ~3
sh_off = (shstr_off + len(shstrtab) + 3) & ~3

ehdr = struct.pack("<16sHHIIIIIHHHHHH",
    b"\x7fELF\x01\x01\x01\x00" + b"\x00"*8,
    2, 40, 1, struct.unpack_from("<I", raw, 4)[0],
    0, sh_off, 0x05000000, 52, 0, 0, 40, 3, 2)
sh_null = struct.pack("<10I", *([0]*10))
sh_text = struct.pack("<10I", 1, 1, 6, FLASH_BASE, text_off, len(raw), 0, 0, 4, 0)
sh_shstr = struct.pack("<10I", 7, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)

out = bytearray(sh_off + 120)
out[0:52] = ehdr
out[text_off:text_off+len(raw)] = raw
out[shstr_off:shstr_off+len(shstrtab)] = shstrtab
out[sh_off:sh_off+120] = sh_null + sh_text + sh_shstr
open("/tmp/stock.elf", "wb").write(out)

objdump = "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/llvm-objdump"
asm = subprocess.check_output([objdump, "-d", f"--triple={TRIPLE}", f"--mcpu={MCPU}", "/tmp/stock.elf"], text=True)

ann = []
for line in asm.splitlines():
    m = re.search(r"@ 0x([0-9a-f]+)", line)
    if m and "ldr" in line:
        addr = int(m.group(1), 16)
        off = addr - FLASH_BASE
        if 0 <= off <= len(raw) - 4:
            val = struct.unpack_from("<I", raw, off)[0]
            line += f"  /* = 0x{val:08x} */"
    ann.append(line)

open("/tmp/stock_ann.asm", "w").write("\n".join(ann) + "\n")
print(f"Wrote {len(ann)} lines to /tmp/stock_ann.asm")
```

---

## Phase 4: Extract Every Hardware Parameter

### 4.1 Matrix Row & Column Pins (`PAL_LINE`)

In QMK ChibiOS, `pin_t` is `PAL_LINE(GPIOx, pad) = GPIOx_BASE | pad`:
* **STM32F0xx / F3xx / G0xx / G4xx / L4xx:** `GPIOA=0x48000000`, `GPIOB=0x48000400`, `GPIOC=0x48000800`, `GPIOD=0x48000C00`, `GPIOE=0x48001000`, `GPIOF=0x48001400`
* **STM32F4xx:** `GPIOA=0x40020000`, `GPIOB=0x40020400`, `GPIOC=0x40020800`, ...
* **STM32F103:** `GPIOA=0x40010800`, `GPIOB=0x40010C00`, `GPIOC=0x40011000`, ...

Scan the binary at 4-byte alignment for contiguous runs of `MATRIX_ROWS` and `MATRIX_COLS` valid `PAL_LINE` words:

```python
import struct
b = open("/tmp/stock/stock.bin", "rb").read()
ports = {0x48000000:"A", 0x48000400:"B", 0x48000800:"C", 0x48000c00:"D", 0x48001000:"E", 0x48001400:"F"}

i = 0
while i <= len(b) - 4:
    v = struct.unpack_from("<I", b, i)[0]
    base, pad = v & 0xFFFFFC00, v & 0x3FF
    if base in ports and pad < 16:
        run = [f"{ports[base]}{pad}"]
        j = i + 4
        while j <= len(b) - 4:
            v2 = struct.unpack_from("<I", b, j)[0]
            b2, p2 = v2 & 0xFFFFFC00, v2 & 0x3FF
            if b2 in ports and p2 < 16:
                run.append(f"{ports[b2]}{p2}")
                j += 4
            else:
                break
        if len(run) >= 2:
            print(f"Run of {len(run):2d} @ 0x{i:04x}: {run}")
        i = j
    else:
        i += 4
```

Then find xrefs to the two array addresses (`0x0800xxxx`) in `/tmp/stock_ann.asm`:
* **`DIODE_DIRECTION`:** Whichever array is iterated in the outer loop, configured as output, and driven LOW (`strh ..., [rX, #0x1a]` to `BSRR.H.clear`) is the driven side. If rows are driven LOW and cols are read from `IDR` (`[rX, #0x10]`), it's **`COL2ROW`**.
* **`DEBOUNCE`:** At the end of `matrix_scan`, look for `cmp r0, #0x4; bls` (`elapsed <= 4` -> `DEBOUNCE = 5` ms).
* **`BOOTMAGIC`:** In `main()` / `bootmagic_scan()`, check which row offset and bitmask of the `matrix[]` buffer triggers `eeconfig_disable()` + `bootloader_jump()` (e.g. `matrix[0] & 0x1` -> `[0, 0]` = `Esc`).

### 4.2 MCU Variant, Bootloader, Flash Size, and Clocks

Search `/tmp/stock_ann.asm` for:
* **System Memory Bootloader (`0x1FFFxxxx`):** e.g. `0x1FFFC800` = `STM32F072`; `0x1FFF0000` = `STM32F4xx`.
* **Flash EEPROM addresses (`0x080xxxxx`):** e.g. `0x0801E000..0x08020000` proves 128 KB flash (`STM32F072xB`) with 8 KB emulated EEPROM at the end of flash.
* **`stm32_clock_init` (accesses to `RCC` = `0x40021000` / `0x40023800`):** Check whether `HSEON` (`RCC->CR` bit 16) is set (external crystal) or only `HSION` + PLL (internal oscillator, like QMK's default `GENERIC_STM32_F072XB`). Compare against `platforms/chibios/boards/<BOARD>/configs/mcuconf.h`.
* **`pal_default_config`:** Compare the 6×7-word GPIO init structs against `lib/chibios/os/hal/boards/.../board.c`.

### 4.3 WS2812 RGB & Indicator LEDs (Don't Miss Synthesized `GPIOA`!)

Search `/tmp/stock_ann.asm` for **every** `strh ..., [..., #0x18]` (`BSRR.H.set`) and `strh ..., [..., #0x1a]` (`BSRR.H.clear`):
* **WS2812 bitbang (`sendByte`):** Recognizable by a loop of 8 bits (`movs r3, #7`) surrounded by `mov r8, r8` (`NOP`) timing delays toggling `BSRR.H.set` (`#0x18`) and `BSRR.H.clear` (`#0x1a`). The port base (`0x48000400` = `GPIOB`) and bitmask (`#0x8` = `1 << 3`) give `WS2812_DI_PIN = B3`.
* **LED count & limits:** Follow the caller of `ws2812_setleds` (`rgblight_set`) — the loop bound and second argument `r1` give `RGBLIGHT_LED_COUNT` (e.g. `0x10` = `16`). Search `rgblight_sethsv` for value clamping (`cmp r2, #0x50` -> `RGBLIGHT_LIMIT_VAL = 80`), default `rgblight_config_t` raw 32-bit literal (e.g. `0x50ff0039` -> `enable=1`, `mode=0x39>>2=14`, `hue=0`, `sat=255`, `val=80`), mode count (`cmp r7, #0x29` -> 41 animations), and suspend loop (`RGBLIGHT_SLEEP`).
* **Indicator LEDs (`Caps Lock` / `Scroll Lock` / `Num Lock`):**
  * **Gotcha:** GCC often synthesizes `GPIOA` (`0x48000000`) with `movs r3, #0x90; lsls r3, r3, #0x17` instead of a literal pool entry! Scanning all `strh ..., [..., #0x18|#0x1a]` catches these immediately.
  * Check which bit of `led_state` is tested (`lsls r1, r0, #0x1e; bmi` tests bit 1 = `Caps Lock`) and whether ON writes `#0x1a` (clear = active-low, `on_state: 0`) or `#0x18` (set = active-high, `on_state: 1`).

### 4.4 USB Descriptors & Default Keymaps

* **USB Device & Config Descriptors:** Search for `\x12\x01\x00\x02` (Device Descriptor) and `\x09\x02` (Configuration Descriptor) to verify `VID`, `PID`, `bcdDevice`, `bMaxPower`, `bInterval` (polling rate), interface count, and endpoint sizes.
* **Default Keymaps:** Search for the QWERTY row keycode sequence (`KC_Q..KC_Y` = `0x14, 0x1a, 0x08, 0x15, 0x17, 0x1c` packed as `<6H`), subtract `(row * MATRIX_COLS + col) * 2` to find Layer 0 start, and dump `MATRIX_ROWS × MATRIX_COLS` `uint16_t`s per layer.
* **Cross-check matrix coordinates against the official VIA JSON!** Never assume standard TKL matrix coordinates — e.g., on the Neo80 Cu, the ANSI `\` key is at `[3, 12]`, the left key of Split Backspace is at `[2, 13]`, and the Split Left Shift extra key is at `[5, 3]`.

---

## Phase 5: Implement, Lint, Compile, and Verify Byte-for-Byte

1. Create `keyboards/<vendor>/<board>/` with `keyboard.json`, `config.h` (only for settings not in `keyboard.json`, e.g. `RGBLIGHT_DEFAULT_MODE`), `keymaps/default/keymap.c`, `keymaps/via/keymap.c` + `rules.mk` (`VIA_ENABLE = yes`), and `via/*.json`.
2. Lint:
   ```sh
   qmk lint -kb <vendor>/<board> -km default
   ```
3. Compile (on Apple Silicon, use ARM's official native `darwin-arm64` GNU Toolchain including `newlib`, not Homebrew's newlib-less `arm-none-eabi-gcc`):
   ```sh
   export PATH="$HOME/.local/arm-gnu-toolchain/bin:$HOME/.local/bin:/opt/homebrew/opt/make/libexec/gnubin:/opt/homebrew/bin:$PATH"
   qmk compile -j 8 -kb <vendor>/<board> -km via
   ```
4. **Pre-Flash Binary Verification:** Before flashing, run a Python diff checking that your compiled `.bin` matches the stock `.bin` on:
   * Initial SP (`0x20000400`) & active IRQ set (`TIM2`, `USB`)
   * USB Device Descriptor (`VID`, `PID`, `bcdDevice`, `iMfr`, `iProd`) & Configuration Descriptor (interfaces, endpoints, `bInterval`, `bMaxPower`)
   * Exact `row_pins` and `col_pins` `PAL_LINE` byte arrays
   * Byte-for-byte identical default keymaps (Layers 0..N)
   * Bootloader address (`0x1FFFC800`), EEPROM flash range (`0x0801E000..0x08020000`), `pal_default_config`, `rgblight_config_t` default literal
   * Disassembly spot-check of `.build/<target>.elf` for `led_set`, `sendByte`, and `rgblight_set`

---

## Phase 6: Flash & Verify Live Hardware

1. Enter DFU (Bootmagic: unplug, hold `Esc`, plug in; or PCB reset button/pads).
2. Flash with **QMK Toolbox 0.5.0+** (native Apple Silicon) or `dfu-util`:
   ```sh
   dfu-util -a 0 -d 0483:DF11 -s 0x08000000:leave -D <target>.bin
   ```
   *(Note: on macOS, a trailing `Cannot set alternate interface: LIBUSB_ERROR_OTHER` during a post-flash `:leave` call is harmless if `Flash complete` already appeared and the board re-enumerates.)*
3. Verify live USB enumeration (`ioreg -r -n "<Product>" -l -w 0`), test typing, indicator LEDs, RGB strip, and VIA sideloading (`usevia.app` -> Settings -> Show Design tab -> Design -> Load Draft Definition).

---

## Phase 7: Git & Branching Workflow (Per-Keyboard Branches)

Keep `master` strictly synced with upstream `qmk/qmk_firmware:master` and isolate every keyboard on its own dedicated branch so targeted upstream PRs stay clean and easy to rebase:

1. **Remotes:**
   * `upstream` -> `https://github.com/qmk/qmk_firmware.git`
   * `origin` -> `git@github.com:daaaaaaave/qmk_firmware.git`
2. **Sync `master` before starting a new board:**
   ```sh
   git fetch upstream
   git checkout master
   git merge --ff-only upstream/master
   git push origin master
   ```
3. **Create one branch per keyboard** (named after the board, e.g. `neo80cu`):
   ```sh
   git checkout -b <board> master
   ```
4. **Stage and commit:**
   * Upstream QMK's `.gitignore` ignores `/keyboards/**/keymaps/via/*`. To track your VIA keymap on your personal fork branch, force-add it explicitly:
     ```sh
     git add keyboards/<vendor>/<board>
     git add -f keyboards/<vendor>/<board>/keymaps/via/keymap.c keyboards/<vendor>/<board>/keymaps/via/rules.mk
     git commit -m "Add <Vendor> <Board> QMK + VIA support"
     git push -u origin <board>
     ```
   * *(If opening an upstream PR to `qmk/qmk_firmware`, omit `keymaps/via/` and vendor VIA JSONs on the PR branch so `qmk lint` passes upstream rules.)*
5. **Rebase a board branch onto newer upstream `master`:**
   ```sh
   git checkout <board>
   git rebase master
   git push --force-with-lease origin <board>
   ```
