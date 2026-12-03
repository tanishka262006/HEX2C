"""Target microcontroller configurations and global limits."""

from dataclasses import dataclass


@dataclass(frozen=True)
class McuProfile:
    """Hardware and toolchain profile for a target microcontroller."""

    mcu_id: str
    display_name: str
    arch: str
    flash_size: int
    sram_size: int
    eeprom_size: int
    word_size_bytes: int
    objdump_arch: str
    gcc_mmcu: str
    supported: bool = True
    notes: str = ""


MCU_PROFILES: dict[str, McuProfile] = {
    "atmega328p": McuProfile(
        mcu_id="atmega328p",
        display_name="AVR ATmega328P (Arduino Uno)",
        arch="avr",
        flash_size=32768,
        sram_size=2048,
        eeprom_size=1024,
        word_size_bytes=2,
        objdump_arch="avr:5",
        gcc_mmcu="atmega328p",
        supported=True,
        notes="Primary MVP target (8-bit AVR, 32 KB Flash, 2 KB SRAM).",
    ),
    "pic18f4550": McuProfile(
        mcu_id="pic18f4550",
        display_name="Microchip PIC18 (PIC18F4520 / PIC18F4550)",
        arch="pic18",
        flash_size=32768,
        sram_size=2048,
        eeprom_size=256,
        word_size_bytes=2,
        objdump_arch="pic18",
        gcc_mmcu="pic18f4550",
        supported=True,
        notes="8-bit PIC18 architecture (16-bit instruction words, Access Bank SFRs).",
    ),
    "stm32f103": McuProfile(
        mcu_id="stm32f103",
        display_name="ARM Cortex-M3 STM32F103 (Planned)",
        arch="arm",
        flash_size=65536,
        sram_size=20480,
        eeprom_size=0,
        word_size_bytes=2,
        objdump_arch="arm",
        gcc_mmcu="cortex-m3",
        supported=False,
        notes="Architecture slot reserved for post-MVP expansion.",
    ),
    "pic16f877a": McuProfile(
        mcu_id="pic16f877a",
        display_name="Microchip PIC16F877A (Planned)",
        arch="pic",
        flash_size=14336,
        sram_size=368,
        eeprom_size=256,
        word_size_bytes=2,
        objdump_arch="pic",
        gcc_mmcu="pic16f877a",
        supported=False,
        notes="Architecture slot reserved for post-MVP expansion.",
    ),
    "8051": McuProfile(
        mcu_id="8051",
        display_name="Intel 8051 / AT89C51 (Planned)",
        arch="mcs51",
        flash_size=4096,
        sram_size=128,
        eeprom_size=0,
        word_size_bytes=1,
        objdump_arch="8051",
        gcc_mmcu="8051",
        supported=False,
        notes="Architecture slot reserved for post-MVP expansion.",
    ),
    "esp32": McuProfile(
        mcu_id="esp32",
        display_name="Espressif ESP32 Xtensa (Planned)",
        arch="xtensa",
        flash_size=4194304,
        sram_size=524288,
        eeprom_size=0,
        word_size_bytes=1,
        objdump_arch="xtensa",
        gcc_mmcu="esp32",
        supported=False,
        notes="Architecture slot reserved for post-MVP expansion.",
    ),
}

MAX_HEX_FILE_BYTES = 512 * 1024  # 512 KB safety cap for MVP uploads
ALLOWED_HEX_EXTENSIONS = {".hex", ".ihex"}


def get_mcu_profile(mcu_id: str) -> McuProfile:
    """Return the MCU profile for mcu_id or raise ValueError if unknown/unsupported."""
    key = (mcu_id or "").strip().lower()
    if key not in MCU_PROFILES:
        raise ValueError(f"Unknown microcontroller '{mcu_id}'.")
    profile = MCU_PROFILES[key]
    if not profile.supported:
        raise ValueError(
            f"Microcontroller '{profile.display_name}' is not supported in this MVP."
        )
    return profile

