# HEX2C Implementation Plan

## Architecture Overview
Modular Python/Flask pipeline with architecture-agnostic interfaces (`arch` registry) starting with `atmega328p` (AVR):
- `hex2c/config.py`: Target MCU definitions (memory bounds, toolchain flags, peripheral register maps).
- `hex2c/hex_parser.py`: Strict Intel HEX validation (record format, checksums, address bounds) and memory map extraction.
- `hex2c/converter.py`: HEX-to-BIN conversion preserving address layout and safe `avr-objdump` disassembly.
- `hex2c/reconstructor.py`: AVR assembly parser, CFG/function/loop/branch/arithmetic/peripheral recovery, and C emitter with confidence/uncertainty markers.
- `hex2c/ghidra_bridge.py`: Optional Ghidra headless decompilation & optional `avr-gcc` recompilation/verification.
- `app.py` + `templates/` + `static/`: Dark-themed engineering dashboard, REST endpoints, and downloadable `.bin`/`.asm`/`.c` outputs.

## Phases

### Phase 1: Project structure, HEX parser and file validation
- [x] Create project directory layout, `requirements.txt`, and `hex2c/config.py`.
- [x] Implement `hex2c/hex_parser.py` using `intelhex` + explicit record/checksum/size/type validation.
- [x] Add sample `.hex` + `.c` test fixtures in `samples/`.
- [x] Write and run focused unit tests (`tests/test_hex_parser.py`).

### Phase 2: Binary conversion and AVR disassembly
- [x] Implement `hex2c/converter.py` for `.bin` generation preserving address offsets/gaps and safe `subprocess` invocation of `avr-objdump`.
- [x] Handle missing toolchain / invalid instructions gracefully.
- [x] Add Phase 2 unit tests.

### Phase 3: Basic C reconstruction
- [x] Implement `hex2c/reconstructor.py` for function/label detection, register tracking, loops, branches, arithmetic, and ATmega328P peripheral registers (GPIO, Timer, UART).
- [x] Emit readable C with uncertainty annotations and conversion summary.
- [x] Add Phase 3 unit tests.

### Phase 4: Web interface and downloadable outputs
- [x] Implement Flask routes in `app.py` (upload/convert, sample loading, download `.bin`/`.asm`/`.c`).
- [x] Build dark-themed engineering UI (drag-and-drop upload, MCU selector, progress indicator, tabbed syntax-highlighted HEX/ASM/C viewer, copy/download, summary/limitations).
- [x] Add Phase 4 integration tests.

### Phase 5: Optional Ghidra integration and functional verification
- [x] Implement `hex2c/ghidra_bridge.py` for optional Ghidra headless decompilation and optional `avr-gcc` recompilation check.
- [x] Integrate verification status & heuristic-vs-verified indicators into UI and API.
- [x] Add Phase 5 tests.
