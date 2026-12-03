# HEX2C — Reverse Engineering & CTF Analysis Toolkit

**From machine code to human understanding.**

## Overview

HEX2C is an open-source firmware reverse engineering toolkit designed to analyze Intel HEX files and reconstruct human-readable C-like code from microcontroller machine instructions.

The project aims to simplify embedded firmware analysis, cybersecurity research and Capture The Flag (CTF) challenges.

## Features

- Intel HEX file parsing and analysis
- Architecture-specific disassembly
- Heuristic C code reconstruction
- AVR ATmega328P support
- Experimental PIC18 support
- Register and arithmetic operation analysis
- Basic loop detection
- Unsupported instruction identification

## Development Roadmap

- [ ] Reliable code and data separation
- [ ] Automatic architecture detection
- [ ] Control-flow graph visualization
- [ ] Automatic CTF flag extraction
- [ ] XOR and encoding analysis
- [ ] Firmware memory mapping
- [ ] Functional equivalence verification
- [ ] Ghidra integration
- [ ] ARM, STM32, 8051 and ESP32 support
- [ ] ELF and raw binary analysis
- [ ] AI-assisted code explanation

## How It Works

Intel HEX → Memory Analysis → Disassembly → Control-Flow Analysis → C Reconstruction

## Use Cases

- Reverse engineering CTF challenges
- Embedded firmware analysis
- Legacy firmware recovery
- Cybersecurity education
- Microcontroller instruction analysis

## Limitations

HEX2C is currently under active development. Reconstructed C code is heuristic and may not be functionally equivalent to the original firmware.

Original variable names, comments and source-level information cannot generally be recovered from compiled machine code.

## Contributing

Contributions, bug reports, architecture support and firmware test cases are welcome.

## Disclaimer

This project is intended for educational purposes, authorized security research and legitimate reverse engineering.

## License

MIT License, if adopted by the repository owner.
