/* Sample ATmega328P UART0 TX Firmware (9600 baud @ 16 MHz) */
#include <stdint.h>

#define UCSR0A (*(volatile uint8_t *)0x00C0)
#define UCSR0B (*(volatile uint8_t *)0x00C1)
#define UBRR0L (*(volatile uint8_t *)0x00C4)
#define UDR0   (*(volatile uint8_t *)0x00C6)

void uart_putc(uint8_t ch) {
    while ((UCSR0A & 0x20) == 0) {
    }
    UDR0 = ch;
}

int main(void) {
    UBRR0L = 103;
    UCSR0B = 0x08;
    while (1) {
        for (uint8_t ch = 'A'; ch != ('Z' + 1); ch++) {
            uart_putc(ch);
        }
    }
}

