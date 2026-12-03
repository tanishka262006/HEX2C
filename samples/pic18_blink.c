/* Sample PIC18F4550 LED Blink on RB0 (LATB0) */
#include <stdint.h>
#include <xc.h>

int main(void) {
    TRISB = 0x00;
    while (1) {
        LATB ^= (1U << 0);
        for (volatile uint8_t i = 0xFF; i != 0; i--) {
        }
    }
}

