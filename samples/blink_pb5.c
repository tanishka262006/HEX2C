/* Sample ATmega328P LED Blink on PB5 (Arduino Uno Pin 13) */
#include <stdint.h>

#define DDRB  (*(volatile uint8_t *)0x24)
#define PORTB (*(volatile uint8_t *)0x25)

int main(void) {
    DDRB = 0x20;
    while (1) {
        PORTB ^= 0x20;
        for (volatile uint8_t i = 0xFF; i != 0; i--) {
        }
    }
}

