#include <stdio.h>
#include <unistd.h>

long ticks = 0;

void tick(void) {
    ticks++;
    sleep(1);
}

int main(void) {
    printf("loop: pid %d\n", getpid());
    fflush(stdout);
    for (;;) {
        tick();
    }
}
