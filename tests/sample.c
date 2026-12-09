// Test program in C for the debugger.
#include <stdio.h>

long factorial(long n) {
    if (n <= 1) {
        return 1;
    }
    return n * factorial(n - 1);
}

int sum_array(const int *a, int n) {
    int s = 0;
    for (int i = 0; i < n; i++) {
        s += a[i];
    }
    return s;
}

unsigned char checksum(const char *s) {
    unsigned char c = 0;
    while (*s) {
        c ^= (unsigned char)*s++;
        c = (unsigned char)((c << 1) | (c >> 7));
    }
    return c;
}

int classify(int x) {
    switch (x % 4) {
    case 0: return x / 2;
    case 1: return x * 3 + 1;
    case 2: return -x;
    default: return x >> 1;
    }
}

int main(void) {
    int data[5] = {3, 1, 4, 1, 5};
    long f = factorial(5);
    int s = sum_array(data, 5);
    unsigned char c = checksum("debugger");
    int k = classify(s);
    printf("factorial=%ld sum=%d checksum=%u classify=%d\n", f, s, c, k);
    return 0;
}
