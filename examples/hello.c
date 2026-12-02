#include <stdio.h>

#ifndef BUILD_MESSAGE
#define BUILD_MESSAGE "Release candidate"
#endif

int main(void) {
    return puts(BUILD_MESSAGE) < 0;
}
