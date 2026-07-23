#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main() {
    // malloc/free
    int* p1 = (int*)malloc(sizeof(int) * 10);
    free(p1);

    // calloc
    char* p2 = (char*)calloc(100, sizeof(char));
    free(p2);

    // realloc
    int* p3 = (int*)malloc(sizeof(int) * 5);
    p3 = (int*)realloc(p3, sizeof(int) * 20);
    free(p3);

    // 内存泄漏
    void* leak = malloc(1024);

    return 0;
}