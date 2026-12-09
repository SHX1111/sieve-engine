// target.cpp : a tiny "game" with known values, driven over stdin. Used by engine_test.
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>

struct Inner { char pad[0x28]; volatile int hp; volatile float speed; };
struct Outer { char pad[0x10]; Inner* inner; };

Outer* g_root = nullptr;                 // static pointer inside target.exe (.bss)
volatile int g_static = 4242;            // static value inside target.exe (.data)
extern "C" const unsigned char g_sig[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0xC0, 0xDE, 0x55, 0xAA };

int main() {
    setvbuf(stdout, nullptr, _IONBF, 0);
    volatile int* heapInt = new int(12345);
    volatile double* heapD = (double*)VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    *heapD = 3.14159;
    g_root = new Outer();
    g_root->inner = new Inner();
    g_root->inner->hp = 777;
    g_root->inner->speed = 100.5f;
    wchar_t* wtext = new wchar_t[32];
    wcscpy(wtext, L"SieveTestPlayer");
    char* atext = new char[32];
    strcpy(atext, "Hello Sieve");

    printf("READY %lu %p %p %p %p %p %p %p %p %p\n", GetCurrentProcessId(), (void*)heapInt, (void*)&g_root->inner->hp,
           (void*)&g_root->inner->speed, (void*)heapD, (void*)&g_static, (void*)&g_root, (void*)wtext, (void*)atext, (void*)g_sig);

    std::string cmd;
    while (std::getline(std::cin, cmd)) {
        if (!cmd.empty() && cmd.back() == '\r') cmd.pop_back();
        if (cmd == "inc") *heapInt += 5;
        else if (cmd == "hit") g_root->inner->hp -= 7;
        else if (cmd == "show") { printf("VAL %d %d %g %d\n", *heapInt, g_root->inner->hp, (double)g_root->inner->speed, g_static); continue; }
        else if (cmd == "realloc") {
            Inner* n = new Inner();
            n->hp = g_root->inner->hp;
            n->speed = g_root->inner->speed;
            char* spacer = new char[4096];   // make sure the new block lands somewhere else
            (void)spacer;
            delete g_root->inner;
            g_root->inner = n;
            printf("MOVED %p\n", (void*)&n->hp);
            continue;
        } else if (cmd == "touch") {
            for (int i = 0; i < 3; ++i) { g_root->inner->hp = g_root->inner->hp + 1; Sleep(20); }
        } else if (cmd == "quit") {
            break;
        }
        printf("OK\n");
    }
    return 0;
}
