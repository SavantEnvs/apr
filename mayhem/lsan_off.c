/* Leak detection off at build time (ASan + UBSan stay fully on). */
int __lsan_is_turned_off(void) { return 1; }
