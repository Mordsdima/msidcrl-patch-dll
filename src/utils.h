#pragma once

#include <Windows.h>
#include <stdlib.h>

wchar_t* ascii_to_wide(const char* str);
char* wide_to_ascii(wchar_t* str);