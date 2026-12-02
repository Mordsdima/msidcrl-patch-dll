#include <windows.h>
#include <shellapi.h>
#include <objbase.h>
#include <exdisp.h>
#include "MinHook.h"
#include "ini.h"

extern ini_t* g_Config;

// funny url struct
typedef struct {
    const wchar_t* original;
    wchar_t* replacement;
} UrlRedirect;

static UrlRedirect g_Redirects[8]; // change later if more added!!
static size_t g_RedirectCount = 0;

static HRESULT(WINAPI* CoCreateInstance_orig)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*);
static BOOL(WINAPI* ShellExecuteExW_orig)(SHELLEXECUTEINFOW*);
static HRESULT(WINAPI* IELaunchURL_orig)(LPCWSTR, PROCESS_INFORMATION*, void*);

// unicode moment
static wchar_t* Utf8ToWide(const char* s)
{
    if (!s) return NULL;
    int len = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (len <= 0) return NULL;
    wchar_t* w = (wchar_t*)malloc(len * sizeof(wchar_t));
    if (!w) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, len);
    return w;
}

// load url redirs from ini
static void LoadRedirectsFromIni(void)
{
    struct {
        const wchar_t* original;
        const char* iniKey;
    } known[] = {
        { L"http://go.microsoft.com/fwlink/?LinkId=76017", "createacc" },
        { L"http://go.microsoft.com/fwlink/?LinkId=76019", "managexboxacc" },
        { L"http://go.microsoft.com/fwlink/?LinkID=76672", "resetpass" }
    };

    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); ++i)
    {
        const char* val = ini_get(g_Config, "redirects", known[i].iniKey);
        if (!val || !*val) continue;

        wchar_t* wide = Utf8ToWide(val);
        if (!wide) continue;

        g_Redirects[g_RedirectCount].original = known[i].original;
        g_Redirects[g_RedirectCount].replacement = wide;
        g_RedirectCount++;
    }
}

// helper for url match
static const wchar_t* FindRedirect(const wchar_t* s)
{
    if (!s) return NULL;

    for (size_t i = 0; i < g_RedirectCount; ++i)
    {
        size_t n = wcslen(g_Redirects[i].original);
        if (_wcsnicmp(s, g_Redirects[i].original, n) == 0 &&
            (s[n] == L'\0' || s[n] == L'&'))
        {
            return g_Redirects[i].replacement;
        }
    }
    return NULL;
}

static HRESULT WINAPI CoCreateInstance_hook(REFCLSID rclsid, LPUNKNOWN outer, DWORD ctx,
    REFIID riid, LPVOID* out)
{
    if (IsEqualCLSID(rclsid, &CLSID_InternetExplorer) ||
        IsEqualCLSID(rclsid, &CLSID_ShellWindows))
    {
        if (out) *out = NULL;
        return E_NOINTERFACE; // no IE for u
    }
    return CoCreateInstance_orig(rclsid, outer, ctx, riid, out);
}

// launch hook
static BOOL WINAPI ShellExecuteExW_hook(SHELLEXECUTEINFOW* info)
{
    if (info)
    {
        const wchar_t* newUrl = FindRedirect(info->lpFile);
        if (newUrl)
        {
            SHELLEXECUTEINFOW copy = *info;
            copy.lpFile = newUrl;
            BOOL ok = ShellExecuteExW_orig(&copy);
            info->hInstApp = copy.hInstApp;
            info->hProcess = copy.hProcess;
            return ok;
        }
    }
    return ShellExecuteExW_orig(info);
}

// i hate you microsoft
static HRESULT WINAPI IELaunchURL_hook(LPCWSTR url, PROCESS_INFORMATION* pi, void* unused)
{
    // microslop
    return E_FAIL;
}

void InitializeIERedirect(void)
{
    LoadRedirectsFromIni();

    LoadLibraryA("ole32.dll");
    LoadLibraryA("shell32.dll");
    LoadLibraryW(L"ieframe.dll");   // we load it so we can hook it, and the others just in case

    MH_CreateHookApi(L"ole32.dll", "CoCreateInstance",
        (LPVOID)CoCreateInstance_hook,
        (LPVOID*)&CoCreateInstance_orig);

    MH_CreateHookApi(L"shell32.dll", "ShellExecuteExW",
        (LPVOID)ShellExecuteExW_hook,
        (LPVOID*)&ShellExecuteExW_orig);

    MH_CreateHookApi(L"ieframe.dll", "IELaunchURL",
        (LPVOID)IELaunchURL_hook,
        (LPVOID*)&IELaunchURL_orig);
}