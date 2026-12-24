#define UNICODE
#define _UNICODE
#include <windows.h>
#include <shellapi.h>
#include <bcrypt.h>
#include <stdio.h>
#include <wchar.h>

static const RECT source={30,63,98,127}, target={199,63,273,127};
static const wchar_t *output;
static int pressed, moves, dropped, cancelled, releases;
static HWND primary, sibling;
static UINT intent;
static DWORD cookie;
static const wchar_t *protocol=L"AgentBridge.Cua.WindowDrag.V1";

static void publish(HWND hwnd) {
    wchar_t pending[MAX_PATH];
    swprintf_s(pending, MAX_PATH, L"%ls.tmp", output);
    FILE *out=0;
    if (_wfopen_s(&out,pending,L"wb")!=0 || !out) return;
    fprintf(out,"{\"hwnd\":%llu,\"sibling\":%llu,\"rendered\":true,\"console\":false,\"moves\":%d,\"dropped\":%d,\"pressed\":%s,\"cancelled\":%d,\"releases\":%d}",
        (unsigned long long)(UINT_PTR)hwnd,(unsigned long long)(UINT_PTR)sibling,moves,dropped,pressed?"true":"false",cancelled,releases);
    fclose(out);
    MoveFileExW(pending,output,MOVEFILE_REPLACE_EXISTING);
}

static void paint(HDC dc, RECT area, COLORREF color) {
    HBRUSH brush=CreateSolidBrush(color);
    FillRect(dc,&area,brush);
    DeleteObject(brush);
}

static LRESULT CALLBACK window(HWND hwnd, UINT message, WPARAM flags, LPARAM pos) {
    POINT xy={(short)LOWORD(pos),(short)HIWORD(pos)};
    if (hwnd!=primary) return DefWindowProcW(hwnd,message,flags,pos);
    if (message==intent) {
        if ((flags>>2)!=cookie) return 0;
        switch(flags&3) {
        case 0:
            pressed=!dropped && PtInRect(&source,xy);
            moves=0;
            if (pressed) SetTimer(hwnd,1,1500,NULL);
            break;
        case 1:
            if (!pressed || xy.x<=source.left+22 || ++moves!=1) return 0;
            break;
        case 2:
            if (!pressed) return 0;
            if (moves>=3 && PtInRect(&target,xy)) {
                ++dropped;
                InvalidateRect(hwnd,0,FALSE);
            }
            ++releases; pressed=0; KillTimer(hwnd,1);
            break;
        case 3:
            if (!pressed) return 0;
            ++cancelled; ++releases; pressed=0; KillTimer(hwnd,1);
            break;
        }
        publish(hwnd);
        return 0;
    }
    switch(message) {
    case WM_MOUSEACTIVATE: return MA_NOACTIVATE;
    case WM_TIMER:
        if (flags==1 && pressed) {++cancelled; ++releases; pressed=0; KillTimer(hwnd,1); publish(hwnd);}
        return 0;
    case WM_PAINT: {
        PAINTSTRUCT frame;
        HDC dc=BeginPaint(hwnd,&frame);
        RECT client;
        GetClientRect(hwnd,&client);
        paint(dc,client,RGB(20,26,38));
        paint(dc,source,dropped ? RGB(74,86,107):RGB(235,145,30));
        paint(dc,target,dropped ? RGB(37,187,105):RGB(74,86,107));
        EndPaint(hwnd,&frame);
        publish(hwnd);
        return 0;
    }
    case WM_DESTROY: RemovePropW(hwnd,protocol); PostQuitMessage(0); return 0;
    default: return DefWindowProcW(hwnd,message,flags,pos);
    }
}

int WINAPI wWinMain(HINSTANCE instance,HINSTANCE previous,LPWSTR command,int show) {
    (void)previous; (void)command; (void)show;
    int argc=0;
    LPWSTR *argv=CommandLineToArgvW(GetCommandLineW(),&argc);
    if (!argv || argc<2) return 2;
    output=argv[1];
    const wchar_t *className=L"AgentBridgeNativeDragQA";
    WNDCLASSW klass={0};
    klass.hInstance=instance;
    klass.lpfnWndProc=window;
    klass.lpszClassName=className;
    klass.hCursor=LoadCursorW(NULL,IDC_ARROW);
    if (!RegisterClassW(&klass)) return 3;
    wchar_t title[100];
    swprintf_s(title,100,L"Agent Bridge Native Fixture %lu",GetCurrentProcessId());
    HWND hwnd=CreateWindowExW(WS_EX_APPWINDOW,className,title,WS_OVERLAPPEDWINDOW,
        120,100,340,225,NULL,NULL,instance,NULL);
    if (!hwnd) return 4;
    primary=hwnd;
    sibling=CreateWindowExW(WS_EX_APPWINDOW,className,L"Agent Bridge Native Fixture Sibling",WS_OVERLAPPEDWINDOW,
        475,100,190,130,NULL,NULL,instance,NULL);
    if (!sibling) return 5;
    intent=RegisterWindowMessageW(protocol);
    if (!intent || BCryptGenRandom(NULL,(PUCHAR)&cookie,sizeof(cookie),BCRYPT_USE_SYSTEM_PREFERRED_RNG)<0) return 6;
    cookie=(cookie>>2) | 1;
    if (!SetPropW(hwnd,protocol,(HANDLE)(UINT_PTR)cookie)) return 7;
    ShowWindow(sibling,SW_SHOWNOACTIVATE);
    ShowWindow(hwnd,SW_SHOWNOACTIVATE);
    UpdateWindow(hwnd);
    MSG message;
    while(GetMessageW(&message,NULL,0,0)>0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    LocalFree(argv);
    return 0;
}
