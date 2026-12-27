/* Disposable native QA fixture. Run ONLY on an explicitly prepared named desktop. */
#include <windows.h>
#include <stdio.h>
#include <wchar.h>
#pragma comment(lib, "gdi32.lib")
static HWND edit, multiline, password, sibling;
static unsigned clicks;
static wchar_t state_path[MAX_PATH];
static HWND child(HWND host,LPCWSTR type,LPCWSTR text,DWORD style,int id,int x,int y,int w,int h){
    return CreateWindowExW(0,type,text,WS_CHILD|WS_VISIBLE|style,x,y,w,h,host,(HMENU)(INT_PTR)id,GetModuleHandleW(NULL),NULL);
}
static void text_json(FILE *f,HWND field){
    wchar_t value[512]; GetWindowTextW(field,value,512);
    fputc('"',f);
    for(wchar_t *p=value;*p;++p) fprintf(f,"\\u%04x",(unsigned)*p);
    fputc('"',f);
}
static void write_state(void){
    wchar_t temp[MAX_PATH];
    if(swprintf(temp,MAX_PATH,L"%ls.tmp",state_path)<0)return;
    FILE *f=_wfopen(temp,L"wb"); if(!f)return;
    fprintf(f,"{\"clicks\":%u,\"line\":%ld,\"edit\":",clicks,(long)SendMessageW(multiline,EM_GETFIRSTVISIBLELINE,0,0));
    text_json(f,edit); fputs(",\"password\":",f); text_json(f,password);
    fputs(",\"sibling\":",f); text_json(f,sibling); fputs("}",f);
    fclose(f); MoveFileExW(temp,state_path,MOVEFILE_REPLACE_EXISTING);
}
static LRESULT CALLBACK wnd(HWND hwnd,UINT msg,WPARAM w,LPARAM l){
    if(msg==WM_COMMAND && LOWORD(w)==1104 && HIWORD(w)==BN_CLICKED)++clicks;
    if(msg==WM_CTLCOLORSTATIC){
        int id=GetDlgCtrlID((HWND)l);
        if(id==1190||id==1290){COLORREF color=id==1190?RGB(235,145,30):RGB(37,187,105);
            SetBkColor((HDC)w,color);SetDCBrushColor((HDC)w,color);return (LRESULT)GetStockObject(DC_BRUSH);}
    }
    if(msg==WM_TIMER)write_state();
    if(msg==WM_DESTROY){PostQuitMessage(0);return 0;}
    return DefWindowProcW(hwnd,msg,w,l);
}
int wmain(int argc,wchar_t **argv){
    if(argc!=2||wcslen(argv[1])>=MAX_PATH-6)return 2;
    wcscpy(state_path,argv[1]);
    HINSTANCE instance=GetModuleHandleW(NULL);
    WNDCLASSW cls={0};cls.lpfnWndProc=wnd;cls.hInstance=instance;cls.lpszClassName=L"AB_CUA_NAMED_QA_V1";
    cls.hbrBackground=(HBRUSH)(COLOR_WINDOW+1); RegisterClassW(&cls);
    HWND host=CreateWindowW(cls.lpszClassName,L"Agent Bridge Named CUA QA",WS_OVERLAPPEDWINDOW|WS_VISIBLE,40,40,500,350,NULL,NULL,instance,NULL);
    if(!host)return 3;
    child(host,L"Static",L"Ordinary text",0,1100,10,8,140,18);
    edit=child(host,L"Edit",L"hello",WS_BORDER|ES_AUTOHSCROLL,1101,10,27,200,25);
    child(host,L"Static",L"Scrollable lines",0,1110,10,65,140,18);
    multiline=child(host,L"Edit",L"",ES_MULTILINE|ES_AUTOVSCROLL|WS_BORDER|WS_VSCROLL,1102,10,85,270,90);
    password=child(host,L"Edit",L"protected-marker",ES_PASSWORD|WS_BORDER,1103,10,195,200,25);
    child(host,L"Button",L"Click me",BS_PUSHBUTTON,1104,10,235,140,25);
    child(host,L"Static",L" ",0,1190,300,235,100,25);
    wchar_t lines[512]=L"";for(int i=1;i<=30;++i){wchar_t row[16];swprintf(row,16,L"Line %d\r\n",i);wcscat(lines,row);}
    SetWindowTextW(multiline,lines);
    HWND other=CreateWindowExW(WS_EX_NOACTIVATE,cls.lpszClassName,L"QA sibling",WS_OVERLAPPEDWINDOW,550,40,230,160,NULL,NULL,instance,NULL);
    sibling=child(other,L"Edit",L"untouched-sibling",WS_BORDER,1201,10,10,170,25);
    child(other,L"Static",L" ",0,1290,10,55,100,25);
    ShowWindow(other,SW_SHOWNOACTIVATE);
    SetTimer(host,1,100,NULL);
    MSG message;while(GetMessageW(&message,NULL,0,0)>0){TranslateMessage(&message);DispatchMessageW(&message);}
    return 0;
}
