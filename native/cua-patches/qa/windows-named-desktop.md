# Windows named desktop Cua candidate

Unqualified until the exact Agent Bridge and private driver binaries are built
together. This replaces the local Win32 screenshot/PNG/control engine; the
native host still owns the local consent, foreground identity, exclusive
named desktop lease, HUD and owned-child Job. No desktop changing API was
added. The 0.88.0 Windows patch includes the named desktop guards.

Use a disposable named desktop prepared and activated by the local operator.
Build only the QA fixture (`cl /Fe:named-qa.exe windows-named-desktop-fixture.c user32.lib`)
and run it with a dedicated JSON state-file argument, not on the owner's
normal desktop. Select its approved window and leave mouse/keyboard alone.
Stage the verified Cua runtime beside the test executable. Set
AGENT_BRIDGE_NATIVE_TEST_FIXTURE, AGENT_BRIDGE_NATIVE_TEST_FIXTURE_SHA256,
AB_NAMED_CUA_QA_DESKTOP and AB_NAMED_CUA_QA_STATE to this fixture and run only
the ignored qualification test named_desktop_cua_fixture_preserves_controls_and_scope.
Run it on the same active disposable desktop as the fixture. Check the desktop,
executable and window identity in the local approval dialog before choosing
Yes. No is the default. Dismissal or a changed window stops the test before
the lease starts. Never automate this approval.
It exercises the selected window's capture, ordinary field SetValue, bounded
keys and literal braces, scroll direction/endpoints and button invoke; verifies
the untouched password and same-PID sibling; and refuses replay and a stopped
lease. For the capture proof, the named fixture paints an orange marker in the
selected window and green in its sibling; an exact capture must show the orange
marker but no green sibling marker. Do not retain personal pixels. Confirm the visible HUD and the operator's consent separately. No
script creates or switches desktops; restore the operator's original desktop
after the fixture closes. Remove the disposable state and binary afterwards.

Qualification gaps: UIA reports only the controls the pinned Cua walker
actually attests. On the frozen 2.11.0 candidate, WGC returned two 0×0 items
for the active visible, nonlayered and unprotected fixture. The revised Cua
source permits one exact-HWND PrintWindow into a zeroed private DIB after
that specific error only; all other errors, changed identity, unknown
protection or unusable pixels refuse. The revised path is not qualified.
Keys reuse Cua's exact-child posting and pacing; native CR/LF and Tab
handling must be tested against the previous behavior. Do not release if
the fixture fails or the real scope cannot be attested. No older pin is
valid for this source revision.
