; SPDX-License-Identifier: Apache-2.0
; Source-only x64 current-user setup. Supply the authenticated inner portable
; release and its detached signature. Sign the finished setup separately
; using the existing release process; do not include its own hash inside it.
; Never launches or replaces an active Agent Bridge process.
Unicode true
RequestExecutionLevel user
Name "Agent Bridge (Windows x64)"
OutFile "${AB_SETUP}"
SilentInstall normal
ShowInstDetails show

!include "LogicLib.nsh"
!include "x64.nsh"
Page instfiles

Function .onInit
  IfSilent unsupported
  ${IfNot} ${RunningX64}
    Goto unsupported
  ${EndIf}
  Return
unsupported:
  MessageBox MB_OK|MB_ICONSTOP "An interactive Windows x64 installation is required."
  Abort
FunctionEnd

Section "Authenticated current-user installation"
  SetShellVarContext current
  ; No PATH lookup, download, runtime installation, registry write or UAC.
  ; PowerShell 7.2+ at its standard x64 location is a prerequisite for this
  ; source prototype. If absent, refuse rather than altering the host.
  IfFileExists "$PROGRAMFILES64\PowerShell\7\pwsh.exe" runtime_ok
    MessageBox MB_OK|MB_ICONSTOP "PowerShell 7.2 or newer is required. No dependency was installed."
    Abort
runtime_ok:
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  File "/oname=install-release.ps1" "${AB_SCRIPTS}\install-release.ps1"
  File "/oname=installer-core.ps1" "${AB_SCRIPTS}\installer-core.ps1"
  File "/oname=installer-fs.cs" "${AB_SCRIPTS}\installer-fs.cs"
  File "/oname=SHA256SUMS" "${AB_SUMS}"
  File "/oname=SHA256SUMS.sig" "${AB_SIGNATURE}"
  File "/oname=${AB_ARCHIVE_NAME}" "${AB_ARCHIVE}"
  ; Decide Install versus Update inside the locked native engine.
  StrCpy $0 "Setup"
  ; The verifier presents its own real, default-No local consent dialog.
  ; The setup cannot approve for the operator or bypass execution policy.
  nsExec::ExecToLog '"$PROGRAMFILES64\PowerShell\7\pwsh.exe" -NoProfile -NonInteractive -File "$PLUGINSDIR\install-release.ps1" -Action $0 -GuiConsent -Archive "$PLUGINSDIR\${AB_ARCHIVE_NAME}" -Checksums "$PLUGINSDIR\SHA256SUMS" -Signature "$PLUGINSDIR\SHA256SUMS.sig"'
  Pop $1
  StrCmp $1 "0" success
    MessageBox MB_OK|MB_ICONSTOP "Installation was refused or failed. Inspect the setup details. Existing activation was not intentionally replaced."
    SetErrorLevel 1
    Abort
success:
  DetailPrint "Authenticated release selected. Managed launch is not yet qualified; see the operations guide."
SectionEnd
