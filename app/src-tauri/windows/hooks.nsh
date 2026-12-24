; Genra AV NSIS hooks (tauri.release.conf.json, bundle.windows.nsis.installerHooks).
; The app writes two per-user entries itself; uninstalling removes them (the MSI does the same in
; windows/cleanup.wxs):
; - the Explorer menu entry (src/shell.rs), always: the app writes it again at every start;
; - the "Mở cùng máy" login item (tauri-plugin-autostart, value "Genra AV"), only on a real
;   uninstall, not when an update runs the uninstaller (/UPDATE): the app sets it only once.
; Quarantined files, the undo journal, settings and the trusted files stay in %LOCALAPPDATA%\Genra AV.
!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegKey HKCU "Software\Classes\*\shell\GenraAV"
  ${If} $UpdateMode <> 1
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Genra AV"
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run" "Genra AV"
  ${EndIf}
!macroend
