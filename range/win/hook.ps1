# 每次開機執行一次：主機端如果接了標籤為 LABCONF 的光碟，就執行裡面的 apply.ps1。
# 之後要改 Windows 裡的設定，只要換光碟內容再重開虛擬機，不必重裝。只有主機端接得了光碟，靶場裡的人換不了。
for ($i = 0; $i -lt 60; $i++) {
  $v = Get-Volume -FileSystemLabel 'LABCONF' -ErrorAction SilentlyContinue | Where-Object DriveLetter | Select-Object -First 1
  if ($v) { & "$($v.DriveLetter):\apply.ps1"; break }
  Start-Sleep 5
}
