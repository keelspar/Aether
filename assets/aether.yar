/* Aether built-in YARA rules (subset supported by the mini-engine).
   Generic behavioral/config patterns — not tied to specific families. */

rule EICAR_Test_File
{
    meta:
        severity = "critical"
        description = "EICAR anti-malware test string"
    strings:
        $e = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        any of them
}

rule Mimikatz_Strings
{
    meta:
        severity = "critical"
        description = "Mimikatz credential-dumping artifacts"
    strings:
        $s1 = "sekurlsa::logonpasswords" nocase
        $s2 = "mimikatz" nocase
        $s3 = "vault::cred" nocase
        $s4 = "token::elevate" nocase
        $s5 = "lsass.dmp" nocase
    condition:
        2 of them
}

rule Credential_Dumping_APIs
{
    meta:
        severity = "high"
        description = "Credential dumping API combination"
    strings:
        $a = "MiniDumpWriteDump"
        $b = "CryptUnprotectData"
        $c = "VadDump" nocase
        $d = "memdump" nocase
    condition:
        $a and ($b or $c or $d)
}

rule Ransomware_ShadowDelete
{
    meta:
        severity = "critical"
        description = "Shadow-copy deletion commands (ransomware precursor)"
    strings:
        $a = "vssadmin" nocase
        $b = "Delete Shadows" nocase
        $c = "recoveryenabled" nocase
        $d = "bcdedit" nocase
        $e = "wbadmin delete" nocase
    condition:
        ($a and $b) or ($d and $c) or $e
}

rule Keylogger_Hooks
{
    meta:
        severity = "high"
        description = "Keyboard hook based keylogger artifacts"
    strings:
        $a = "SetWindowsHookEx"
        $b = "GetAsyncKeyState"
        $c = "WH_KEYBOARD_LL"
        $d = "GetKeyState"
    condition:
        2 of them
}

rule Process_Injection_APIs
{
    meta:
        severity = "high"
        description = "Remote process injection API chain"
    strings:
        $a = "VirtualAllocEx"
        $b = "WriteProcessMemory"
        $c = "CreateRemoteThread"
        $d = "QueueUserAPC"
        $e = "NtCreateThreadEx"
    condition:
        $a and $b and 1 of ($c, $d, $e)
}

rule Miner_Pool_Config
{
    meta:
        severity = "high"
        description = "Crypto-miner pool configuration"
    strings:
        $a = "stratum+tcp://" nocase
        $b = "xmrig" nocase
        $c = "pool.minexmr" nocase
        $d = "nicehash" nocase
        $e = "enable-cpu" nocase
    condition:
        2 of them
}

rule LOLBin_EncodedPowerShell
{
    meta:
        severity = "high"
        description = "Encoded/obfuscated PowerShell launch"
    strings:
        $a = "powershell" nocase
        $b = "-EncodedCommand" nocase
        $c = "-enc " nocase
        $d = "FromBase64String"
        $e = "DownloadString" nocase
        $f = "Invoke-Expression" nocase
    condition:
        $a and (2 of ($b, $c, $d) or $e or $f)
}

rule Browser_Stealer_Artifacts
{
    meta:
        severity = "high"
        description = "Browser credential/dpapi theft artifacts"
    strings:
        $a = "Login Data"
        $b = "Local State"
        $c = "wallet.dat" nocase
        $d = "Cookies"
        $e = "CryptUnprotectData"
    condition:
        2 of them
}

rule C2_Beacon_Strings
{
    meta:
        severity = "medium"
        description = "Generic C2 beacon/check-in strings"
    strings:
        $a = "/beacon" nocase
        $b = "checkin" nocase
        $c = "gate.php" nocase
        $d = "Global\\" wide
    condition:
        2 of them
}

rule Persistence_Registry_Strings
{
    meta:
        severity = "medium"
        description = "Registry/service persistence artifacts"
    strings:
        $a = "CurrentVersion\\Run" nocase
        $b = "schtasks" nocase
        $c = "CreateService" nocase
        $d = "AppInit_DLLs" nocase
    condition:
        2 of them
}

rule Anti_VM_Checks
{
    meta:
        severity = "medium"
        description = "Sandbox/VM evasion checks"
    strings:
        $a = "VMware" nocase
        $b = "VirtualBox" nocase
        $c = "Your VM" nocase
        $d = "sandbox" nocase
        $e = "cpuid" nocase
    condition:
        2 of them
}

rule Shellcode_Prologue
{
    meta:
        severity = "high"
        description = "Classic shellcode entry sequence"
    strings:
        $sc = { FC 48 83 E4 F0 E8 C8 00 00 00 }
    condition:
        any of them
}

rule UPX_Packed
{
    meta:
        severity = "medium"
        description = "UPX packed executable marker"
    strings:
        $a = "UPX0"
        $b = "UPX1"
        $c = "UPX!" 
    condition:
        2 of them
}
