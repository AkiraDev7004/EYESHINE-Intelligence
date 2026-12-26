/* Family and technique rules shipped with EYESHINE Intelligence.
   meta.severity high = treated as a detection, medium/low = contributes to the score. */

rule XWorm_Client {
  meta: family = "XWorm" severity = "high" description = "XWorm client settings and command names"
  strings:
    $a = "USBNM" ascii $b = "Groub" ascii $c = "LoggerPath" ascii $d = "InstallStr" ascii
    $w1 = "<Xwormmm>" wide ascii $w2 = "XWorm V" wide ascii nocase $w3 = "PING!" wide $w4 = "StartDDos" wide $w5 = "RunShell" wide
  condition: uint16(0) == 0x5A4D and (3 of ($a,$b,$c,$d) or (any of ($w1,$w2) and 1 of ($w3,$w4,$w5)))
}
rule AsyncRAT_Client {
  meta: family = "AsyncRAT" severity = "high" description = "AsyncRAT client settings layout"
  strings:
    $a = "Serversignature" ascii $b = "MTX" ascii fullword $c = "Hwid" ascii fullword $d = "Pastebin" ascii fullword $e = "BDOS" ascii fullword $f = "AsyncClient" ascii wide
    $g = "Paste_bin" ascii
  condition: uint16(0) == 0x5A4D and $a and 3 of ($b,$c,$d,$e,$f,$g)
}
rule Quasar_Client {
  meta: family = "Quasar RAT" severity = "high" description = "Quasar client namespaces and messages"
  strings:
    $a = "Quasar.Common" ascii wide $b = "Quasar.Client" ascii wide $c = "xClient.Core" ascii wide $d = "DoShellExecute" ascii $e = "GetKeyloggerLogs" ascii $f = "DoDownloadAndExecute" ascii
  condition: uint16(0) == 0x5A4D and (2 of ($a,$b,$c) or (1 of ($a,$b,$c) and 1 of ($d,$e,$f)))
}
rule njRAT_Client {
  meta: family = "njRAT" severity = "high" description = "njRAT protocol and persistence strings"
  strings:
    $a = "netsh firewall add allowedprogram" wide $b = "SEE_MASK_NOZONECHECKS" wide $c = "|'|'|" wide $d = "cmd.exe /k ping 0 & del" wide $e = "[kl]" wide $f = "Execute ERROR" wide $g = "Update ERROR" wide
  condition: uint16(0) == 0x5A4D and 3 of them
}
rule Remcos_Agent {
  meta: family = "Remcos" severity = "high" description = "Remcos agent strings"
  strings:
    $a = "Remcos Agent" ascii wide nocase $b = "Remcos restarted by watchdog" ascii $c = "BreakingSecurity.net" ascii wide nocase $d = "Remcos_Mutex_Inj" ascii $e = "* Remcos v" ascii
    $r = { 53 00 45 00 54 00 54 00 49 00 4E 00 47 00 53 00 }
  condition: uint16(0) == 0x5A4D and (2 of ($a,$b,$c,$d,$e) or (any of ($a,$b,$c,$d,$e) and $r))
}
rule DcRat_Client {
  meta: family = "DcRat" severity = "high" description = "DcRat key derivation constant"
  strings: $a = "DcRatByqwqdanchun" ascii wide
  condition: $a
}
rule VenomRAT_Client {
  meta: family = "VenomRAT" severity = "high" description = "VenomRAT key derivation constant"
  strings: $a = "VenomRATByVenom" ascii wide
  condition: $a
}
rule Discord_RAT_DotNet {
  meta: family = "Discord RAT" severity = "high" description = "Discord RAT command set"
  strings:
    $a = "Bottoken" ascii $b = "Guildid" ascii $c1 = "!uacbypass" ascii wide $c2 = "!getdiscordinfo" ascii wide $c3 = "!critproc" ascii wide $c4 = "!webcampic" ascii wide $c5 = "!dumpkeylogger" ascii wide $c6 = "!disabledefender" ascii wide
  condition: ($a and $b) or 3 of ($c*)
}
rule AgentTesla_Strings {
  meta: family = "Agent Tesla" severity = "high" description = "Agent Tesla exfiltration report format"
  strings:
    $a = "<br>User Name: " wide $b = "<br>OSFullName: " wide $c = "<br>CPU: " wide $d = "<br>RAM: " wide $e = "%startupfolder%" wide $f = "Berkelet DB" wide
  condition: uint16(0) == 0x5A4D and 4 of them
}
rule RedLine_Stealer {
  meta: family = "RedLine" severity = "high" description = "RedLine contract and task names"
  strings:
    $a = "ScannedBrowser" ascii $b = "ScannedWallets" ascii $c = "ScannedFile" ascii $d = "GameLauncherFiles" ascii $e = "net.tcp://" wide $f = "CommandLineUpdate" ascii $g = "Yandex\\YaAddon" wide
  condition: uint16(0) == 0x5A4D and 4 of them
}
rule NanoCore_Client {
  meta: family = "NanoCore" severity = "high" description = "NanoCore plugin host interfaces"
  strings: $a = "NanoCore.ClientPluginHost" ascii wide $b = "NanoCore.ClientPlugin" ascii wide $c = "IClientNetworkHost" ascii
  condition: uint16(0) == 0x5A4D and 2 of them
}
rule LokiBot_Strings {
  meta: family = "LokiBot" severity = "high" description = "LokiBot user agent and gate"
  strings: $a = "Fuckav.ru" ascii wide $b = "(Charon; Inferno)" ascii wide $c = "/fre.php" ascii wide
  condition: uint16(0) == 0x5A4D and any of ($a,$b) or (uint16(0) == 0x5A4D and $c and filesize < 500KB)
}
rule CobaltStrike_Loader {
  meta: family = "Cobalt Strike" severity = "high" description = "Beacon reflective loader exports and formats"
  strings: $a = "ReflectiveLoader@" ascii $b = "beacon.dll" ascii $c = "beacon.x64.dll" ascii $d = "%s as %s\\%s: %d" ascii $e = "%02d/%02d/%02d %02d:%02d:%02d" ascii $f = "could not spawn %s: %d" ascii
  condition: ($a and 1 of ($b,$c,$d,$f)) or 3 of ($b,$c,$d,$e,$f)
}
rule EICAR_Test_File {
  meta: family = "EICAR test file" severity = "high" description = "Harmless antivirus test file"
  strings: $a = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 }
  condition: $a at 0
}

rule Packer_UPX {
  meta: severity = "low" description = "Packed with UPX"
  strings: $a = "UPX0" $b = "UPX1" $c = "UPX!"
  condition: uint16(0) == 0x5A4D and 2 of them in (0..4096)
}
rule Packer_Commercial {
  meta: severity = "medium" description = "Commercial protector section names"
  strings: $a = ".vmp0" $b = ".vmp1" $c = ".themida" $d = ".winlice" $e = ".enigma1" $f = ".aspack" $g = "MPRESS1"
  condition: uint16(0) == 0x5A4D and any of them in (0..4096)
}
rule Protector_DotNet {
  meta: severity = "medium" description = "Obfuscated .NET assembly"
  strings: $a = "ConfusedByAttribute" ascii $b = "ConfuserEx" ascii $c = "SmartAssembly.Attributes" ascii $d = "DotfuscatorAttribute" ascii $e = "ObfuscatedByGoliath" ascii $f = "NETReactor" ascii $g = "Babel Obfuscator" ascii wide
  condition: uint16(0) == 0x5A4D and any of them
}
rule Technique_Browser_Credential_Theft {
  meta: severity = "medium" description = "Targets browser credential stores"
  strings:
    $a = "\\Login Data" ascii wide $b = "\\Local State" ascii wide $c = "encrypted_key" ascii wide $d = "key4.db" ascii wide $e = "logins.json" ascii wide $f = "\\Local Storage\\leveldb" ascii wide $g = "CryptUnprotectData" ascii wide $h = "moz_logins" ascii wide
  condition: uint16(0) == 0x5A4D and filesize < 60MB and 4 of them
}
rule Technique_Sandbox_Checks {
  meta: severity = "medium" description = "Looks for analysis environments"
  strings: $a = "SbieDll" ascii wide nocase $b = "vmtoolsd" ascii wide nocase $c = "VBoxService" ascii wide nocase $d = "VMware" ascii wide $e = "Select * from Win32_ComputerSystem" ascii wide nocase $f = "wireshark" ascii wide nocase $g = "x64dbg" ascii wide nocase $h = "joeboxserver" ascii wide nocase $i = "qemu" ascii wide nocase
  condition: 4 of them
}
rule Technique_AMSI_Bypass {
  meta: severity = "high" description = "Patches or disables AMSI"
  strings: $a = "amsiInitFailed" ascii wide nocase $b = "AmsiUtils" ascii wide nocase $c = "AmsiScanBuffer" ascii wide $p = "VirtualProtect" ascii wide $q = "GetProcAddress" ascii wide $r = "GetField(" ascii wide nocase
  condition: ($a and ($b or $r)) or ($c and $p and $q and filesize < 2MB)
}
rule Technique_Recovery_Deletion {
  meta: severity = "high" description = "Deletes shadow copies or recovery data"
  strings: $a = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase $b = /wmic(\.exe)?\s+shadowcopy\s+delete/ ascii wide nocase $c = /bcdedit.{1,40}recoveryenabled\s+no/ ascii wide nocase $d = /wbadmin\s+delete\s+catalog/ ascii wide nocase
  condition: any of them
}
