/*
  mobile_threats.yar - bundled YARA rules for android_forensic.sh / ios_forensic.sh (--yara is added
  automatically unless --no-builtin-yara is given).

  Scope: public RAT/backdoor frameworks, instrumentation and hooking tools, root/jailbreak tooling,
  shell backdoors and packers that show up in mobile acquisitions. The scripts scan pulled APKs, the
  unpacked contents of third-party APKs (classes*.dex, lib/*.so, assets), pulled user files and, on
  iOS, the backup, crash logs and profiles.

  Severity is carried in the rule name prefix and read by forensic_analyzer.py:
    MFA_CRIT_  known malicious framework code      MFA_HIGH_  strong backdoor / tampering signal
    MFA_MED_   needs review (also has benign uses) MFA_LOW_   context only
  Every rule lists its false-positive notes in meta.fp. A match is a lead, not proof: read it
  together with the analyzer's findings for the same app or file.
*/

private rule mfa_is_dex   { condition: uint32(0) == 0x0a786564 }                      // "dex\n"
private rule mfa_is_elf   { condition: uint32(0) == 0x464c457f }                      // "\x7fELF"
private rule mfa_is_macho {
  condition: uint32(0) == 0xfeedface or uint32(0) == 0xfeedfacf or uint32(0) == 0xcefaedfe or
             uint32(0) == 0xcffaedfe or (uint32be(0) == 0xcafebabe and uint32be(4) < 20)  // fat binary, not a Java class
}
private rule mfa_is_zip   { condition: uint32(0) == 0x04034b50 }

// ------------------------------------------------------------------------- Android RAT frameworks
rule MFA_CRIT_Metasploit_Android_Stage
{
  meta:
    description = "Metasploit Android payload (Meterpreter stager) classes"
    platform = "android"
    attack = "T1663"
    fp = "Penetration-test builds and AV test samples"
  strings:
    $c1 = "Lcom/metasploit/stage/Payload;"
    $c2 = "Lcom/metasploit/stage/MainService;"
    $c3 = "Lcom/metasploit/stage/MainActivity;"
    $c4 = "Lcom/metasploit/stage/"
  condition:
    (mfa_is_dex or mfa_is_zip) and ($c1 or $c2 or $c3 or #c4 > 2)
}

rule MFA_CRIT_AhMyth_RAT
{
  meta:
    description = "AhMyth Android RAT client classes"
    platform = "android"
    attack = "T1663"
    fp = "Security research samples"
  strings:
    $p = "Lahmyth/mine/king/ahmyth/"
  condition:
    (mfa_is_dex or mfa_is_zip) and $p
}

rule MFA_HIGH_L3MON_RAT
{
  meta:
    description = "L3MON Android RAT client classes"
    platform = "android"
    attack = "T1663"
    fp = "Security research samples"
  strings:
    $p = "Lcom/etechd/l3mon/"
  condition:
    (mfa_is_dex or mfa_is_zip) and $p
}

rule MFA_HIGH_AndroRAT
{
  meta:
    description = "AndroRAT client class layout"
    platform = "android"
    attack = "T1663"
    fp = "Security research samples"
  strings:
    $p  = "Lmy/app/client/"
    $c1 = "Lmy/app/client/ProcessCommand;"
    $c2 = "Lmy/app/client/LauncherActivity;"
    $c3 = "Lmy/app/client/Client;"
  condition:
    (mfa_is_dex or mfa_is_zip) and $p and any of ($c*)
}

// ------------------------------------------------------------------------- instrumentation / hooking
rule MFA_HIGH_Frida_Native
{
  meta:
    description = "Frida server, agent or gadget (dynamic instrumentation of apps and processes)"
    platform = "android,ios"
    attack = "T1633.001"
    fp = "Developers and security testers use Frida; on a personal phone it is unexpected"
  strings:
    $s1 = "frida-gadget" ascii
    $s2 = "gum-js-loop" ascii
    $s3 = "frida:rpc" ascii
    $s4 = "re.frida.server" ascii
    $s5 = "frida-server" ascii
    $s6 = "FRIDA_GADGET" ascii
    $s7 = "frida-agent" ascii
  condition:
    (mfa_is_elf or mfa_is_macho) and 2 of them
}

rule MFA_HIGH_LSPatch_Loader
{
  meta:
    description = "App repackaged with LSPatch: an Xposed module is injected into it"
    platform = "android"
    attack = "T1406"
    fp = "Users who patch their own apps with LSPatch"
  strings:
    $p = "Lorg/lsposed/lspatch/"
  condition:
    mfa_is_dex and $p
}

rule MFA_MED_Xposed_Module
{
  meta:
    description = "Xposed/LSPosed module: hooks other apps or the system"
    platform = "android"
    attack = "T1406"
    fp = "Customisation modules on rooted phones"
  strings:
    $a = "Lde/robv/android/xposed/IXposedHookLoadPackage;"
    $b = "Lde/robv/android/xposed/XposedHelpers;"
  condition:
    mfa_is_dex and any of them
}

// ------------------------------------------------------------------------- behaviour in app code
rule MFA_HIGH_Android_SelfEnable_Accessibility
{
  meta:
    description = "App code carries a shell command that switches on accessibility services without the user"
    platform = "android"
    attack = "T1626.001"
    fp = "Rare: automation tools that run with ADB/root rights"
  strings:
    $a = "settings put secure enabled_accessibility_services" ascii
    $b = "settings put secure accessibility_enabled 1" ascii
  condition:
    mfa_is_dex and any of them
}

rule MFA_HIGH_Android_Telegram_SMS_Exfil
{
  meta:
    description = "Reads SMS and talks to the Telegram Bot API (typical OTP/SMS stealer exfiltration)"
    platform = "android"
    attack = "T1636.004,T1437.001"
    fp = "SMS-forwarding utilities a user installed on purpose"
  strings:
    $tg  = "api.telegram.org/bot" ascii
    $sm1 = "Landroid/telephony/SmsMessage;" ascii
    $sm2 = "content://sms" ascii
    $sm3 = "android.provider.Telephony.SMS_RECEIVED" ascii
    $sm4 = "getMessageBody" ascii
  condition:
    mfa_is_dex and $tg and 2 of ($sm*)
}

rule MFA_MED_Android_Discord_Webhook
{
  meta:
    description = "Discord webhook URL in app code (common data exfiltration channel)"
    platform = "android"
    attack = "T1437.001"
    fp = "Apps that post crash reports or notifications to Discord"
  strings:
    $a = /https:\/\/(canary\.|ptb\.)?discord(app)?\.com\/api\/webhooks\/[0-9]{15,20}\// ascii
  condition:
    mfa_is_dex and $a
}

rule MFA_MED_Android_Hide_Icon_And_Admin
{
  meta:
    description = "Hides its launcher icon and uses device-admin lock/wipe actions"
    platform = "android"
    attack = "T1628.001,T1626.001"
    fp = "Anti-theft and parental-control apps"
  strings:
    $h  = "setComponentEnabledSetting" ascii
    $d  = "Landroid/app/admin/DevicePolicyManager;" ascii
    $w1 = "wipeData" ascii
    $w2 = "lockNow" ascii
    $w3 = "resetPassword" ascii
  condition:
    mfa_is_dex and $h and $d and 2 of ($w*)
}

// ------------------------------------------------------------------------- shells and backdoors
rule MFA_HIGH_Shell_Backdoor_Script
{
  meta:
    description = "Script that opens a network shell (reverse or bind shell patterns)"
    platform = "android,ios"
    attack = "T1623.001"
    fp = "Penetration-test notes or tutorials saved on the phone"
  strings:
    $t1 = "/dev/tcp/" ascii
    $i1 = "sh -i" ascii
    $i2 = "bash -i" ascii
    $n1 = /\bnc(at)?\s+(-[a-z]*\s+)*-e\s+\/(system\/)?(x?bin)\/(ba)?sh/ ascii
    $n2 = /busybox\s+nc\s+.{0,40}-e\s/ ascii
    $n3 = /mkfifo\s+\S+.{0,80}\bnc\b/ ascii
    $n4 = /busybox\s+telnetd\s+.{0,40}-l\s*\/(system\/)?(x?bin)\/(ba)?sh/ ascii
  condition:
    filesize < 2MB and not mfa_is_elf and not mfa_is_dex and (($t1 and any of ($i*)) or any of ($n*))
}

rule MFA_HIGH_Meterpreter_Native
{
  meta:
    description = "Native Meterpreter (mettle) payload strings"
    platform = "android,ios"
    attack = "T1663"
    fp = "Security tool samples"
  strings:
    $a = "mettle" ascii
    $b = "meterpreter" ascii nocase
    $c = "stdapi_" ascii
    $d = "core_channel_" ascii
  condition:
    (mfa_is_elf or mfa_is_macho) and 3 of them
}

rule MFA_MED_Android_Root_Exploit_Strings
{
  meta:
    description = "Native program naming public Android privilege-escalation exploits"
    platform = "android"
    attack = "T1404"
    fp = "Root-checker or security apps that list exploits"
  strings:
    $e1 = "dirtycow" ascii nocase
    $e2 = "towelroot" ascii nocase
    $e3 = "zergRush" ascii nocase
    $e4 = "mempodipper" ascii nocase
    $e5 = "iovyroot" ascii nocase
    $e6 = "CVE-2019-2215" ascii nocase
    $e7 = "CVE-2016-5195" ascii nocase
    $e8 = "dirtypipe" ascii nocase
    $e9 = "CVE-2022-0847" ascii nocase
  condition:
    mfa_is_elf and any of them
}

rule MFA_MED_Android_Root_Tooling
{
  meta:
    description = "Root tool binaries (Magisk, KernelSU, APatch, SuperSU)"
    platform = "android"
    attack = "T1404"
    fp = "The owner rooted the phone themselves"
  strings:
    $m1 = "magiskpolicy" ascii
    $m2 = "magiskd" ascii
    $m3 = "MAGISKTMP" ascii
    $k1 = "ksud" ascii fullword
    $k2 = "kernelsu" ascii nocase
    $s1 = "daemonsu" ascii
    $a1 = "apatch" ascii nocase fullword
  condition:
    mfa_is_elf and 2 of them
}

// ------------------------------------------------------------------------- packers (context)
rule MFA_LOW_Android_Packer_Native
{
  meta:
    description = "Native library of a commercial app protector/packer (hides the real code from analysis)"
    platform = "android"
    attack = "T1406.002"
    fp = "Many legitimate apps (banking, games, Chinese market apps) use these protectors"
  strings:
    $p1 = "libjiagu" ascii
    $p2 = "libDexHelper" ascii
    $p3 = "libsecexe" ascii
    $p4 = "libsecmain" ascii
    $p5 = "libshella" ascii
    $p6 = "libshellx" ascii
    $p7 = "libbaiduprotect" ascii
    $p8 = "libSecShell" ascii
    $p9 = "libnqshield" ascii
  condition:
    mfa_is_elf and any of them
}

// ------------------------------------------------------------------------- iOS
rule MFA_HIGH_iOS_Jailbreak_Binary
{
  meta:
    description = "Mach-O program of a jailbreak, tweak injector or TrollStore helper"
    platform = "ios"
    attack = "T1404"
    fp = "The owner jailbroke the phone themselves"
  strings:
    $p1 = "/var/jb/" ascii
    $p2 = "jailbreakd" ascii
    $p3 = "amfidebilitate" ascii
    $p4 = "TrollStore" ascii
    $p5 = "libhooker" ascii
    $p6 = "ellekit" ascii nocase
    $p7 = "MobileSubstrate" ascii
    $p8 = "substitute-loader" ascii
    $p9 = "/usr/lib/TweakInject" ascii
  condition:
    mfa_is_macho and 2 of them
}

rule MFA_MED_iOS_Jailbreak_Artifacts_Text
{
  meta:
    description = "Text/plist file that references several jailbreak or tweak-injection paths"
    platform = "ios"
    attack = "T1404"
    fp = "Notes or logs about jailbreaking"
  strings:
    $p1 = "/var/jb/" ascii
    $p2 = "/Library/MobileSubstrate/DynamicLibraries" ascii
    $p3 = "/usr/lib/TweakInject" ascii
    $p4 = "/Applications/Cydia.app" ascii
    $p5 = "/Applications/Sileo.app" ascii
    $p6 = "com.opa334.TrollStore" ascii
    $p7 = "/.installed_dopamine" ascii
    $p8 = "/.bootstrapped" ascii
  condition:
    filesize < 32MB and not mfa_is_macho and 2 of them
}
