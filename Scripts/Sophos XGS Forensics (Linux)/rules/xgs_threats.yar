/*
  xgs_threats.yar - bundled YARA rules for xgs_forensic.sh (used automatically unless
  --no-builtin-yara is given).

  Scope: malware published for Sophos Firewall, Linux backdoors, rootkits, web shells, tunnels and
  command-and-control frameworks that are used on firewalls and other edge devices. The script scans
  the files fetched from a running firewall, or every readable file and every recovered deleted file
  of a disk copy.

  Severity is carried in the rule name prefix and read by xgs_analyzer.py:
    XFA_CRIT_  known malicious code        XFA_HIGH_  strong backdoor signal
    XFA_MED_   needs review                XFA_LOW_   context only
  A firewall holds virus and intrusion signatures of its own, which contain parts of real malware.
  The rules therefore ask for a program or script file, not just for the text. Every rule lists its
  false-positive notes in meta.fp. A match is a lead, not proof.
*/

private rule xfa_is_elf    { condition: uint32(0) == 0x464c457f }                      // "\x7fELF"
private rule xfa_is_class  { condition: uint32be(0) == 0xcafebabe and uint32be(4) > 40 } // Java class, not a fat Mach-O
private rule xfa_is_script { condition: uint16(0) == 0x2123 and filesize < 2MB }         // "#!"
private rule xfa_is_text   { condition: filesize < 1MB and for all i in (0..11) : (uint8(i) > 8) }

// ---------------------------------------------------------------------- published for Sophos Firewall
rule XFA_CRIT_PygmyGoat
{
  meta:
    description = "Pygmy Goat backdoor (loaded into the SSH server)"
    reference = "NCSC malware analysis report Pygmy Goat, 2024"
    attack = "T1574.006"
    fp = "None known in program files"
  strings:
    $a = "/tmp/.sshd.ipc"
    $b = "/tmp/.fgmon_cli.ipc"
    $c = "/var/run/goat.pid"
  condition:
    xfa_is_elf and any of them
}

rule XFA_CRIT_Asnarok_Script
{
  meta:
    description = "Asnarok installer and update scripts"
    reference = "Sophos: Asnarok Trojan targets firewalls, 2020"
    attack = "T1105"
    fp = "Block lists hold the domains; the rule needs a script that also uses the malware's file names"
  strings:
    $d1 = "sophosfirewallupdate.com"
    $d2 = "sophosproductupdate.com"
    $d3 = "sophosenterprisecenter.com"
    $d4 = "ragnarokfromasgard.com"
    $d5 = "filedownloaderserver"
    $f1 = ".post_MI"
    $f2 = "/tmp/.a.PGSQL"
    $f3 = ".pg.sh"
    $f4 = "cssconf.bin"
    $f5 = "generate_curl_ca_bundle.sh"
    $f6 = "2own"
    $f7 = "chmod"
  condition:
    (xfa_is_script or xfa_is_text) and any of ($d*) and 2 of ($f*)
}

rule XFA_CRIT_CovertChannels_Backdoor
{
  meta:
    description = "Linux/Backdr-NQ, used after CVE-2022-3236"
    reference = "Sophos: Covert Channels, 2023"
    attack = "T1205"
    fp = "The misspelled class name is not known from any other program"
  strings:
    $c = "CResoule"
  condition:
    xfa_is_elf and $c
}

rule XFA_CRIT_CloudSnooper
{
  meta:
    description = "Cloud Snooper rootkit or its backdoor"
    reference = "SophosLabs: Cloud Snooper, 2020"
    attack = "T1014"
    fp = "None known in program files"
  strings:
    $a = "snd_floppy"
    $b = "rrootkit"
    $c = "rrtkernel.ko"
    $d = "rrtserver-lock"
  condition:
    xfa_is_elf and any of them
}

// ---------------------------------------------------------------------- web shells and Java backdoors
rule XFA_HIGH_Behinder
{
  meta:
    description = "Behinder web shell (default key or class loader)"
    reference = "Volexity: DriftingCloud, 2022"
    attack = "T1505.003"
    fp = "Signature files of security products, which are not scripts or classes"
  strings:
    $key  = "e45e329feb5d925b"                       // first half of md5("rebeyond")
    $c1   = "defineClass"
    $c2   = "javax/crypto/Cipher"
    $c3   = "javax.crypto.Cipher"
    $c4   = "openssl_decrypt"
    $c5   = "getReader"
  condition:
    (xfa_is_class or xfa_is_script or xfa_is_text) and $key and any of ($c*)
}

rule XFA_HIGH_Java_Filter_Loader
{
  meta:
    description = "Java servlet filter that decrypts and loads code sent to it"
    reference = "Volexity: DriftingCloud changed SessionCheckFilter.class, 2022"
    attack = "T1505.003"
    fp = "A few application frameworks generate classes at run time; they rarely also decrypt them inside a filter"
  strings:
    $f1 = "javax/servlet/Filter"
    $f2 = "jakarta/servlet/Filter"
    $f3 = "doFilter"
    $l1 = "defineClass"
    $d1 = "javax/crypto/Cipher"
    $d2 = "java/util/Base64"
    $d3 = "sun/misc/BASE64Decoder"
    $d4 = "javax/crypto/spec/SecretKeySpec"
  condition:
    xfa_is_class and any of ($f*) and $l1 and any of ($d*)
}

rule XFA_HIGH_JSP_Command_Shell
{
  meta:
    description = "Web page that runs commands or loads classes sent to it"
    attack = "T1505.003"
    fp = "Administration pages that run fixed commands do not take them from the request"
  strings:
    $j  = "<%"
    $p1 = "getParameter("
    $p2 = "getInputStream("
    $p3 = "getHeader("
    $x1 = "Runtime.getRuntime().exec("
    $x2 = "new ProcessBuilder("
    $x3 = "defineClass("
  condition:
    xfa_is_text and $j in (0..4096) and any of ($p*) and any of ($x*)
}

rule XFA_HIGH_PHP_Web_Shell
{
  meta:
    description = "PHP code that runs whatever a request contains"
    attack = "T1505.003"
    fp = "Security test files"
  strings:
    $php = "<?"
    $a = /\b(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s{0,4}\(\s{0,4}(@?\s{0,4}(base64_decode|gzinflate|str_rot13)\s{0,4}\(\s{0,4})?@?\$_(GET|POST|REQUEST|COOKIE|SERVER)\b/ nocase
  condition:
    xfa_is_text and $php in (0..4096) and $a
}

// ---------------------------------------------------------------------- scripts
rule XFA_HIGH_Shell_Backdoor_Script
{
  meta:
    description = "Script that connects a shell to the network"
    attack = "T1059.004"
    fp = "Documentation and signature texts that quote such a line"
  strings:
    $a = /\b(ba|da|a|z|k)?sh\s+-i\b[^\n]{0,80}\/dev\/(tcp|udp)\//
    $b = /\bexec\s+\d{1,3}<>\s{0,3}\/dev\/(tcp|udp)\//
    $c = /\bmk(fifo|nod)\s[^\n]{1,200}\b(nc|ncat|netcat|telnet)\s/
    $d = /\b(nc|ncat|netcat)\s[^\n]{0,120}\s-[a-z]{0,6}e\s{1,3}\/(usr\/)?bin\/[a-z]{0,3}sh\b/
    $e = /socket\.socket\([^\n]{0,400}(dup2|subprocess|pty\.spawn)/
  condition:
    (xfa_is_script or xfa_is_text) and any of them
}

rule XFA_MED_Download_And_Run_Script
{
  meta:
    description = "Script that downloads a file to a temporary folder and runs it"
    attack = "T1105"
    fp = "Update and hotfix scripts can do this too: check where the file comes from"
  strings:
    $g = /\b(curl|wget|tftp|ftpget)\s[^\n]{1,300}\/(tmp|var\/tmp|dev\/shm)\/\S/
    $r = /\bchmod\s+(\+x|0?7[0-7]{2}|a\+x|u\+x)\s[^\n]{0,200}\/(tmp|var\/tmp|dev\/shm)\/\S/
  condition:
    xfa_is_script and $g and $r
}

rule XFA_HIGH_Download_Pipe_Shell
{
  meta:
    description = "Script that pipes a download straight into a shell"
    attack = "T1105"
    fp = "Installers of open source software"
  strings:
    $a = /\b(curl|wget)\s[^\n|]{1,300}https?:\/\/[^\n|]{1,300}\|\s{0,3}(\/bin\/|\/usr\/bin\/)?(ba|da|a)?sh\b/
  condition:
    xfa_is_script and $a
}

// ---------------------------------------------------------------------- tunnels and remote control
rule XFA_HIGH_Tunnel_Tool
{
  meta:
    description = "Tunnel or proxy program that intruders use to reach the network behind a firewall"
    attack = "T1572"
    fp = "None expected on a firewall"
  strings:
    $a = "github.com/fatedier/frp"
    $b = "github.com/jpillora/chisel"
    $c = "ehang.io/nps"
    $d = "github.com/ginuerzh/gost"
    $e = "github.com/go-gost/"
    $f = "github.com/nicocha30/ligolo-ng"
    $g = "github.com/tnpitsecurity/ligolo-ng"
    $h = "github.com/FunnyWolf/pystinger"
    $i = "github.com/esrrhs/pingtunnel"
    $j = "github.com/EddieIvan01/iox"
    $k = "github.com/kost/revsocks"
  condition:
    xfa_is_elf and any of them
}

rule XFA_CRIT_C2_Framework
{
  meta:
    description = "Agent of a command-and-control framework"
    attack = "T1071.001"
    fp = "Penetration tests"
  strings:
    $sliver1 = "github.com/bishopfox/sliver"
    $sliver2 = "sliverpb"
    $merlin = "github.com/Ne0nd0g/merlin"
    $pantegana = "github.com/cassanof/pantegana"
    $mythic = "github.com/MythicAgents/"
    $geacon = "geacon/cmd/"
    $msf1 = "mettlesploit"
    $msf2 = "stdapi_fs_"
    $msf3 = "core_loadlib"
    $pupy1 = "pupyimporter"
    $pupy2 = "network.lib.launchers"
  condition:
    xfa_is_elf and (any of ($sliver*, $merlin, $pantegana, $mythic, $geacon, $msf1) or ($msf2 and $msf3) or all of ($pupy*))
}

rule XFA_HIGH_Coin_Miner
{
  meta:
    description = "Program that mines cryptocurrency"
    attack = "T1496"
    fp = "None expected on a firewall"
  strings:
    $a = "stratum+tcp://"
    $b = "stratum+ssl://"
    $c = "xmrig"
    $d = "cryptonight"
    $e = "randomx"
  condition:
    xfa_is_elf and ((any of ($a, $b) and any of ($c, $d, $e)) or ($c and any of ($d, $e)))
}

// ---------------------------------------------------------------------- rootkits
rule XFA_HIGH_Preload_Rootkit
{
  meta:
    description = "Library that hides files, processes or connections from other programs"
    attack = "T1574.006"
    fp = "Some sandboxing and tracing libraries replace a few of these functions"
  strings:
    $so = "ld.so.preload"
    $n1 = "/proc/net/tcp"
    $r1 = "readdir64"
    $r2 = "readdir"
    $d1 = "dlsym"
    $h1 = "/proc/self/fd/%d"
    $h2 = "/proc/%s/"
    $k1 = "azazel" nocase
    $k2 = "jynx" nocase
    $k3 = "beurk" nocase
    $k4 = "bdvl" nocase
    $k5 = "HIDE_THIS_SHELL"
  condition:
    xfa_is_elf and uint16(16) == 3 and filesize < 3MB and $d1 and
    (any of ($k*) or ($so and $n1 and any of ($r*) and any of ($h*)))
}

rule XFA_HIGH_Kernel_Rootkit
{
  meta:
    description = "Kernel module of a public Linux rootkit"
    attack = "T1014"
    fp = "Security research samples"
  strings:
    $m = "vermagic="
    $a = "diamorphine"
    $b = "reptile_"
    $c = "suterusu"
    $d = "adore-ng"
    $e = "kovid"
    $f = "hide_module"
    $g = "hide_proc"
    $h = "module_hidden"
    $i = "sys_call_table"
    $j = "getdents64"
    $k = "tcp4_seq_show"
  condition:
    xfa_is_elf and $m and (any of ($a, $b, $c, $d, $e) or (any of ($f, $g, $h) and any of ($i, $j, $k)) or ($i and $j and $k))
}

rule XFA_LOW_Packed_Program
{
  meta:
    description = "Program compressed with UPX"
    attack = "T1027.002"
    fp = "Some vendors pack their programs to save space"
  strings:
    $u = "UPX!"
  condition:
    xfa_is_elf and $u in (0..1024)
}
