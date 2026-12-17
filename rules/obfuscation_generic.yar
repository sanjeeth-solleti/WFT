/*
    WFT Enterprise DFIR Suite - Generic Obfuscation & Encoded Script Detection
    File: rules/obfuscation_generic.yar
*/

private rule _wft_obf_is_script_like {
    condition:
        filesize > 16 and filesize < 5MB and
        uint16(0) != 0x5A4D and                                      // PE
        uint32(0) != 0x46666C45 and                                  // EVTX
        uint32(0) != 0x66676572 and                                  // Registry hive
        uint32(0) != 0x694C5153 and                                  // SQLite
        uint16(0) != 0x4B50 and                                      // ZIP
        uint32(0) != 0x46445025 and                                  // PDF
        uint32(0) != 0x464C457F and                                  // ELF
        uint16(0) != 0x8B1F                                          // GZIP
}

rule Obfuscation_PowerShell_Encoded_Command {
    meta:
        description = "Detects PowerShell -EncodedCommand / -enc invocation with Base64 payload"
        author = "WFT Enterprise DFIR Suite"
        severity = "High"
        mitre_attack = "T1059.001"
        category = "Obfuscation"
    strings:
        $ps = /\b(powershell|pwsh)(\.exe)?\b/ nocase ascii wide
        $enc = /\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+['"]?[A-Za-z0-9+\/=]{28,}/ nocase ascii wide
    condition:
        _wft_obf_is_script_like and $ps and $enc
}

rule Obfuscation_PowerShell_Compressed_Base64_Stager {
    meta:
        description = "Detects PowerShell Base64 + DeflateStream/GzipStream in-memory decompression stager"
        author = "WFT Enterprise DFIR Suite"
        severity = "High"
        mitre_attack = "T1027"
        category = "Obfuscation"
    strings:
        $b64 = "FromBase64String" nocase ascii wide
        $c1 = "DeflateStream" nocase ascii wide
        $c2 = "GzipStream" nocase ascii wide
        $c3 = "IO.Compression" nocase ascii wide
        $m1 = "MemoryStream" nocase ascii wide
        $m2 = "StreamReader" nocase ascii wide
        $exec1 = /\b(IEX|Invoke-Expression)\b/ nocase ascii wide
        $exec2 = "New-Object" nocase ascii wide
        $exec3 = "ReadToEnd" nocase ascii wide
    condition:
        _wft_obf_is_script_like and $b64 and any of ($c*) and ($m1 or $m2) and any of ($exec*)
}

rule Obfuscation_PowerShell_CharJoin_Or_Format_Abuse {
    meta:
        description = "Detects PowerShell character-code array joining, -bxor decoding, or format-string obfuscation"
        author = "WFT Enterprise DFIR Suite"
        severity = "High"
        mitre_attack = "T1027"
        category = "Obfuscation"
    strings:
        $char_arr = /\[char\[\]\]\s*@?\(\s*[0-9,\s]{12,}/ nocase ascii wide
        $char_cast = /(\[char\]\s*(0x[0-9a-fA-F]{1,4}|\d{2,3})\s*[\+,]\s*){5,}/ nocase ascii wide
        $int_foreach = /\(\s*(\d{2,3}\s*,\s*){8,}\d{2,3}\s*\)\s*\|\s*(ForEach-Object|%|foreach)[^\r\n]{0,40}\[char\]/ nocase ascii wide
        $bxor = /-bxor\s+(0x[0-9a-fA-F]{1,2}|\d{1,3})\b/ nocase ascii wide
        $fmt_op = /['"](\{\d+\}){3,}['"]\s*-f\s*/ nocase ascii wide
        $join = "-join" nocase ascii wide
        $exec = /\b(IEX|Invoke-Expression|New-Object|DownloadString|WScript\.Shell|VirtualAlloc|Assembly::Load)\b/ nocase ascii wide
    condition:
        _wft_obf_is_script_like and (
            ($char_arr and ($join or $exec)) or
            $char_cast or
            $int_foreach or
            ($bxor and ($join or $exec or $char_arr)) or
            ($fmt_op and ($exec or #fmt_op >= 2))
        )
}

rule Obfuscation_JS_VBS_Eval_Encoded_Loader {
    meta:
        description = "Detects obfuscated JavaScript/VBScript loaders using eval/Execute with fromCharCode, unescape, or Chr concatenation"
        author = "WFT Enterprise DFIR Suite"
        severity = "High"
        mitre_attack = "T1027"
        category = "Obfuscation"
    strings:
        $eval_js = /\b(eval|Function)\s*\(/ nocase ascii wide
        $eval_vbs = /\b(Execute|ExecuteGlobal|Eval)\s*[\(\s]/ nocase ascii wide
        $fcc = /String\.fromCharCode\s*\(\s*([0-9a-fA-FxX]+,\s*){10,}/ nocase ascii wide
        $unesc_u = /unescape\s*\(\s*['"](%u[0-9a-fA-F]{4}|%[0-9a-fA-F]{2}){6,}/ nocase ascii wide
        $unesc = /\bunescape\s*\(/ nocase ascii wide
        $chr_chain = /(ChrW?\s*\(\s*\d{2,3}\s*\)\s*&\s*){6,}/ nocase ascii wide
        $wsh1 = "WScript.Shell" nocase ascii wide
        $wsh2 = "ActiveXObject" nocase ascii wide
        $wsh3 = "Scripting.FileSystemObject" nocase ascii wide
        $wsh4 = "MSXML2.XMLHTTP" nocase ascii wide
        $wsh5 = "ADODB.Stream" nocase ascii wide
    condition:
        _wft_obf_is_script_like and (
            ($eval_js and ($fcc or $unesc_u or ($unesc and any of ($wsh*)))) or
            ($fcc and any of ($wsh*)) or
            ($eval_vbs and $chr_chain) or
            ($chr_chain and any of ($wsh*))
        )
}

rule Obfuscation_Batch_Substring_DOSfuscation {
    meta:
        description = "Detects Batch script environment-variable substring slicing (%var:~N,M%) and caret DOSfuscation"
        author = "WFT Enterprise DFIR Suite"
        severity = "High"
        mitre_attack = "T1027"
        category = "Obfuscation"
    strings:
        $set_var = /(^|\r|\n)[ \t]*@?set[ \t]+"?[A-Za-z0-9_]+=/ nocase ascii wide
        $substr = /%[A-Za-z0-9_]+:~-?\d+(,-?\d+)?%/ ascii wide
        $caret_ps = /p\^o\^w\^e\^r\^s\^h\^e\^l\^l|p\^ower\^shell|po\^we\^rs\^he\^ll/ nocase ascii wide
        $caret_cmd = /c\^m\^d|m\^s\^h\^t\^a|c\^e\^r\^t\^u\^t\^i\^l|r\^u\^n\^d\^l\^l/ nocase ascii wide
    condition:
        _wft_obf_is_script_like and (
            ($set_var and #substr >= 4) or
            #substr >= 8 or
            $caret_ps or
            $caret_cmd
        )
}

rule Obfuscation_Microsoft_Script_Encoder_VBE_JSE {
    meta:
        description = "Detects Microsoft Script Encoder (#@~^...^#~@) obfuscated VBScript/JScript payloads"
        author = "WFT Enterprise DFIR Suite"
        severity = "Medium"
        mitre_attack = "T1027"
        category = "Obfuscation"
    strings:
        $hdr = "#@~^" ascii wide
        $trl = "^#~@" ascii wide
    condition:
        _wft_obf_is_script_like and $hdr and $trl
}

rule Obfuscation_Script_Download_And_Execute_Cradle {
    meta:
        description = "Detects decoded or obfuscated script download-and-execute cradles (PowerShell/WSH/MSHTA/Certutil)"
        author = "WFT Enterprise DFIR Suite"
        severity = "High"
        mitre_attack = "T1105"
        category = "Execution"
    strings:
        $url = /https?:\/\/[^\s'"<>]{6,}/ nocase ascii wide
        $dl1 = "DownloadString" nocase ascii wide
        $dl2 = "DownloadData" nocase ascii wide
        $dl3 = "DownloadFile" nocase ascii wide
        $dl4 = "MSXML2.XMLHTTP" nocase ascii wide
        $dl5 = "WinHttp.WinHttpRequest" nocase ascii wide
        $dl6 = "Invoke-WebRequest" nocase ascii wide
        $ex1 = /\b(IEX|Invoke-Expression)\b/ nocase ascii wide
        $ex2 = "WScript.Shell" nocase ascii wide
        $ex3 = "ActiveXObject" nocase ascii wide
        $ex4 = "Assembly::Load" nocase ascii wide
        $ex5 = "ShellExecute" nocase ascii wide
        $ex6 = "VirtualAlloc" nocase ascii wide
    condition:
        _wft_obf_is_script_like and $url and any of ($dl*) and any of ($ex*)
}
