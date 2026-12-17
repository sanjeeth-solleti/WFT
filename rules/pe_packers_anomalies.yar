/*
    WFT Enterprise DFIR Suite - PE Packers, .NET Obfuscators & Structural Anomalies
    File: rules/pe_packers_anomalies.yar
*/

import "pe"
import "math"

private rule _wft_pack_is_pe {
    condition:
        uint16(0) == 0x5A4D and
        filesize > 0x100 and
        pe.is_pe
}

private rule _wft_pack_is_ms_os {
    strings:
        $ms_corp = "Microsoft Corporation" wide
        $ms_os1 = { 4D 00 69 00 63 00 72 00 6F 00 73 00 6F 00 66 00 74 00 AE 00 20 00 57 00 69 00 6E 00 64 00 6F 00 77 00 73 00 AE 00 20 00 4F 00 70 00 65 00 72 00 61 00 74 00 69 00 6E 00 67 00 20 00 53 00 79 00 73 00 74 00 65 00 6D 00 }
        $ms_os2 = "Microsoft Windows Operating System" wide
    condition:
        $ms_corp and ($ms_os1 or $ms_os2)
}

rule PE_Packer_Known_Section_Or_Stub {
    meta:
        description = "Detects PE binaries packed with UPX, ASPack, Themida, VMProtect, MPRESS, Enigma, or Petite"
        author = "WFT Enterprise DFIR Suite"
        severity = "Medium"
        mitre_attack = "T1027.002"
        category = "Packer & Obfuscation"
    strings:
        $upx_magic = "UPX!" ascii
    condition:
        _wft_pack_is_pe and
        not _wft_pack_is_ms_os and
        (
            for any sec in pe.sections : (
                sec.name icontains "upx0" or
                sec.name icontains "upx1" or
                sec.name icontains "upx2" or
                sec.name icontains ".aspack" or
                sec.name icontains ".adata" or
                sec.name icontains "themida" or
                sec.name icontains ".vmp0" or
                sec.name icontains ".vmp1" or
                sec.name icontains ".mpress1" or
                sec.name icontains ".mpress2" or
                sec.name icontains ".enigma1" or
                sec.name icontains ".petite"
            ) or
            ($upx_magic and pe.number_of_imported_functions < 20)
        )
}

rule PE_DotNet_Obfuscator_Markers {
    meta:
        description = "Detects .NET executables obfuscated with ConfuserEx, .NET Reactor, SmartAssembly, Babel, or CryptoObfuscator"
        author = "WFT Enterprise DFIR Suite"
        severity = "Medium"
        mitre_attack = "T1027"
        category = "Packer & Obfuscation"
    strings:
        $clr1 = "_CorExeMain" ascii
        $clr2 = "_CorDllMain" ascii
        $obf1 = "ConfuserEx v" ascii wide
        $obf2 = "Confuser.Core" ascii wide
        $obf3 = "SmartAssembly.Attributes" ascii wide
        $obf4 = "BabelObfuscatorAttribute" ascii wide
        $obf5 = "CryptoObfuscator" ascii wide
        $obf6 = "DotfuscatorAttribute" ascii wide
        $obf7 = "NETReactor" ascii wide
        $obf8 = "Eazfuscator.NET" ascii wide
    condition:
        _wft_pack_is_pe and
        not _wft_pack_is_ms_os and
        ($clr1 or $clr2) and
        any of ($obf*)
}

rule PE_High_Entropy_Sparse_Imports_Packed {
    meta:
        description = "Detects unsigned high-entropy PE binary with sparse import table typical of custom packers or crypters"
        author = "WFT Enterprise DFIR Suite"
        severity = "Medium"
        mitre_attack = "T1027.002"
        category = "Packer & Obfuscation"
    condition:
        _wft_pack_is_pe and
        not _wft_pack_is_ms_os and
        filesize > 8192 and filesize < 25MB and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].size == 0 and
        pe.number_of_sections >= 2 and
        pe.number_of_imported_functions > 0 and
        pe.number_of_imported_functions < 10 and
        math.entropy(0, filesize) > 7.25 and
        for any sec in pe.sections : (
            (sec.characteristics & pe.SECTION_MEM_EXECUTE) != 0 and
            sec.raw_data_size >= 4096 and
            math.entropy(sec.raw_data_offset, sec.raw_data_size) > 7.0
        )
}

rule PE_Suspicious_RWX_High_Entropy_Section {
    meta:
        description = "Detects unsigned PE with simultaneous Read-Write-Execute (RWX) high-entropy section"
        author = "WFT Enterprise DFIR Suite"
        severity = "Medium"
        mitre_attack = "T1027.002"
        category = "Packer & Obfuscation"
    condition:
        _wft_pack_is_pe and
        not _wft_pack_is_ms_os and
        filesize > 4096 and filesize < 25MB and
        pe.data_directories[pe.IMAGE_DIRECTORY_ENTRY_SECURITY].size == 0 and
        for any sec in pe.sections : (
            (sec.characteristics & pe.SECTION_MEM_EXECUTE) != 0 and
            (sec.characteristics & pe.SECTION_MEM_WRITE) != 0 and
            sec.raw_data_size >= 4096 and
            math.entropy(sec.raw_data_offset, sec.raw_data_size) > 7.0
        )
}
