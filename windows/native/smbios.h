#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace persona {

struct SmbiosFields {
    std::string biosVendor;
    std::string biosVersion;
    std::string biosReleaseDate;
    std::string manufacturer;
    std::string model;
    std::string serialNumber;
    uint8_t     smbiosUuid[16]{};
    std::string boardProduct;
    std::string boardSerial;
    std::string cpuVendor;
    std::string cpuModel;
};

namespace detail {

inline uint8_t AddString(std::vector<uint8_t>& strings, const std::string& s) {
    size_t actualLen = ::strnlen(s.data(), s.size());
    if (actualLen == 0) return 0;
    uint8_t count = 1;
    for (size_t i = 0; i < strings.size(); ++i) {
        if (strings[i] == 0) ++count;
    }
    strings.insert(strings.end(), s.begin(), s.begin() + static_cast<std::ptrdiff_t>(actualLen));
    strings.push_back(0);
    return count;
}

inline void AppendStructure(std::vector<uint8_t>& out,
                            const std::vector<uint8_t>& formatted,
                            const std::vector<uint8_t>& strings) {
    out.insert(out.end(), formatted.begin(), formatted.end());
    if (strings.empty()) {
        out.push_back(0);
        out.push_back(0);
    } else {
        out.insert(out.end(), strings.begin(), strings.end());
        out.push_back(0); // extra null terminates string-set
    }
}

inline void WriteU16(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xFF);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}

inline void WriteU32(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
    buf[off] = static_cast<uint8_t>(v & 0xFF);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}

inline bool ContainsICase(const std::string& hay, const char* needle) {
    size_t n = std::strlen(needle);
    if (n == 0) return true;
    for (size_t i = 0; i + n <= hay.size(); ++i) {
        size_t j = 0;
        while (j < n) {
            char a = hay[i + j];
            char b = needle[j];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) break;
            ++j;
        }
        if (j == n) return true;
    }
    return false;
}

} // namespace detail

/// Builds a spec-compliant RawSMBIOSData buffer (header + SMBIOS 3.0 structures Types 0,1,2,3,4,127).
inline std::vector<uint8_t> BuildRawSmbios(const SmbiosFields& f) {
    std::vector<uint8_t> tables;
    tables.reserve(1024);

    // ---- Type 0: BIOS Information (24 bytes) ----
    {
        std::vector<uint8_t> st(24, 0);
        std::vector<uint8_t> strs;
        st[0] = 0;                      // Type 0
        st[1] = 24;                     // Length
        detail::WriteU16(st, 2, 0x0000);// Handle
        st[4] = detail::AddString(strs, f.biosVendor.empty() ? "American Megatrends Inc." : f.biosVendor);
        st[5] = detail::AddString(strs, f.biosVersion.empty() ? "1.12.0" : f.biosVersion);
        detail::WriteU16(st, 6, 0xE000);// BIOS Starting Address Segment
        st[8] = detail::AddString(strs, f.biosReleaseDate.empty() ? "05/14/2024" : f.biosReleaseDate);
        st[9] = 0x0F;                   // BIOS ROM Size (1 MB)
        // BIOS Characteristics (PCI, ACPI, USB Legacy, BIOS Upgradeable, etc.)
        st[10] = 0x90;
        st[11] = 0x88;
        st[12] = 0x08;
        st[18] = 0x03;                  // Characteristics Extension 1 (ACPI, USB Legacy)
        st[19] = 0x0D;                  // Characteristics Extension 2 (Boot Spec, Targeted Content Distribution, UEFI)
        st[20] = 1;                     // System BIOS Major Release
        st[21] = 0;                     // System BIOS Minor Release
        st[22] = 0xFF;                  // EC Firmware Major
        st[23] = 0xFF;                  // EC Firmware Minor
        detail::AppendStructure(tables, st, strs);
    }

    // ---- Type 1: System Information (27 bytes) ----
    {
        std::vector<uint8_t> st(27, 0);
        std::vector<uint8_t> strs;
        st[0] = 1;                      // Type 1
        st[1] = 27;                     // Length
        detail::WriteU16(st, 2, 0x0001);// Handle
        st[4] = detail::AddString(strs, f.manufacturer);
        st[5] = detail::AddString(strs, f.model);
        st[6] = detail::AddString(strs, "1.0");
        st[7] = detail::AddString(strs, f.serialNumber);
        std::memcpy(&st[8], f.smbiosUuid, 16);
        st[24] = 0x06;                  // Wake-up Type: Power Switch
        st[25] = detail::AddString(strs, f.model);
        st[26] = detail::AddString(strs, "Laptop");
        detail::AppendStructure(tables, st, strs);
    }

    // ---- Type 2: Baseboard Information (15 bytes) ----
    {
        std::vector<uint8_t> st(15, 0);
        std::vector<uint8_t> strs;
        st[0] = 2;                      // Type 2
        st[1] = 15;                     // Length
        detail::WriteU16(st, 2, 0x0002);// Handle
        st[4] = detail::AddString(strs, f.manufacturer);
        st[5] = detail::AddString(strs, f.boardProduct.empty() ? f.model : f.boardProduct);
        st[6] = detail::AddString(strs, "A00");
        st[7] = detail::AddString(strs, f.boardSerial.empty() ? f.serialNumber : f.boardSerial);
        st[8] = 0;                      // Asset Tag
        st[9] = 0x09;                   // Hosting board + Replaceable
        st[10] = 0;                     // Location in Chassis
        detail::WriteU16(st, 11, 0x0003);// Chassis Handle
        st[13] = 0x0A;                  // Motherboard
        st[14] = 0;                     // Contained Object Handles
        detail::AppendStructure(tables, st, strs);
    }

    // ---- Type 3: System Enclosure / Chassis (21 bytes) ----
    {
        std::vector<uint8_t> st(21, 0);
        std::vector<uint8_t> strs;
        st[0] = 3;                      // Type 3
        st[1] = 21;                     // Length
        detail::WriteU16(st, 2, 0x0003);// Handle
        st[4] = detail::AddString(strs, f.manufacturer);
        st[5] = 0x0A;                   // Type 10 = Notebook
        st[6] = detail::AddString(strs, "1.0");
        st[7] = detail::AddString(strs, f.serialNumber);
        st[8] = 0;                      // Asset Tag
        st[9] = 0x03;                   // Boot-up State: Safe
        st[10] = 0x03;                  // Power Supply State: Safe
        st[11] = 0x03;                  // Thermal State: Safe
        st[12] = 0x03;                  // Security Status: None
        st[18] = 1;                     // Number of Power Cords
        detail::AppendStructure(tables, st, strs);
    }

    // ---- Type 4: Processor Information (48 bytes, SMBIOS 3.0) ----
    {
        const bool isAmd = detail::ContainsICase(f.cpuVendor, "amd") || detail::ContainsICase(f.cpuModel, "ryzen");
        std::vector<uint8_t> st(48, 0);
        std::vector<uint8_t> strs;
        st[0] = 4;                      // Type 4
        st[1] = 48;                     // SMBIOS 3.0 Length
        detail::WriteU16(st, 2, 0x0004);// Handle
        st[4] = detail::AddString(strs, isAmd ? "FP8" : "U3E1");
        st[5] = 0x03;                   // Central Processor
        st[6] = 0xFE;                   // Use Processor Family 2
        st[7] = detail::AddString(strs, f.cpuVendor.empty() ? (isAmd ? "AuthenticAMD" : "GenuineIntel") : f.cpuVendor);
        detail::WriteU32(st, 8, isAmd ? 0x00A70F52U : 0x000A06A4U);
        detail::WriteU32(st, 12, isAmd ? 0x178BFBFFU : 0xBFEBFBFFU);
        st[16] = detail::AddString(strs, f.cpuModel);
        st[17] = 0x8C;                  // 1.2V
        detail::WriteU16(st, 18, 100);  // External Clock (MHz)
        detail::WriteU16(st, 20, 4400); // Max Speed (MHz)
        detail::WriteU16(st, 22, 2600); // Current Speed (MHz)
        st[24] = 0x41;                  // Socket Populated | CPU Enabled
        st[25] = 0x01;                  // Upgrade: Other
        detail::WriteU16(st, 26, 0xFFFF); // L1 Cache Handle
        detail::WriteU16(st, 28, 0xFFFF); // L2 Cache Handle
        detail::WriteU16(st, 30, 0xFFFF); // L3 Cache Handle
        st[35] = 8;                     // Core Count
        st[36] = 8;                     // Core Enabled
        st[37] = 16;                    // Thread Count
        detail::WriteU16(st, 38, 0x00FC); // 64-bit, Multi-Core, Hardware Thread, Execute Protection
        detail::WriteU16(st, 40, isAmd ? 0x006BU : 0x00CDU); // AMD Zen / Intel Core family
        detail::WriteU16(st, 42, 8);    // Core Count 2 (SMBIOS 3.0)
        detail::WriteU16(st, 44, 8);    // Core Enabled 2 (SMBIOS 3.0)
        detail::WriteU16(st, 46, 16);   // Thread Count 2 (SMBIOS 3.0)
        detail::AppendStructure(tables, st, strs);
    }

    // ---- Type 127: End-of-Table (4 bytes) ----
    {
        std::vector<uint8_t> st(4, 0);
        std::vector<uint8_t> strs;
        st[0] = 127;
        st[1] = 4;
        detail::WriteU16(st, 2, 0x007F);
        detail::AppendStructure(tables, st, strs);
    }

    // Prepend RawSMBIOSData 8-byte header
    std::vector<uint8_t> raw(8 + tables.size(), 0);
    raw[0] = 0; // Used20CallingMethod
    raw[1] = 3; // SMBIOSMajorVersion
    raw[2] = 0; // SMBIOSMinorVersion
    raw[3] = 0; // DmiRevision
    detail::WriteU32(raw, 4, static_cast<uint32_t>(tables.size()));
    std::memcpy(raw.data() + 8, tables.data(), tables.size());
    return raw;
}

} // namespace persona
