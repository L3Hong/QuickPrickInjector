#include "core/pe_inspector.hpp"
#include "core/error_utils.hpp"

#include <Windows.h>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstring>
#include <format>
#include <fstream>
#include <optional>
#include <span>
#include <vector>

namespace qpi {

namespace {

template <typename T>
[[nodiscard]] bool read_struct(std::span<const std::byte> data, size_t offset, T& out) noexcept {
    if (offset > data.size() || sizeof(T) > data.size() - offset) {
        return false;
    }
    std::memcpy(&out, data.data() + offset, sizeof(T));
    return true;
}

[[nodiscard]] std::optional<std::string> read_cstring(std::span<const std::byte> data, size_t offset, size_t maxLen = 512) {
    if (offset >= data.size()) return std::nullopt;
    const size_t limit = (std::min)(data.size() - offset, maxLen);
    const char* ptr = reinterpret_cast<const char*>(data.data() + offset);
    size_t len = 0;
    while (len < limit && ptr[len] != '\0') {
        ++len;
    }
    if (len == limit && (offset + len) < data.size() && ptr[len] != '\0') {
        return std::nullopt;
    }
    return std::string(ptr, len);
}

[[nodiscard]] std::optional<size_t> rva_to_offset(
    uint32_t rva,
    std::span<const IMAGE_SECTION_HEADER> sections,
    uint32_t sizeOfHeaders) noexcept {
    if (rva < sizeOfHeaders) {
        return static_cast<size_t>(rva);
    }
    for (const auto& sec : sections) {
        const uint32_t va = sec.VirtualAddress;
        const uint32_t span = (std::max)(sec.Misc.VirtualSize, sec.SizeOfRawData);
        if (rva >= va && rva < va + span) {
            const uint32_t delta = rva - va;
            if (delta < sec.SizeOfRawData) {
                return static_cast<size_t>(sec.PointerToRawData) + delta;
            }
            return std::nullopt;
        }
    }
    return std::nullopt;
}

[[nodiscard]] double compute_entropy(std::span<const std::byte> slice) noexcept {
    if (slice.empty()) return 0.0;
    std::array<uint64_t, 256> counts{};
    for (std::byte b : slice) {
        counts[static_cast<uint8_t>(b)]++;
    }
    const double total = static_cast<double>(slice.size());
    double entropy = 0.0;
    for (uint64_t c : counts) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) / total;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

[[nodiscard]] Arch machine_to_arch(uint16_t machine) noexcept {
    switch (machine) {
    case IMAGE_FILE_MACHINE_I386:    return Arch::X86;
    case IMAGE_FILE_MACHINE_AMD64:   return Arch::X64;
    case IMAGE_FILE_MACHINE_ARM64:   return Arch::Arm64;
    case 0xA641:                     return Arch::Arm64EC;
    default:                         return Arch::Unknown;
    }
}

void parse_imports(
    std::span<const std::byte> data,
    const IMAGE_DATA_DIRECTORY& dir,
    bool isPe32Plus,
    std::span<const IMAGE_SECTION_HEADER> sections,
    uint32_t sizeOfHeaders,
    std::vector<PeImportModule>& outImports) {
    if (dir.VirtualAddress == 0 || dir.Size == 0) return;
    auto descOffOpt = rva_to_offset(dir.VirtualAddress, sections, sizeOfHeaders);
    if (!descOffOpt) return;

    size_t descOff = *descOffOpt;
    constexpr size_t kMaxModules = 512;
    for (size_t i = 0; i < kMaxModules; ++i) {
        IMAGE_IMPORT_DESCRIPTOR desc{};
        if (!read_struct(data, descOff + i * sizeof(IMAGE_IMPORT_DESCRIPTOR), desc)) break;
        if (desc.Name == 0 && desc.FirstThunk == 0 && desc.OriginalFirstThunk == 0) break;

        PeImportModule mod;
        if (auto nameOff = rva_to_offset(desc.Name, sections, sizeOfHeaders)) {
            if (auto name = read_cstring(data, *nameOff)) {
                mod.moduleName = std::move(*name);
            }
        }
        if (mod.moduleName.empty()) continue;

        const uint32_t thunkRva = desc.OriginalFirstThunk != 0 ? desc.OriginalFirstThunk : desc.FirstThunk;
        if (auto thunkOffOpt = rva_to_offset(thunkRva, sections, sizeOfHeaders)) {
            const size_t thunkOff = *thunkOffOpt;
            constexpr size_t kMaxFuncs = 4096;
            for (size_t j = 0; j < kMaxFuncs; ++j) {
                PeImportEntry entry;
                uint32_t nameRva = 0;
                if (isPe32Plus) {
                    uint64_t val = 0;
                    if (!read_struct(data, thunkOff + j * sizeof(uint64_t), val) || val == 0) break;
                    if (val & IMAGE_ORDINAL_FLAG64) {
                        entry.byOrdinal = true;
                        entry.ordinal = static_cast<uint16_t>(val & 0xFFFF);
                    } else {
                        nameRva = static_cast<uint32_t>(val);
                    }
                } else {
                    uint32_t val = 0;
                    if (!read_struct(data, thunkOff + j * sizeof(uint32_t), val) || val == 0) break;
                    if (val & IMAGE_ORDINAL_FLAG32) {
                        entry.byOrdinal = true;
                        entry.ordinal = static_cast<uint16_t>(val & 0xFFFF);
                    } else {
                        nameRva = val;
                    }
                }

                if (!entry.byOrdinal && nameRva != 0) {
                    if (auto ibnOff = rva_to_offset(nameRva, sections, sizeOfHeaders)) {
                        // Skip 2-byte Hint field before ASCII function name.
                        if (auto fn = read_cstring(data, *ibnOff + 2)) {
                            entry.name = std::move(*fn);
                        }
                    }
                }
                if (entry.byOrdinal || !entry.name.empty()) {
                    mod.functions.push_back(std::move(entry));
                }
            }
        }
        outImports.push_back(std::move(mod));
    }
}

void parse_exports(
    std::span<const std::byte> data,
    const IMAGE_DATA_DIRECTORY& dir,
    std::span<const IMAGE_SECTION_HEADER> sections,
    uint32_t sizeOfHeaders,
    std::vector<PeExportInfo>& outExports) {
    if (dir.VirtualAddress == 0 || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return;
    auto expOffOpt = rva_to_offset(dir.VirtualAddress, sections, sizeOfHeaders);
    if (!expOffOpt) return;

    IMAGE_EXPORT_DIRECTORY exp{};
    if (!read_struct(data, *expOffOpt, exp)) return;

    const auto funcsOffOpt = rva_to_offset(exp.AddressOfFunctions, sections, sizeOfHeaders);
    const auto namesOffOpt = rva_to_offset(exp.AddressOfNames, sections, sizeOfHeaders);
    const auto ordsOffOpt = rva_to_offset(exp.AddressOfNameOrdinals, sections, sizeOfHeaders);
    if (!funcsOffOpt) return;

    const uint32_t expStart = dir.VirtualAddress;
    const uint32_t expEnd = dir.VirtualAddress + dir.Size;

    // Map named exports first.
    const uint32_t numNames = (std::min)(static_cast<uint32_t>(exp.NumberOfNames), 16384u);
    std::vector<bool> seen((std::min)(static_cast<uint32_t>(exp.NumberOfFunctions), 16384u), false);
    if (namesOffOpt && ordsOffOpt) {
        for (uint32_t i = 0; i < numNames; ++i) {
            uint32_t nameRva = 0;
            uint16_t ordIdx = 0;
            if (!read_struct(data, *namesOffOpt + i * sizeof(uint32_t), nameRva)) break;
            if (!read_struct(data, *ordsOffOpt + i * sizeof(uint16_t), ordIdx)) break;
            if (ordIdx >= seen.size()) continue;

            uint32_t funcRva = 0;
            if (!read_struct(data, *funcsOffOpt + ordIdx * sizeof(uint32_t), funcRva)) continue;
            seen[ordIdx] = true;

            PeExportInfo info;
            info.ordinal = static_cast<uint16_t>(exp.Base + ordIdx);
            info.rva = funcRva;
            if (auto nOff = rva_to_offset(nameRva, sections, sizeOfHeaders)) {
                if (auto n = read_cstring(data, *nOff)) {
                    info.name = std::move(*n);
                }
            }
            if (funcRva >= expStart && funcRva < expEnd) {
                info.forwarded = true;
                if (auto fOff = rva_to_offset(funcRva, sections, sizeOfHeaders)) {
                    if (auto fwd = read_cstring(data, *fOff)) {
                        info.forwarderName = std::move(*fwd);
                    }
                }
            }
            outExports.push_back(std::move(info));
        }
    }

    // Add unnamed ordinal exports if present.
    for (uint32_t idx = 0; idx < seen.size(); ++idx) {
        if (seen[idx]) continue;
        uint32_t funcRva = 0;
        if (!read_struct(data, *funcsOffOpt + idx * sizeof(uint32_t), funcRva) || funcRva == 0) continue;
        PeExportInfo info;
        info.ordinal = static_cast<uint16_t>(exp.Base + idx);
        info.rva = funcRva;
        info.name = std::format("#{}", info.ordinal);
        if (funcRva >= expStart && funcRva < expEnd) {
            info.forwarded = true;
            if (auto fOff = rva_to_offset(funcRva, sections, sizeOfHeaders)) {
                if (auto fwd = read_cstring(data, *fOff)) {
                    info.forwarderName = std::move(*fwd);
                }
            }
        }
        outExports.push_back(std::move(info));
    }
}

} // namespace

std::string_view pe_subsystem_to_string(uint16_t subsystem) noexcept {
    switch (subsystem) {
    case IMAGE_SUBSYSTEM_NATIVE:                  return "Native";
    case IMAGE_SUBSYSTEM_WINDOWS_GUI:             return "Windows GUI";
    case IMAGE_SUBSYSTEM_WINDOWS_CUI:             return "Windows Console";
    case IMAGE_SUBSYSTEM_POSIX_CUI:               return "POSIX Console";
    case IMAGE_SUBSYSTEM_WINDOWS_CE_GUI:          return "Windows CE";
    case IMAGE_SUBSYSTEM_EFI_APPLICATION:         return "EFI Application";
    case IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: return "EFI Boot Driver";
    case IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER:      return "EFI Runtime Driver";
    default:                                      return "Unknown";
    }
}

PeInfo inspect_pe_file(const std::filesystem::path& path) {
    PeInfo info;
    info.filePath = path;

    std::error_code ec;
    if (path.empty() || !std::filesystem::exists(path, ec) || ec) {
        info.errorMessage = "File does not exist.";
        return info;
    }
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        info.fileExists = true;
        info.errorMessage = "Path is not a regular file.";
        return info;
    }
    info.fileExists = true;
    info.fileSize = std::filesystem::file_size(path, ec);
    if (ec || info.fileSize < sizeof(IMAGE_DOS_HEADER)) {
        info.errorMessage = "File is too small to be a valid PE image.";
        return info;
    }

    // Cap reading at 256 MB to guard against accidentally dropping huge non-PE files.
    constexpr uint64_t kMaxReadSize = 256ull * 1024 * 1024;
    if (info.fileSize > kMaxReadSize) {
        info.errorMessage = std::format("File exceeds PE inspection limit ({}).", format_bytes(kMaxReadSize));
        return info;
    }

    std::ifstream file(path, std::ios::binary);
    if (!file) {
        info.errorMessage = "Failed to open file for reading (permission denied or locked).";
        return info;
    }

    std::vector<std::byte> buffer(static_cast<size_t>(info.fileSize));
    if (!file.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()))) {
        info.errorMessage = "Failed to read file bytes.";
        return info;
    }
    std::span<const std::byte> data(buffer);

    IMAGE_DOS_HEADER dos{};
    if (!read_struct(data, 0, dos) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        info.errorMessage = "Missing DOS 'MZ' signature.";
        return info;
    }
    if (dos.e_lfanew <= 0 || static_cast<size_t>(dos.e_lfanew) >= data.size()) {
        info.errorMessage = "Invalid PE header offset (e_lfanew out of bounds).";
        return info;
    }

    const size_t ntOff = static_cast<size_t>(dos.e_lfanew);
    uint32_t peSig = 0;
    if (!read_struct(data, ntOff, peSig) || peSig != IMAGE_NT_SIGNATURE) {
        info.errorMessage = "Missing NT 'PE\\0\\0' signature.";
        return info;
    }

    IMAGE_FILE_HEADER fileHdr{};
    if (!read_struct(data, ntOff + sizeof(uint32_t), fileHdr)) {
        info.errorMessage = "Truncated IMAGE_FILE_HEADER.";
        return info;
    }

    info.machine = fileHdr.Machine;
    info.arch = machine_to_arch(fileHdr.Machine);
    info.isDll = (fileHdr.Characteristics & IMAGE_FILE_DLL) != 0;
    info.timeDateStamp = fileHdr.TimeDateStamp;

    const size_t optOff = ntOff + sizeof(uint32_t) + sizeof(IMAGE_FILE_HEADER);
    uint16_t optMagic = 0;
    if (!read_struct(data, optOff, optMagic)) {
        info.errorMessage = "Truncated Optional Header magic.";
        return info;
    }

    uint32_t sizeOfHeaders = 0;
    std::array<IMAGE_DATA_DIRECTORY, IMAGE_NUMBEROF_DIRECTORY_ENTRIES> dataDirs{};
    uint16_t dllChars = 0;

    if (optMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        if (!read_struct(data, optOff, opt)) {
            info.errorMessage = "Truncated PE32+ Optional Header.";
            return info;
        }
        info.isPe32Plus = true;
        info.entryPointRva = opt.AddressOfEntryPoint;
        info.imageBase = opt.ImageBase;
        info.sizeOfImage = opt.SizeOfImage;
        info.subsystem = opt.Subsystem;
        dllChars = opt.DllCharacteristics;
        sizeOfHeaders = opt.SizeOfHeaders;
        const uint32_t count = (std::min)(static_cast<uint32_t>(opt.NumberOfRvaAndSizes), static_cast<uint32_t>(IMAGE_NUMBEROF_DIRECTORY_ENTRIES));
        for (uint32_t i = 0; i < count; ++i) {
            dataDirs[i] = opt.DataDirectory[i];
        }
    } else if (optMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32 opt{};
        if (!read_struct(data, optOff, opt)) {
            info.errorMessage = "Truncated PE32 Optional Header.";
            return info;
        }
        info.isPe32Plus = false;
        info.entryPointRva = opt.AddressOfEntryPoint;
        info.imageBase = opt.ImageBase;
        info.sizeOfImage = opt.SizeOfImage;
        info.subsystem = opt.Subsystem;
        dllChars = opt.DllCharacteristics;
        sizeOfHeaders = opt.SizeOfHeaders;
        const uint32_t count = (std::min)(static_cast<uint32_t>(opt.NumberOfRvaAndSizes), static_cast<uint32_t>(IMAGE_NUMBEROF_DIRECTORY_ENTRIES));
        for (uint32_t i = 0; i < count; ++i) {
            dataDirs[i] = opt.DataDirectory[i];
        }
    } else {
        info.errorMessage = std::format("Unsupported Optional Header magic: 0x{:04X}.", optMagic);
        return info;
    }

    // Validate consistency between Machine and PE32/PE32+ header.
    if (info.arch == Arch::X64 && !info.isPe32Plus) {
        info.errorMessage = "Inconsistent PE: AMD64 machine with PE32 optional header.";
        return info;
    }
    if (info.arch == Arch::X86 && info.isPe32Plus) {
        info.errorMessage = "Inconsistent PE: I386 machine with PE32+ optional header.";
        return info;
    }

    info.aslrEnabled = (dllChars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) != 0;
    info.depEnabled = (dllChars & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) != 0;
    info.cfgEnabled = (dllChars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0;

    info.hasRelocations = dataDirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress != 0 &&
                          dataDirs[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size > 0;
    info.hasTlsCallbacks = dataDirs[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress != 0 &&
                           dataDirs[IMAGE_DIRECTORY_ENTRY_TLS].Size > 0;
    info.isDotNetAssembly = dataDirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0 &&
                            dataDirs[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].Size > 0;
    info.hasAuthenticodeSignature = dataDirs[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress != 0 &&
                                    dataDirs[IMAGE_DIRECTORY_ENTRY_SECURITY].Size > 0;

    const size_t secOff = optOff + fileHdr.SizeOfOptionalHeader;
    const uint16_t numSections = (std::min)(fileHdr.NumberOfSections, static_cast<uint16_t>(128));
    std::vector<IMAGE_SECTION_HEADER> rawSections;
    rawSections.reserve(numSections);

    for (uint16_t i = 0; i < numSections; ++i) {
        IMAGE_SECTION_HEADER sh{};
        if (!read_struct(data, secOff + i * sizeof(IMAGE_SECTION_HEADER), sh)) break;
        rawSections.push_back(sh);

        PeSectionInfo si;
        const size_t nameLen = strnlen(reinterpret_cast<const char*>(sh.Name), IMAGE_SIZEOF_SHORT_NAME);
        si.name.assign(reinterpret_cast<const char*>(sh.Name), nameLen);
        si.virtualAddress = sh.VirtualAddress;
        si.virtualSize = sh.Misc.VirtualSize;
        si.rawDataOffset = sh.PointerToRawData;
        si.rawDataSize = sh.SizeOfRawData;
        si.characteristics = sh.Characteristics;
        if (sh.PointerToRawData < data.size() && sh.SizeOfRawData > 0) {
            const size_t avail = (std::min)(static_cast<size_t>(sh.SizeOfRawData), static_cast<size_t>(data.size() - sh.PointerToRawData));
            si.entropy = compute_entropy(data.subspan(sh.PointerToRawData, avail));
        }
        info.sections.push_back(std::move(si));
    }

    parse_imports(data, dataDirs[IMAGE_DIRECTORY_ENTRY_IMPORT], info.isPe32Plus,
                  rawSections, sizeOfHeaders, info.imports);
    parse_exports(data, dataDirs[IMAGE_DIRECTORY_ENTRY_EXPORT],
                  rawSections, sizeOfHeaders, info.exports);

    info.valid = true;
    return info;
}

} // namespace qpi
