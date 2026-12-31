#pragma once

#include <Windows.h>
#include <utility>
#include <cstdint>

namespace qpi {

// Move-only RAII wrapper for Win32 HANDLE (treats both nullptr and INVALID_HANDLE_VALUE as invalid).
class UniqueHandle {
public:
    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE h) noexcept : handle_(h) {}

    ~UniqueHandle() noexcept { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }
    explicit operator bool() const noexcept { return valid(); }

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }

    HANDLE release() noexcept { return std::exchange(handle_, nullptr); }

    void reset(HANDLE newHandle = nullptr) noexcept {
        if (valid()) {
            ::CloseHandle(handle_);
        }
        handle_ = newHandle;
    }

private:
    HANDLE handle_ = nullptr;
};

// Move-only RAII wrapper for remote process memory allocated via VirtualAllocEx.
class UniqueRemoteMemory {
public:
    UniqueRemoteMemory() noexcept = default;
    UniqueRemoteMemory(HANDLE process, void* addr, SIZE_T size = 0) noexcept
        : process_(process), address_(addr), size_(size) {}

    ~UniqueRemoteMemory() noexcept { reset(); }

    UniqueRemoteMemory(const UniqueRemoteMemory&) = delete;
    UniqueRemoteMemory& operator=(const UniqueRemoteMemory&) = delete;

    UniqueRemoteMemory(UniqueRemoteMemory&& other) noexcept
        : process_(std::exchange(other.process_, nullptr)),
          address_(std::exchange(other.address_, nullptr)),
          size_(std::exchange(other.size_, 0)) {}

    UniqueRemoteMemory& operator=(UniqueRemoteMemory&& other) noexcept {
        if (this != &other) {
            reset();
            process_ = std::exchange(other.process_, nullptr);
            address_ = std::exchange(other.address_, nullptr);
            size_ = std::exchange(other.size_, 0);
        }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept { return process_ != nullptr && address_ != nullptr; }
    explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] void* get() const noexcept { return address_; }
    [[nodiscard]] SIZE_T size() const noexcept { return size_; }

    void* release() noexcept {
        process_ = nullptr;
        size_ = 0;
        return std::exchange(address_, nullptr);
    }

    void reset() noexcept {
        if (valid()) {
            ::VirtualFreeEx(process_, address_, 0, MEM_RELEASE);
        }
        process_ = nullptr;
        address_ = nullptr;
        size_ = 0;
    }

private:
    HANDLE process_ = nullptr;
    void* address_ = nullptr;
    SIZE_T size_ = 0;
};

// Move-only RAII wrapper for HMODULE loaded via LoadLibrary / LoadLibraryEx.
class UniqueLibrary {
public:
    UniqueLibrary() noexcept = default;
    explicit UniqueLibrary(HMODULE mod) noexcept : module_(mod) {}

    ~UniqueLibrary() noexcept { reset(); }

    UniqueLibrary(const UniqueLibrary&) = delete;
    UniqueLibrary& operator=(const UniqueLibrary&) = delete;

    UniqueLibrary(UniqueLibrary&& other) noexcept : module_(std::exchange(other.module_, nullptr)) {}
    UniqueLibrary& operator=(UniqueLibrary&& other) noexcept {
        if (this != &other) {
            reset();
            module_ = std::exchange(other.module_, nullptr);
        }
        return *this;
    }

    [[nodiscard]] bool valid() const noexcept { return module_ != nullptr; }
    explicit operator bool() const noexcept { return valid(); }
    [[nodiscard]] HMODULE get() const noexcept { return module_; }
    HMODULE release() noexcept { return std::exchange(module_, nullptr); }

    void reset(HMODULE newMod = nullptr) noexcept {
        if (module_ != nullptr) {
            ::FreeLibrary(module_);
        }
        module_ = newMod;
    }

private:
    HMODULE module_ = nullptr;
};

} // namespace qpi
