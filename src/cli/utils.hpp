#pragma once

#include <chrono>
#include <cstdio>
#ifdef _WIN32
#    include <intrin.h>
#else
#    include <immintrin.h>
#endif
#include <Zydis/Zydis.h>
#include <filesystem>
#include <fmt/format.h>
#include <fstream>
#include <iostream>
#include <optional>
#include <sfl/small_vector.hpp>
#include <span>
#include <string_view>
#include <vector>

namespace x86Tester::Utils
{

    template<typename T> inline void measure(const char* name, T&& fn)
    {
        auto start = std::chrono::high_resolution_clock::now();
        {
            _mm_pause();
            fn();
            _mm_pause();
        }
        auto end = std::chrono::high_resolution_clock::now();
        auto dur = std::chrono::duration_cast<std::chrono::duration<double, std::milli>>(end - start);
        std::cout << "Execution (" << name << ") took : " << dur.count() << " ms."
                  << "\n";
    }

    std::string hexEncode(std::span<const uint8_t> bytes)
    {
        std::string out;
        out.reserve(bytes.size() * 2);

        constexpr const char* hexChars = "0123456789ABCDEF";
        for (const auto byte : bytes)
        {
            out.push_back(hexChars[byte >> 4]);
            out.push_back(hexChars[byte & 0xF]);
        }

        return out;
    }

    static void hexDecode(std::string_view hex, std::vector<std::uint8_t>& out)
    {
        const auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9')
                return c - '0';
            if (c >= 'A' && c <= 'F')
                return c - 'A' + 10;
            if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
            return -1;
        };

        for (std::size_t i = 0; i + 1 < hex.size(); i += 2)
        {
            const int hi = nibble(hex[i]);
            const int lo = nibble(hex[i + 1]);
            if (hi < 0 || lo < 0)
                break;
            out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
        }
    }

    static std::vector<std::uint8_t> hexDecode(std::string_view hex)
    {
        std::vector<std::uint8_t> out;
        out.reserve(hex.size() / 2);
        hexDecode(hex, out);
        return out;
    }

    static std::uint64_t parseIntDec(std::string_view text)
    {
        std::uint64_t value = 0;
        for (const char c : text)
        {
            if (c < '0' || c > '9')
                break;
            value = value * 10 + static_cast<std::uint64_t>(c - '0');
        }
        return value;
    }

    static std::uint64_t parseIntHex(std::string_view text)
    {
        std::uint64_t value = 0;
        for (const char c : text)
        {
            std::uint64_t digit = 0;
            if (c >= '0' && c <= '9')
                digit = static_cast<std::uint64_t>(c - '0');
            else if (c >= 'A' && c <= 'F')
                digit = static_cast<std::uint64_t>(c - 'A' + 10);
            else if (c >= 'a' && c <= 'f')
                digit = static_cast<std::uint64_t>(c - 'a' + 10);
            else
                break;
            value = (value << 4) | digit;
        }
        return value;
    }

    static bool iequals(std::string_view a, std::string_view b)
    {
        if (a.size() != b.size())
            return false;
        for (std::size_t i = 0; i < a.size(); ++i)
        {
            if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
                return false;
        }
        return true;
    }

    static std::optional<ZydisMnemonic> resolveMnemonic(std::string_view name)
    {
        for (int m = ZYDIS_MNEMONIC_INVALID + 1; m <= ZYDIS_MNEMONIC_MAX_VALUE; ++m)
        {
            if (iequals(name, ZydisMnemonicGetString(static_cast<ZydisMnemonic>(m))))
                return static_cast<ZydisMnemonic>(m);
        }
        return std::nullopt;
    }

    static std::optional<ZydisRegister> resolveRegister(std::string_view name)
    {
        for (int r = ZYDIS_REGISTER_NONE + 1; r <= ZYDIS_REGISTER_MAX_VALUE; ++r)
        {
            if (iequals(name, ZydisRegisterGetString(static_cast<ZydisRegister>(r))))
                return static_cast<ZydisRegister>(r);
        }
        return std::nullopt;
    }

    static std::optional<ZydisISAExt> resolveIsaExt(std::string_view name)
    {
        for (int i = 0; i <= ZYDIS_ISA_EXT_MAX_VALUE; ++i)
        {
            if (iequals(name, ZydisISAExtGetString(static_cast<ZydisISAExt>(i))))
                return static_cast<ZydisISAExt>(i);
        }
        return std::nullopt;
    }

    static std::optional<ZydisInstructionCategory> resolveCategory(std::string_view name)
    {
        for (int i = 0; i <= ZYDIS_CATEGORY_MAX_VALUE; ++i)
        {
            if (iequals(name, ZydisCategoryGetString(static_cast<ZydisInstructionCategory>(i))))
                return static_cast<ZydisInstructionCategory>(i);
        }
        return std::nullopt;
    }

    template<size_t N> sfl::small_vector<std::string_view, N> split(std::string_view s, char delim)
    {
        if (s.empty())
            return {};

        sfl::small_vector<std::string_view, N> out;
        std::size_t start = 0;
        while (true)
        {
            const auto pos = s.find(delim, start);
            if (pos == std::string_view::npos)
            {
                out.push_back(s.substr(start));
                break;
            }
            out.push_back(s.substr(start, pos - start));
            start = pos + 1;
        }

        return out;
    };

} // namespace x86Tester::Utils
