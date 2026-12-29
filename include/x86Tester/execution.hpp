#pragma once

#include <Zydis/Defines.h>
#include <Zydis/Register.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <sfl/small_vector.hpp>
#include <span>

namespace x86Tester::Execution
{
    struct Context;

    inline constexpr std::uint64_t kMemoryWindowAddress = 0x4000000ull + 128 + 1024;
    inline constexpr std::uint64_t kCodeAddress = 0x4000000ull + 1;

    enum class ExecutionStatus
    {
        Idle,
        Success,
        ExceptionIntDivideError,
        ExceptionIntOverflow,
        IllegalInstruction,
        ExceptionGeneralProtection,
    };

    Context* prepare(ZydisMachineMode mode, std::span<const std::uint8_t> code);

    std::uint64_t getBaseAddress(Context* ctx);

    std::uint64_t getCodeAddress(Context* ctx);

    bool setRegBytes(Context* ctx, ZydisRegister reg, std::span<const std::uint8_t> data);

    sfl::small_vector<std::uint8_t, 16> getRegBytes(Context* ctx, ZydisRegister reg);

    std::uint64_t getStackWindow(Context* ctx);

    bool fillStackWindow(Context* ctx);

    bool writeMemory(Context* ctx, std::uint64_t address, std::span<const std::uint8_t> data);

    sfl::small_vector<std::uint8_t, 16> readMemory(Context* ctx, std::uint64_t address, std::size_t size);

    bool execute(Context* ctx);

    void pinThread(Context* ctx, unsigned core);

    void cleanup(Context* ctx);

    bool reset(Context* ctx, ZydisMachineMode mode, std::span<const std::uint8_t> code);

    Context* acquireContext(ZydisMachineMode mode, std::span<const std::uint8_t> code);

    void releaseContext(Context* ctx, bool healthy);

    void restoreFpControlDefaults(Context* ctx);

    ExecutionStatus getExecutionStatus(Context* ctx);

    class ScopedContext
    {
        Context* ctx;
        bool healthy = true;

    public:
        ScopedContext(ZydisMachineMode mode, std::span<const std::uint8_t> code)
            : ctx(acquireContext(mode, code))
        {
        }

        ~ScopedContext()
        {
            releaseContext(ctx, healthy);
        }

        Context* get() const
        {
            return ctx;
        }

        operator bool() const
        {
            return ctx != nullptr;
        }

        bool execute()
        {
            const bool ok = x86Tester::Execution::execute(ctx);
            if (!ok)
                healthy = false;
            return ok;
        }

        void pinThread(unsigned core)
        {
            x86Tester::Execution::pinThread(ctx, core);
        }

        uint64_t getBaseAddress() const
        {
            return x86Tester::Execution::getBaseAddress(ctx);
        }

        uint64_t getCodeAddress() const
        {
            return x86Tester::Execution::getCodeAddress(ctx);
        }

        bool setRegBytes(ZydisRegister reg, std::span<const std::uint8_t> data)
        {
            return x86Tester::Execution::setRegBytes(ctx, reg, data);
        }

        template<typename T> bool setRegValue(ZydisRegister reg, T data)
        {
            return x86Tester::Execution::setRegBytes(
                ctx, reg, std::span(reinterpret_cast<const std::uint8_t*>(&data), sizeof(T)));
        }

        sfl::small_vector<std::uint8_t, 16> getRegBytes(ZydisRegister reg) const
        {
            return x86Tester::Execution::getRegBytes(ctx, reg);
        }

        std::uint64_t getStackWindow() const
        {
            return x86Tester::Execution::getStackWindow(ctx);
        }

        bool fillStackWindow()
        {
            return x86Tester::Execution::fillStackWindow(ctx);
        }

        void restoreFpControlDefaults()
        {
            x86Tester::Execution::restoreFpControlDefaults(ctx);
        }

        bool writeMemory(std::uint64_t address, std::span<const std::uint8_t> data)
        {
            return x86Tester::Execution::writeMemory(ctx, address, data);
        }

        sfl::small_vector<std::uint8_t, 16> readMemory(std::uint64_t address, std::size_t size) const
        {
            return x86Tester::Execution::readMemory(ctx, address, size);
        }

        template<typename T> T getRegValue(ZydisRegister reg) const
        {
            T val{};
            const auto data = x86Tester::Execution::getRegBytes(ctx, reg);
            std::memcpy(&val, data.data(), std::min(data.size(), sizeof(T)));
            return val;
        }

        ExecutionStatus getExecutionStatus() const
        {
            return x86Tester::Execution::getExecutionStatus(ctx);
        }
    };

} // namespace x86Tester::Execution