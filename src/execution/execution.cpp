#include "x86Tester/execution.hpp"

namespace x86Tester::Execution
{
    namespace
    {
        struct ThreadContext
        {
            Context* ctx = nullptr;
            sfl::small_vector<std::uint8_t, 16> mxcsr;
            sfl::small_vector<std::uint8_t, 16> fpuControl;

            ~ThreadContext()
            {
                if (ctx != nullptr)
                    cleanup(ctx);
            }
        };

        thread_local ThreadContext t_context;
    }

    Context* acquireContext(ZydisMachineMode mode, std::span<const std::uint8_t> code)
    {
        if (t_context.ctx != nullptr)
        {
            if (reset(t_context.ctx, mode, code))
            {
                restoreFpControlDefaults(t_context.ctx);
                return t_context.ctx;
            }

            cleanup(t_context.ctx);
            t_context.ctx = nullptr;
        }

        t_context.ctx = prepare(mode, code);
        if (t_context.ctx != nullptr)
        {
            t_context.mxcsr = getRegBytes(t_context.ctx, ZYDIS_REGISTER_MXCSR);
            t_context.fpuControl = getRegBytes(t_context.ctx, ZYDIS_REGISTER_X87CONTROL);
        }
        return t_context.ctx;
    }

    void restoreFpControlDefaults(Context* ctx)
    {
        if (ctx == nullptr || ctx != t_context.ctx)
            return;
        if (!t_context.mxcsr.empty())
            setRegBytes(ctx, ZYDIS_REGISTER_MXCSR, std::span<const std::uint8_t>(t_context.mxcsr.data(), t_context.mxcsr.size()));
        if (!t_context.fpuControl.empty())
            setRegBytes(
                ctx, ZYDIS_REGISTER_X87CONTROL,
                std::span<const std::uint8_t>(t_context.fpuControl.data(), t_context.fpuControl.size()));
    }

    void releaseContext(Context* ctx, bool healthy)
    {
        if (ctx == nullptr)
            return;

        if (!healthy)
        {
            if (t_context.ctx == ctx)
                t_context.ctx = nullptr;

            cleanup(ctx);
        }
    }
}
