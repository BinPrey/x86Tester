#pragma once

#include "generator.hpp"

#include <Zydis/Disassembler.h>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <sfl/small_flat_set.hpp>
#include <sfl/static_vector.hpp>
#include <utility>
#include <vector>
#include <x86Tester/execution.hpp>

namespace x86Tester::Generator
{
    struct TestBitInfo
    {
        ExceptionType exceptionType;
        ZydisRegister reg;
        std::uint16_t bitPos;
        std::uint8_t expectedBitValue;
        std::uint32_t mask = 0;
        std::uint32_t expectedValue = 0;
        std::int8_t memIndex = -1;
    };

    inline bool isRegFiltered(ZydisRegister reg)
    {
        switch (reg)
        {
            case ZYDIS_REGISTER_NONE:
            case ZYDIS_REGISTER_EIP:
            case ZYDIS_REGISTER_RIP:
            case ZYDIS_REGISTER_FLAGS:
            case ZYDIS_REGISTER_EFLAGS:
            case ZYDIS_REGISTER_RFLAGS:
            case ZYDIS_REGISTER_PKRU:
                return true;
        }
        return false;
    }

    inline bool x87ReadsRoundingControl(ZydisMnemonic m)
    {
        switch (m)
        {
            case ZYDIS_MNEMONIC_FADD:
            case ZYDIS_MNEMONIC_FADDP:
            case ZYDIS_MNEMONIC_FIADD:
            case ZYDIS_MNEMONIC_FSUB:
            case ZYDIS_MNEMONIC_FSUBP:
            case ZYDIS_MNEMONIC_FISUB:
            case ZYDIS_MNEMONIC_FSUBR:
            case ZYDIS_MNEMONIC_FSUBRP:
            case ZYDIS_MNEMONIC_FISUBR:
            case ZYDIS_MNEMONIC_FMUL:
            case ZYDIS_MNEMONIC_FMULP:
            case ZYDIS_MNEMONIC_FIMUL:
            case ZYDIS_MNEMONIC_FDIV:
            case ZYDIS_MNEMONIC_FDIVP:
            case ZYDIS_MNEMONIC_FIDIV:
            case ZYDIS_MNEMONIC_FDIVR:
            case ZYDIS_MNEMONIC_FDIVRP:
            case ZYDIS_MNEMONIC_FIDIVR:
            case ZYDIS_MNEMONIC_FSQRT:
            case ZYDIS_MNEMONIC_FRNDINT:
            case ZYDIS_MNEMONIC_FSCALE:
            case ZYDIS_MNEMONIC_FST:
            case ZYDIS_MNEMONIC_FSTP:
            case ZYDIS_MNEMONIC_FIST:
            case ZYDIS_MNEMONIC_FISTP:
            case ZYDIS_MNEMONIC_FSIN:
            case ZYDIS_MNEMONIC_FCOS:
            case ZYDIS_MNEMONIC_FSINCOS:
            case ZYDIS_MNEMONIC_FPTAN:
            case ZYDIS_MNEMONIC_FPATAN:
            case ZYDIS_MNEMONIC_F2XM1:
            case ZYDIS_MNEMONIC_FYL2X:
            case ZYDIS_MNEMONIC_FYL2XP1:
                return true;
        }
        return false;
    }

    inline bool x87WritesControl(ZydisMnemonic m)
    {
        switch (m)
        {
            case ZYDIS_MNEMONIC_FLDCW:
            case ZYDIS_MNEMONIC_FNINIT:
            case ZYDIS_MNEMONIC_FLDENV:
            case ZYDIS_MNEMONIC_FRSTOR:
                return true;
        }
        return false;
    }

    inline bool isNearBranch(const ZydisDecodedInstruction& instr)
    {
        switch (instr.meta.category)
        {
            case ZYDIS_CATEGORY_COND_BR:
            case ZYDIS_CATEGORY_UNCOND_BR:
            case ZYDIS_CATEGORY_CALL:
            case ZYDIS_CATEGORY_RET:
                break;
            default:
                return false;
        }
        return instr.meta.branch_type != ZYDIS_BRANCH_TYPE_FAR;
    }

    inline constexpr std::uint64_t kBranchTargets[] = {
        Execution::kCodeAddress - 1 + 0x20,
        Execution::kCodeAddress - 1 + 0x100,
        Execution::kCodeAddress - 1 + 0x900,
        Execution::kCodeAddress - 1 + 0xF00,
    };

    inline bool storesFpuControl(ZydisMnemonic m)
    {
        switch (m)
        {
            case ZYDIS_MNEMONIC_FNSTCW:
            case ZYDIS_MNEMONIC_FNSTENV:
            case ZYDIS_MNEMONIC_FNSAVE:
            case ZYDIS_MNEMONIC_FXSAVE:
            case ZYDIS_MNEMONIC_FXSAVE64:
                return true;
        }
        return false;
    }

    inline bool storesFpuEnvironment(ZydisMnemonic m)
    {
        switch (m)
        {
            case ZYDIS_MNEMONIC_FNSTENV:
            case ZYDIS_MNEMONIC_FNSAVE:
            case ZYDIS_MNEMONIC_FXSAVE:
            case ZYDIS_MNEMONIC_FXSAVE64:
                return true;
        }
        return false;
    }

    inline bool storesSseState(ZydisMnemonic m)
    {
        return m == ZYDIS_MNEMONIC_FXSAVE || m == ZYDIS_MNEMONIC_FXSAVE64;
    }

    inline bool accessesMxcsr(ZydisMnemonic m)
    {
        switch (m)
        {
            case ZYDIS_MNEMONIC_LDMXCSR:
            case ZYDIS_MNEMONIC_VLDMXCSR:
            case ZYDIS_MNEMONIC_STMXCSR:
            case ZYDIS_MNEMONIC_VSTMXCSR:
                return true;
        }
        return false;
    }

    inline sfl::static_vector<ZydisRegister, kMaxInstrRegs> sortRegs(const sfl::small_flat_set<ZydisRegister, 7>& regs)
    {
        sfl::static_vector<ZydisRegister, kMaxInstrRegs> res(regs.begin(), regs.end());
        std::sort(res.begin(), res.end(), [](auto a, auto b) {
            return ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, a) > ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, b);
        });
        return res;
    }

    inline sfl::static_vector<ZydisRegister, kMaxInstrRegs> getRegsModified(
        const ZydisDecodedInstruction& instr, std::span<const ZydisDecodedOperand> operands)
    {
        sfl::small_flat_set<ZydisRegister, 7> regs;
        for (std::size_t i = 0; i < instr.operand_count; ++i)
        {
            const auto& op = operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0)
            {
                if (!isRegFiltered(op.reg.value))
                    regs.insert(op.reg.value);
            }
        }
        if (x87WritesControl(instr.mnemonic))
            regs.insert(ZYDIS_REGISTER_X87CONTROL);
        if (accessesMxcsr(instr.mnemonic))
            regs.insert(ZYDIS_REGISTER_MXCSR);
        if (isNearBranch(instr))
            regs.insert(ZYDIS_REGISTER_RIP);
        return sortRegs(regs);
    }

    inline ZydisRegister getRootReg(ZydisMachineMode mode, ZydisRegister reg)
    {
        const auto regCls = ZydisRegisterGetClass(reg);
        switch (regCls)
        {
            // General purpose registers
            case ZYDIS_REGCLASS_GPR8:
            case ZYDIS_REGCLASS_GPR16:
            case ZYDIS_REGCLASS_GPR32:
            case ZYDIS_REGCLASS_GPR64:
            case ZYDIS_REGCLASS_FLAGS:
                return ZydisRegisterGetLargestEnclosing(mode, reg);
        }
        return reg;
    }

    inline ZydisRegister getEnclosingReg(ZydisMachineMode mode, ZydisRegister reg)
    {
        switch (ZydisRegisterGetClass(reg))
        {
            case ZYDIS_REGCLASS_GPR8:
            case ZYDIS_REGCLASS_GPR16:
            case ZYDIS_REGCLASS_GPR32:
            case ZYDIS_REGCLASS_GPR64:
            case ZYDIS_REGCLASS_FLAGS:
            case ZYDIS_REGCLASS_XMM:
            case ZYDIS_REGCLASS_YMM:
            case ZYDIS_REGCLASS_ZMM:
                return ZydisRegisterGetLargestEnclosing(mode, reg);
        }
        return reg;
    }

    inline sfl::static_vector<ZydisRegister, kMaxInstrRegs> getRegsRead(const ZydisDecodedInstruction& instr, std::span<const ZydisDecodedOperand> operands)
    {
        sfl::small_flat_set<ZydisRegister, 7> regs;
        for (std::size_t i = 0; i < instr.operand_count; ++i)
        {
            const auto& op = operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
            {
                regs.insert(op.reg.value);
            }
            else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY)
            {
                if (op.mem.base != ZYDIS_REGISTER_NONE && !isRegFiltered(op.mem.base))
                    regs.insert(op.mem.base);
                if (op.mem.index != ZYDIS_REGISTER_NONE && !isRegFiltered(op.mem.index))
                    regs.insert(op.mem.index);
            }
        }

        // Mark registers that are smaller than 32 bit also as read, the upper bits remain unaffected.
        for (std::size_t i = 0; i < instr.operand_count; ++i)
        {
            const auto& op = operands[i];
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER)
            {
                const auto regCls = ZydisRegisterGetClass(op.reg.value);
                if (regCls == ZydisRegisterClass::ZYDIS_REGCLASS_GPR16 || regCls == ZydisRegisterClass::ZYDIS_REGCLASS_GPR8)
                {
                    regs.insert(op.reg.value);
                }
            }
        }

        if (x87ReadsRoundingControl(instr.mnemonic))
            regs.insert(ZYDIS_REGISTER_X87CONTROL);

        if (accessesMxcsr(instr.mnemonic))
            regs.insert(ZYDIS_REGISTER_MXCSR);

        if (storesFpuControl(instr.mnemonic))
            regs.insert(ZYDIS_REGISTER_X87CONTROL);

        if (storesFpuEnvironment(instr.mnemonic))
        {
            regs.insert(ZYDIS_REGISTER_X87STATUS);
            for (int r = ZYDIS_REGISTER_ST0; r <= ZYDIS_REGISTER_ST7; ++r)
                regs.insert(static_cast<ZydisRegister>(r));
        }

        if (storesSseState(instr.mnemonic))
        {
            regs.insert(ZYDIS_REGISTER_MXCSR);
            for (int r = ZYDIS_REGISTER_XMM0; r <= ZYDIS_REGISTER_XMM15; ++r)
                regs.insert(static_cast<ZydisRegister>(r));
        }

        const auto remapReg = [](auto& oldReg) {
            if (oldReg == ZYDIS_REGISTER_AH)
                return ZYDIS_REGISTER_AX;
            if (oldReg == ZYDIS_REGISTER_BH)
                return ZYDIS_REGISTER_BX;
            if (oldReg == ZYDIS_REGISTER_CH)
                return ZYDIS_REGISTER_CX;
            if (oldReg == ZYDIS_REGISTER_DH)
                return ZYDIS_REGISTER_DX;
            return oldReg;
        };

        sfl::small_flat_map<ZydisRegister, ZydisRegister, 5> regMap;
        // Some registers may overlap, we have to turn them into a single register with largest size encountered.
        for (const auto& reg : regs)
        {
            const auto bigReg = getEnclosingReg(instr.machine_mode, reg);
            auto newReg = remapReg(reg);
            if (auto it = regMap.find(bigReg); it != regMap.end())
            {
                if (ZydisRegisterGetWidth(instr.machine_mode, newReg)
                    > ZydisRegisterGetWidth(instr.machine_mode, it->second))
                {
                    // Pick bigger.
                    it->second = newReg;
                }
            }
            else
                regMap[bigReg] = newReg;
        }

        regs.clear();
        for (const auto& [bigReg, reg] : regMap)
        {
            regs.insert(reg);
        }

        return sortRegs(regs);
    }

    inline std::uint32_t getFlagsModified(const ZydisDecodedInstruction& instr)
    {
        std::uint32_t flags = 0;
        flags |= instr.cpu_flags->modified;
        return flags;
    }

    inline std::uint32_t getFlagsSet0(const ZydisDecodedInstruction& instr)
    {
        std::uint32_t flags = 0;
        flags |= instr.cpu_flags->set_0;
        return flags;
    }

    inline std::uint32_t getFlagsSet1(const ZydisDecodedInstruction& instr)
    {
        std::uint32_t flags = 0;
        flags |= instr.cpu_flags->set_1;
        return flags;
    }

    enum class MemKind
    {
        None,
        Stack,
        String,
        Disp,
        Frame,
        Reg,
        Vsib,
    };

    struct MemOperand
    {
        MemKind kind = MemKind::None;
        bool reads = false;
        bool writes = false;
        std::size_t size = 0;
        std::int64_t disp = 0;
        ZydisRegister base = ZYDIS_REGISTER_NONE;
        ZydisRegister index = ZYDIS_REGISTER_NONE;
        std::uint8_t scale = 0;
        std::uint8_t vsibIndexSize = 0;
        std::uint8_t vsibCount = 0;
        std::size_t extentBefore = 0;
        std::size_t extentAfter = 0;
        ZydisRegister bitOffsetReg = ZYDIS_REGISTER_NONE;
        std::uint16_t bitOffsetBits = 0;

        std::size_t regionSize() const
        {
            return extentBefore + size + extentAfter;
        }
    };

    inline std::pair<std::uint64_t, std::uint64_t> regMemPointers(const MemOperand& mo, std::uint64_t addr)
    {
        const std::uint64_t disp = static_cast<std::uint64_t>(mo.disp);
        const std::uint64_t scale = mo.scale != 0 ? mo.scale : 1;
        const std::uint64_t indexValue = mo.base != ZYDIS_REGISTER_NONE ? 0x10 : (addr - disp) / scale;
        const std::uint64_t baseValue = addr - disp - (mo.index != ZYDIS_REGISTER_NONE ? indexValue * scale : 0);
        return { baseValue, indexValue };
    }

    inline std::vector<std::uint8_t> vsibIndexBytes(const MemOperand& mo, std::uint64_t addr, std::size_t regBytes)
    {
        std::vector<std::uint8_t> bytes(regBytes, 0);
        const std::uint64_t scale = mo.scale != 0 ? mo.scale : 1;
        const std::uint64_t first = mo.base == ZYDIS_REGISTER_NONE ? (addr - static_cast<std::uint64_t>(mo.disp)) / scale : 0;
        for (std::size_t i = 0; i * mo.vsibIndexSize < regBytes; ++i)
        {
            const std::uint64_t value = first + i;
            std::memcpy(bytes.data() + i * mo.vsibIndexSize, &value, mo.vsibIndexSize);
        }
        return bytes;
    }

    inline bool isVectorIndexMemOperand(const ZydisDecodedOperand& op)
    {
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.index == ZYDIS_REGISTER_NONE)
            return false;
        const auto cls = ZydisRegisterGetClass(op.mem.index);
        return cls == ZYDIS_REGCLASS_XMM || cls == ZYDIS_REGCLASS_YMM || cls == ZYDIS_REGCLASS_ZMM;
    }

    inline bool isRipWindowMemOperand(const ZydisDecodedInstruction& instr, const ZydisDecodedOperand& op)
    {
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.type == ZYDIS_MEMOP_TYPE_AGEN)
            return false;
        if (op.mem.base != ZYDIS_REGISTER_RIP || op.mem.index != ZYDIS_REGISTER_NONE)
            return false;
        const auto target = Execution::kCodeAddress + instr.length + static_cast<std::uint64_t>(op.mem.disp.value);
        return target == Execution::kMemoryWindowAddress;
    }

    inline bool isRegBasedMemOperand(const ZydisDecodedOperand& op)
    {
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.type == ZYDIS_MEMOP_TYPE_AGEN)
            return false;
        if (op.visibility != ZYDIS_OPERAND_VISIBILITY_EXPLICIT)
            return false;
        if (op.mem.base == ZYDIS_REGISTER_NONE && op.mem.index == ZYDIS_REGISTER_NONE)
            return false;
        if (op.mem.base == ZYDIS_REGISTER_RIP || op.mem.base == ZYDIS_REGISTER_EIP)
            return false;
        if (isVectorIndexMemOperand(op))
            return false;
        if (op.mem.base != ZYDIS_REGISTER_NONE && op.mem.base == op.mem.index)
            return false;
        if (op.mem.base == ZYDIS_REGISTER_NONE && op.mem.scale != 0 && (op.mem.disp.value % op.mem.scale) != 0)
            return false;
        return true;
    }

    struct MemInfo
    {
        sfl::static_vector<MemOperand, 2> ops;

        bool present() const
        {
            return !ops.empty();
        }

        bool sweep() const
        {
            for (const auto& op : ops)
                if (op.kind == MemKind::Stack || op.kind == MemKind::String || op.kind == MemKind::Frame)
                    return true;
            return false;
        }
    };

    inline MemInfo getMemInfo(const ZydisDecodedInstruction& instr, std::span<const ZydisDecodedOperand> operands)
    {
        MemInfo info;
        for (std::size_t i = 0; i < instr.operand_count; ++i)
        {
            const auto& op = operands[i];
            if (op.type != ZYDIS_OPERAND_TYPE_MEMORY || op.mem.type == ZYDIS_MEMOP_TYPE_AGEN)
                continue;

            const bool stack = op.mem.base == ZYDIS_REGISTER_RSP || op.mem.base == ZYDIS_REGISTER_ESP
                || op.mem.base == ZYDIS_REGISTER_SP;
            const bool str = op.mem.base == ZYDIS_REGISTER_RDI || op.mem.base == ZYDIS_REGISTER_EDI
                || op.mem.base == ZYDIS_REGISTER_DI || op.mem.base == ZYDIS_REGISTER_RSI || op.mem.base == ZYDIS_REGISTER_ESI
                || op.mem.base == ZYDIS_REGISTER_SI;
            const bool dispOnly = op.mem.base == ZYDIS_REGISTER_NONE && op.mem.index == ZYDIS_REGISTER_NONE;
            const bool frame = instr.mnemonic == ZYDIS_MNEMONIC_LEAVE
                && (op.mem.base == ZYDIS_REGISTER_RBP || op.mem.base == ZYDIS_REGISTER_EBP || op.mem.base == ZYDIS_REGISTER_BP);

            MemOperand mo;
            if (isRipWindowMemOperand(instr, op))
            {
                mo.kind = MemKind::Disp;
                mo.disp = static_cast<std::int64_t>(Execution::kMemoryWindowAddress);
            }
            else if (isVectorIndexMemOperand(op))
            {
                std::uint8_t indexSize = 0;
                std::uint8_t elemSize = 0;
                switch (instr.mnemonic)
                {
                    case ZYDIS_MNEMONIC_VGATHERDPS:
                    case ZYDIS_MNEMONIC_VPGATHERDD:
                        indexSize = 4;
                        elemSize = 4;
                        break;
                    case ZYDIS_MNEMONIC_VGATHERDPD:
                    case ZYDIS_MNEMONIC_VPGATHERDQ:
                        indexSize = 4;
                        elemSize = 8;
                        break;
                    case ZYDIS_MNEMONIC_VGATHERQPS:
                    case ZYDIS_MNEMONIC_VPGATHERQD:
                        indexSize = 8;
                        elemSize = 4;
                        break;
                    case ZYDIS_MNEMONIC_VGATHERQPD:
                    case ZYDIS_MNEMONIC_VPGATHERQQ:
                        indexSize = 8;
                        elemSize = 8;
                        break;
                    default:
                        continue;
                }
                if (operands[0].type != ZYDIS_OPERAND_TYPE_REGISTER)
                    continue;
                const std::size_t indexCount = ZydisRegisterGetWidth(instr.machine_mode, op.mem.index) / 8 / indexSize;
                const std::size_t dataCount = ZydisRegisterGetWidth(instr.machine_mode, operands[0].reg.value) / 8
                    / elemSize;
                const std::size_t count = std::min(indexCount, dataCount);
                mo.kind = MemKind::Vsib;
                if (op.mem.base != ZYDIS_REGISTER_NONE)
                    mo.base = ZydisRegisterGetLargestEnclosing(instr.machine_mode, op.mem.base);
                mo.index = op.mem.index;
                mo.scale = op.mem.scale;
                mo.disp = op.mem.disp.value;
                mo.vsibIndexSize = indexSize;
                mo.vsibCount = static_cast<std::uint8_t>(count);
                mo.size = (count - 1) * (op.mem.scale != 0 ? op.mem.scale : 1) + elemSize;
                mo.reads = true;
                if (info.ops.size() < info.ops.max_size())
                    info.ops.push_back(mo);
                continue;
            }
            else if (isRegBasedMemOperand(op))
            {
                mo.kind = MemKind::Reg;
                if (op.mem.base != ZYDIS_REGISTER_NONE)
                    mo.base = ZydisRegisterGetLargestEnclosing(instr.machine_mode, op.mem.base);
                if (op.mem.index != ZYDIS_REGISTER_NONE)
                    mo.index = ZydisRegisterGetLargestEnclosing(instr.machine_mode, op.mem.index);
                mo.scale = op.mem.scale;
                mo.disp = op.mem.disp.value;
            }
            else if (stack)
            {
                mo.kind = MemKind::Stack;
                mo.base = ZYDIS_REGISTER_RSP;
            }
            else if (str)
            {
                mo.kind = MemKind::String;
                mo.base = ZydisRegisterGetLargestEnclosing(instr.machine_mode, op.mem.base);
            }
            else if (frame)
            {
                mo.kind = MemKind::Frame;
                mo.base = ZydisRegisterGetLargestEnclosing(instr.machine_mode, op.mem.base);
            }
            else if (dispOnly)
            {
                mo.kind = MemKind::Disp;
                mo.disp = op.mem.disp.value;
            }
            else
                continue;

            mo.size = op.size / 8;
            if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0)
                mo.reads = true;
            if ((op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0)
                mo.writes = true;

            switch (instr.mnemonic)
            {
                case ZYDIS_MNEMONIC_BT:
                case ZYDIS_MNEMONIC_BTS:
                case ZYDIS_MNEMONIC_BTR:
                case ZYDIS_MNEMONIC_BTC:
                    if (i == 0 && (mo.kind == MemKind::Disp || mo.kind == MemKind::Reg)
                        && operands[1].type == ZYDIS_OPERAND_TYPE_REGISTER)
                    {
                        mo.extentBefore = 64;
                        mo.extentAfter = 64;
                        mo.bitOffsetReg = ZydisRegisterGetLargestEnclosing(
                            instr.machine_mode, operands[1].reg.value);
                        mo.bitOffsetBits = operands[1].size;
                    }
                    break;
            }

            if (info.ops.size() < info.ops.max_size())
                info.ops.push_back(mo);
        }
        return info;
    }

    std::vector<TestBitInfo> generateTestMatrix(const ZydisDecodedInstruction& instr, std::span<const ZydisDecodedOperand> operands);

} // namespace x86Tester::Generator
