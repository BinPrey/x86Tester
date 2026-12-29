#include "cli.hpp"
#include "utils.hpp"

#include <Zydis/Disassembler.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fmt/format.h>
#include <fmt/ostream.h>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <set>
#include <sfl/segmented_vector.hpp>
#include <sfl/small_flat_map.hpp>
#include <sfl/small_flat_set.hpp>
#include <sfl/small_vector.hpp>
#include <sfl/static_vector.hpp>
#include <sfl/vector.hpp>
#include <string>
#include <string_view>
#include <x86Tester/cpuid.hpp>
#include <x86Tester/execution.hpp>
#include <x86Tester/generator.hpp>
#include <x86Tester/logging.hpp>
#include <x86Tester/parallel.hpp>

using namespace x86Tester;
using namespace x86Tester::Generator;

using RegSet = sfl::small_flat_set<ZydisRegister, 16>;
using AddrSet = sfl::small_flat_set<std::uint64_t, 4>;

static ZydisDisassembledInstruction disassembleInstruction(
    ZydisMachineMode mode, const std::span<const std::uint8_t> instrData, std::uint64_t address)
{
    ZydisDisassembledInstruction instr{};
    ZydisDisassembleIntel(mode, address, instrData.data(), instrData.size(), &instr);
    return instr;
}

static std::filesystem::path getPathForMnemonic(ZydisMnemonic mnemonic, const std::filesystem::path& outputPath)
{
    if (!std::filesystem::exists(outputPath))
    {
        if (!std::filesystem::create_directories(outputPath))
        {
            Logging::println("Failed to create output directory");
            std::abort();
        }
    }

    const auto filePath = outputPath / (ZydisMnemonicGetString(mnemonic) + std::string(".txt"));
    return filePath;
}

static bool serializeTestEntries(
    ZydisMachineMode mode, ZydisMnemonic mnemonic, const std::vector<InstrTestGroup>& entries,
    const std::filesystem::path& outputPath)
{
    const auto filePath = getPathForMnemonic(mnemonic, outputPath);

    std::ofstream file(filePath);
    if (!file)
    {
        Logging::println("Failed to open file for writing");
        return false;
    }

    const auto getExceptionString = [](ExceptionType exception) -> std::string {
        switch (exception)
        {
            case ExceptionType::None:
                return "NONE";
            case ExceptionType::DivideError:
                return "INT_DIVIDE_ERROR";
            case ExceptionType::IntegerOverflow:
                return "INT_OVERFLOW";
            case ExceptionType::GeneralProtection:
                return "GENERAL_PROTECTION";
        }
        return "<ERROR>";
    };

    std::vector<std::string> dataPool;
    std::map<std::string, std::size_t> dataIndex;

    const auto intern = [&](std::string hex) -> std::size_t {
        if (auto it = dataIndex.find(hex); it != dataIndex.end())
            return it->second;
        const auto idx = dataPool.size();
        dataIndex.emplace(hex, idx);
        dataPool.push_back(std::move(hex));
        return idx;
    };

    const auto internFlags = [&](std::uint32_t flags) {
        std::array<std::uint8_t, 4> flagsHex{};
        std::memcpy(flagsHex.data(), &flags, 4);
        return intern(Utils::hexEncode(flagsHex));
    };

    const auto buildSchema = [](const RegSet& regs, bool hasFlags) {
        std::string s;
        for (const auto reg : regs)
        {
            if (!s.empty())
                s += ",";
            s += ZydisRegisterGetString(reg);
        }
        if (hasFlags)
        {
            if (!s.empty())
                s += ",";
            s += "flags";
        }
        return s;
    };

    std::string body;

    for (const auto& group : entries)
    {
        const auto instr = disassembleInstruction(mode, group.instrData, group.address);

        RegSet inRegs;
        RegSet outRegs;
        AddrSet inMem;
        AddrSet outMem;
        bool inHasFlags = false;
        bool outHasFlags = false;
        for (const auto& entry : group.entries)
        {
            for (const auto& [reg, data] : entry.inputRegs)
                inRegs.insert(reg);
            for (const auto& [reg, data] : entry.outputRegs)
                outRegs.insert(reg);
            for (const auto& [addr, data] : entry.inputMem)
                inMem.insert(addr);
            for (const auto& [addr, data] : entry.outputMem)
                outMem.insert(addr);
            inHasFlags = inHasFlags || entry.inputFlags.has_value();
            outHasFlags = outHasFlags || entry.outputFlags.has_value();
        }

        const auto internAddr = [&](std::uint64_t addr) {
            std::array<std::uint8_t, 8> bytes{};
            std::memcpy(bytes.data(), &addr, 8);
            return intern(Utils::hexEncode(bytes));
        };
        const auto memSchema = [&](const AddrSet& addrs) {
            std::string s;
            for (const auto addr : addrs)
            {
                if (!s.empty())
                    s += ",";
                s += fmt::format("[{}]", internAddr(addr));
            }
            return s;
        };
        const auto joinSchema = [](std::string a, const std::string& b) {
            if (b.empty())
                return a;
            if (a.empty())
                return b;
            return a + "," + b;
        };

        const auto inSchema = joinSchema(buildSchema(inRegs, inHasFlags), memSchema(inMem));
        const auto outSchema = joinSchema(buildSchema(outRegs, outHasFlags), memSchema(outMem));

        body += fmt::format(
            "instr:0x{:X};#{};{};{};in={};out={}\n", group.address, Utils::hexEncode(group.instrData), instr.text,
            group.entries.size(), inSchema, outSchema);

        for (const auto& entry : group.entries)
        {
            std::string row;

            for (const auto reg : inRegs)
            {
                if (!row.empty())
                    row += ",";
                const auto it = entry.inputRegs.find(reg);
                row += fmt::format("{}", intern(Utils::hexEncode({ it->second.data(), it->second.size() })));
            }
            if (inHasFlags)
            {
                if (!row.empty())
                    row += ",";
                row += fmt::format("{}", internFlags(entry.inputFlags.value_or(0)));
            }
            for (const auto addr : inMem)
            {
                if (!row.empty())
                    row += ",";
                const auto it = entry.inputMem.find(addr);
                row += fmt::format("{}", intern(Utils::hexEncode({ it->second.data(), it->second.size() })));
            }

            row += "|";

            if (entry.exceptionType)
            {
                row += fmt::format("!{}", getExceptionString(*entry.exceptionType));
            }
            else
            {
                bool firstOut = true;
                for (const auto reg : outRegs)
                {
                    if (!firstOut)
                        row += ",";
                    firstOut = false;
                    const auto it = entry.outputRegs.find(reg);
                    row += fmt::format("{}", intern(Utils::hexEncode({ it->second.data(), it->second.size() })));
                }
                if (outHasFlags)
                {
                    if (!firstOut)
                        row += ",";
                    firstOut = false;
                    row += fmt::format("{}", internFlags(entry.outputFlags.value_or(0)));
                }
                for (const auto addr : outMem)
                {
                    if (!firstOut)
                        row += ",";
                    firstOut = false;
                    const auto it = entry.outputMem.find(addr);
                    row += fmt::format("{}", intern(Utils::hexEncode({ it->second.data(), it->second.size() })));
                }
            }

            body += row;
            body += "\n";
        }
    }

    fmt::print(file, "cpu:\n{}\n", outputPath.filename().string());
    fmt::print(file, "data:{}\n", dataPool.size());
    for (const auto& hex : dataPool)
    {
        fmt::print(file, "#{}\n", hex);
    }

    file << body;

    return true;
}

static std::mutex g_serializeMtx;

static std::size_t finalizeInstrTests(
    ZydisMachineMode mode, ZydisMnemonic mnemonic, std::vector<std::vector<InstrTestGroup>>& results,
    const std::filesystem::path& outputPath)
{
    std::vector<InstrTestGroup> testGroups;
    std::size_t totalIterations = 0;

    for (auto& groupResults : results)
    {
        for (auto& testCase : groupResults)
        {
            if (!testCase.entries.empty() && !testCase.illegalInstruction)
            {
                Logging::addTitleCases(testCase.entries.size());
                totalIterations += testCase.totalAttempts;
                testGroups.push_back(std::move(testCase));
            }
        }
    }

    if (Generator::stopRequested())
        return 0;

    // Sort the groups by instruction operand width.
    std::sort(testGroups.begin(), testGroups.end(), [mode](const auto& a, const auto& b) {
        const auto instA = disassembleInstruction(mode, a.instrData, a.address);
        const auto instB = disassembleInstruction(mode, b.instrData, b.address);
        if (instA.info.operand_width != instB.info.operand_width)
            return instA.info.operand_width < instB.info.operand_width;
        return std::lexicographical_compare(a.instrData.begin(), a.instrData.end(), b.instrData.begin(), b.instrData.end());
    });

    // Group the test cases by instruction.
    std::map<ZydisMnemonic, std::vector<InstrTestGroup>> testGroupsMap;
    for (auto& testGroup : testGroups)
    {
        const auto instr = disassembleInstruction(mode, testGroup.instrData, testGroup.address);

        auto it = testGroupsMap.find(instr.info.mnemonic);
        if (it != testGroupsMap.end())
        {
            it->second.push_back(std::move(testGroup));
            continue;
        }
        else
        {
            testGroupsMap.insert({ instr.info.mnemonic, { std::move(testGroup) } });
        }
    }

    // Report results.
    size_t totalTestEntries = 0;
    for (const auto& [mnemonic, testGroups] : testGroupsMap)
    {
        for (auto& testGroup : testGroups)
        {
            totalTestEntries += testGroup.entries.size();
        }
    }
    Logging::println(
        "{}: {} test cases, total iterations {}", ZydisMnemonicGetString(mnemonic), totalTestEntries, totalIterations);

    // Save to file.
    {
        std::lock_guard<std::mutex> lock(g_serializeMtx);
        for (const auto& [groupMnemonic, testGroups] : testGroupsMap)
        {
            serializeTestEntries(mode, groupMnemonic, { testGroups }, outputPath);
        }
    }

    return totalTestEntries;
}

struct MnemonicJob
{
    ZydisMnemonic mnemonic{};
    InstructionEntries instrs;
    std::vector<std::vector<std::uint32_t>> groups;
    std::vector<std::vector<InstrTestGroup>> results;
    std::atomic<std::size_t> remaining{ 0 };
    std::size_t instrCount = 0;
    bool started = false;
    bool admitted = false;
};

static std::vector<ZydisMnemonic> generateTests(
    const std::vector<ZydisMnemonic>& finalList, const ZydisMachineMode mode, const std::filesystem::path& outputPath,
    bool force)
{
    std::vector<ZydisMnemonic> generated;

    const auto startTime = std::chrono::steady_clock::now();
    std::size_t totalTests = 0;
    std::size_t skipped = 0;

    std::vector<std::unique_ptr<MnemonicJob>> jobs;
    {
        Logging::ProgressReport _building("Building instruction combinations...");
        for (std::size_t i = 0; i < finalList.size(); ++i)
        {
            const auto mnemonic = finalList[i];
            const auto* mnemonicStr = ZydisMnemonicGetString(mnemonic);

            Logging::updateProgress(i + 1, finalList.size());

            const auto filePath = getPathForMnemonic(mnemonic, outputPath);
            if (!force && std::filesystem::exists(filePath))
            {
                Logging::println("Skipping {}, already exists", mnemonicStr);
                ++skipped;
                continue;
            }

            auto job = std::make_unique<MnemonicJob>();
            job->mnemonic = mnemonic;
            job->instrs = Generator::buildInstructions(mode, mnemonic, true);
            if (job->instrs.entryOffsets.empty())
            {
                Logging::println("{}: no instructions generated, unsupported by host or memory access.", mnemonicStr);
                ++skipped;
                continue;
            }

            job->groups = Generator::groupInstructions(mode, job->instrs);
            job->instrCount = job->instrs.entryOffsets.size();
            job->results.resize(job->groups.size());
            job->remaining.store(job->groups.size());
            jobs.push_back(std::move(job));
        }
    }

    std::vector<std::pair<std::size_t, std::size_t>> work;
    for (std::size_t j = 0; j < jobs.size(); ++j)
    {
        for (std::size_t g = 0; g < jobs[j]->groups.size(); ++g)
            work.emplace_back(j, g);
    }

    constexpr std::size_t kMaxInFlightInstrs = 500'000;

    std::mutex resultMtx;
    std::mutex admitMtx;
    std::condition_variable admitCv;
    std::size_t inFlightInstrs = 0;
    std::atomic<std::size_t> progress{ 0 };
    {
        Logging::ProgressReport _generating("Generating tests...");
        parallelForEach(work, [&](const std::pair<std::size_t, std::size_t>& item) {
            auto& job = *jobs[item.first];

            {
                std::unique_lock<std::mutex> lock(admitMtx);
                if (!job.started)
                {
                    job.started = true;
                    admitCv.wait(
                        lock, [&] { return inFlightInstrs == 0 || inFlightInstrs + job.instrCount <= kMaxInFlightInstrs; });
                    inFlightInstrs += job.instrCount;
                    job.admitted = true;
                    admitCv.notify_all();
                }
                else
                {
                    admitCv.wait(lock, [&] { return job.admitted; });
                }
            }

            job.results[item.second] = Generator::generateGroupTestData(mode, job.instrs, job.groups[item.second]);

            if (job.remaining.fetch_sub(1) == 1)
            {
                const auto tests = finalizeInstrTests(mode, job.mnemonic, job.results, outputPath);
                job.results.clear();
                job.results.shrink_to_fit();
                job.groups.clear();
                job.groups.shrink_to_fit();
                job.instrs = {};

                {
                    std::lock_guard<std::mutex> lock(admitMtx);
                    inFlightInstrs -= job.instrCount;
                }
                admitCv.notify_all();

                std::lock_guard<std::mutex> lock(resultMtx);
                generated.push_back(job.mnemonic);
                totalTests += tests;
                Logging::setTitleStatus(
                    fmt::format("{}/{} | {}", generated.size(), jobs.size(), ZydisMnemonicGetString(job.mnemonic)));
            }

            Logging::updateProgress(progress.fetch_add(1) + 1, work.size());
        });
    }

    std::sort(generated.begin(), generated.end());

    if (Generator::stopRequested())
        Logging::println("Stopped at first impossible target:\n{}", Generator::takeImpossibleReport());

    const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - startTime).count();
    Logging::println(
        "Done: {} generated, {} skipped (of {} mnemonics), {} test cases, {:.1f}s", generated.size(), skipped, finalList.size(),
        totalTests, elapsed);

    return generated;
}

using InstrStore = sfl::segmented_vector<sfl::small_vector<std::uint8_t, 16>, 1024>;

static bool deserializeTestEntries(
    const std::filesystem::path& inputFile, std::vector<InstrTestGroup>& groups, InstrStore& instrStore)
{
    std::ifstream file(inputFile);
    if (!file)
        return false;

    std::vector<std::string> lines;
    for (std::string line; std::getline(file, line);)
    {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        lines.push_back(std::move(line));
    }

    const auto getLine = [&](size_t lineNo) -> std::string_view {
        //
        return lines[lineNo];
    };

    const auto parseException = [](std::string_view name) -> std::optional<ExceptionType> {
        if (name == "NONE")
            return ExceptionType::None;
        if (name == "INT_DIVIDE_ERROR")
            return ExceptionType::DivideError;
        if (name == "INT_OVERFLOW")
            return ExceptionType::IntegerOverflow;
        if (name == "GENERAL_PROTECTION")
            return ExceptionType::GeneralProtection;
        return std::nullopt;
    };

    std::size_t cursor = 0;
    if (cursor < lines.size() && getLine(cursor).rfind("cpu:", 0) == 0)
        cursor += 2;

    if (cursor >= lines.size() || getLine(cursor).rfind("data:", 0) != 0)
        return false;

    const std::size_t poolCount = Utils::parseIntDec(getLine(cursor).substr(5));
    ++cursor;

    std::vector<std::uint8_t> poolBytes;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> poolSpans;
    poolSpans.reserve(poolCount);
    for (std::size_t i = 0; i < poolCount; ++i)
    {
        if (cursor >= lines.size() || getLine(cursor).empty() || getLine(cursor)[0] != '#')
            return false;
        const auto offset = static_cast<std::uint32_t>(poolBytes.size());
        Utils::hexDecode(getLine(cursor).substr(1), poolBytes);
        poolSpans.emplace_back(offset, static_cast<std::uint32_t>(poolBytes.size() - offset));
        ++cursor;
    }

    const auto poolEntry = [&](std::size_t idx) {
        const auto [offset, length] = poolSpans[idx];
        return std::span<const std::uint8_t>(poolBytes.data() + offset, length);
    };

    const auto poolU64 = [&](std::size_t idx) -> std::uint64_t {
        std::uint64_t value = 0;
        const auto data = poolEntry(idx);
        std::memcpy(&value, data.data(), std::min(data.size(), sizeof(value)));
        return value;
    };

    const auto parseSchema = [&](std::string_view field) {
        const auto eq = field.find('=');
        const auto body = eq == std::string_view::npos ? field : field.substr(eq + 1);
        return Utils::split<32>(body, ',');
    };

    while (cursor < lines.size())
    {
        if (getLine(cursor).empty())
        {
            ++cursor;
            continue;
        }
        if (getLine(cursor).rfind("instr:", 0) != 0)
            return false;

        const auto header = Utils::split<8>(getLine(cursor), ';');
        ++cursor;
        if (header.size() < 6)
            return false;

        InstrTestGroup group{};

        const auto addrField = header[0];
        group.address = Utils::parseIntHex(addrField.substr(addrField.find("0x") + 2));

        const auto instrBytes = Utils::hexDecode(header[1].substr(1));
        const auto& stored = instrStore.emplace_back(instrBytes.begin(), instrBytes.end());
        group.instrData = std::span<const std::uint8_t>(stored.data(), stored.size());

        const std::size_t count = Utils::parseIntDec(header[3]);
        const auto inSchema = parseSchema(header[4]);
        const auto outSchema = parseSchema(header[5]);

        const auto applySide =
            [&](std::string_view idxList, const auto& schema, sfl::small_flat_map<ZydisRegister, RegTestData, 2>& regs,
                std::optional<std::uint32_t>& flagsOut, sfl::small_flat_map<std::uint64_t, RegTestData, 1>& mem) -> bool {
            sfl::small_vector<std::string_view, 16> idxTokens;
            if (!idxList.empty())
                idxTokens = Utils::split<16>(idxList, ',');
            if (idxTokens.size() != schema.size())
                return false;
            for (std::size_t i = 0; i < schema.size(); ++i)
            {
                const std::size_t idx = Utils::parseIntDec(idxTokens[i]);
                if (idx >= poolSpans.size())
                    return false;
                const std::string_view name = schema[i];
                if (name == "flags")
                {
                    flagsOut = static_cast<std::uint32_t>(poolU64(idx));
                    continue;
                }

                const auto data = poolEntry(idx);
                if (!name.empty() && name.front() == '[')
                {
                    const std::size_t addrIdx = Utils::parseIntDec(name.substr(1, name.size() - 2));
                    if (addrIdx >= poolSpans.size())
                        return false;
                    mem[poolU64(addrIdx)] = RegTestData{ data.begin(), data.end() };
                    continue;
                }

                const auto reg = Utils::resolveRegister(name);
                if (!reg)
                    return false;
                regs[*reg] = RegTestData{ data.begin(), data.end() };
            }
            return true;
        };

        group.entries.reserve(count);
        for (std::size_t r = 0; r < count; ++r)
        {
            if (cursor >= lines.size())
                return false;
            const auto sides = Utils::split<16>(getLine(cursor), '|');
            ++cursor;
            if (sides.size() != 2)
                return false;

            TestCaseEntry entry{};
            if (!applySide(sides[0], inSchema, entry.inputRegs, entry.inputFlags, entry.inputMem))
                return false;

            if (!sides[1].empty() && sides[1][0] == '!')
            {
                const auto exc = parseException(sides[1].substr(1));
                if (!exc)
                    return false;
                entry.exceptionType = *exc;
            }
            else if (!applySide(sides[1], outSchema, entry.outputRegs, entry.outputFlags, entry.outputMem))
            {
                return false;
            }

            group.entries.push_back(std::move(entry));
        }

        groups.push_back(std::move(group));
    }

    return true;
}

struct GroupReport
{
    ZydisMnemonic mnemonic;
    std::size_t totalEntries = 0;
    std::size_t failures = 0;
    std::string instructionText;
    std::vector<std::string> failureDetails;
    bool failed{};
};

static GroupReport validateTestEntries(
    ZydisMachineMode mode, const InstrTestGroup& group, std::size_t maxReport, bool validateFull)
{
    GroupReport report{};

    const auto dis = disassembleInstruction(mode, group.instrData, group.address);
    report.instructionText = fmt::format("{} [{}]", dis.text, Utils::hexEncode(group.instrData));

    std::uint32_t detFlagMask = 0;
    if (dis.info.cpu_flags != nullptr)
    {
        const auto* cf = dis.info.cpu_flags;
        detFlagMask = (cf->modified | cf->set_0 | cf->set_1) & ~cf->undefined;
    }

    {
        const auto expectedOutVec = Generator::getWrittenRegisters(dis.info, dis.operands);
        const auto expectedInVec = Generator::getReadRegisters(dis.info, dis.operands);
        const RegSet expectedOut(expectedOutVec.begin(), expectedOutVec.end());
        const RegSet expectedIn(expectedInVec.begin(), expectedInVec.end());

        RegSet recordedOut;
        RegSet recordedIn;
        bool anyResultEntry = false;
        for (const auto& entry : group.entries)
        {
            for (const auto& [reg, bytes] : entry.inputRegs)
                recordedIn.insert(reg);
            if (entry.exceptionType && *entry.exceptionType != ExceptionType::None)
                continue;
            anyResultEntry = true;
            for (const auto& [reg, bytes] : entry.outputRegs)
                recordedOut.insert(reg);
        }

        const auto regSetStr = [](const RegSet& regs) {
            std::string s;
            for (const auto reg : regs)
            {
                if (!s.empty())
                    s += ",";
                s += ZydisRegisterGetString(reg);
            }
            return s.empty() ? std::string("<none>") : s;
        };

        if (anyResultEntry && recordedOut != expectedOut)
            report.failureDetails.push_back(
                fmt::format("out schema mismatch: expected {{{}}} got {{{}}}", regSetStr(expectedOut), regSetStr(recordedOut)));
        if (recordedIn != expectedIn)
            report.failureDetails.push_back(
                fmt::format("in schema mismatch: expected {{{}}} got {{{}}}", regSetStr(expectedIn), regSetStr(recordedIn)));
    }

    Execution::ScopedContext ctx(mode, group.instrData);
    if (!ctx)
    {
        report.failed = true;
        return report;
    }

    if (dis.info.mnemonic == ZYDIS_MNEMONIC_CPUID)
        ctx.pinThread(0);

    // This should be sufficient to see if it is malformed or correct.
    constexpr size_t partialValidationCount = 3;

    const size_t maxEntries = validateFull ? group.entries.size()
                                           : std::min<size_t>(partialValidationCount, group.entries.size());

    for (size_t i = 0; i < maxEntries; ++i)
    {
        const auto& entry = group.entries[i];

        ctx.restoreFpControlDefaults();
        for (const auto& [reg, bytes] : entry.inputRegs)
            ctx.setRegBytes(reg, std::span<const std::uint8_t>{ bytes.data(), bytes.size() });
        ctx.setRegValue(ZYDIS_REGISTER_EFLAGS, entry.inputFlags.value_or(0));

        if (!entry.inputMem.empty() || !entry.outputMem.empty())
        {
            ctx.fillStackWindow();
            for (const auto& [addr, bytes] : entry.inputMem)
                ctx.writeMemory(addr, std::span<const std::uint8_t>{ bytes.data(), bytes.size() });
        }

        const bool ran = ctx.execute();
        const auto status = ctx.getExecutionStatus();
        const bool expectException = entry.exceptionType && *entry.exceptionType != ExceptionType::None;

        std::string reason;

        if (expectException)
        {
            const bool match = (*entry.exceptionType == ExceptionType::DivideError
                                && status == Execution::ExecutionStatus::ExceptionIntDivideError)
                || (*entry.exceptionType == ExceptionType::IntegerOverflow
                    && status == Execution::ExecutionStatus::ExceptionIntOverflow)
                || (*entry.exceptionType == ExceptionType::GeneralProtection
                    && status == Execution::ExecutionStatus::ExceptionGeneralProtection);
            if (!match)
                reason = fmt::format("expected exception, status={}", static_cast<int>(status));
        }
        else if (!ran || status != Execution::ExecutionStatus::Success)
        {
            reason = fmt::format("unexpected fault, status={}", static_cast<int>(status));
        }
        else
        {
            for (const auto& [reg, expected] : entry.outputRegs)
            {
                const auto actual = ctx.getRegBytes(reg);
                if (actual.size() < expected.size() || !std::equal(expected.begin(), expected.end(), actual.begin()))
                {
                    reason = fmt::format(
                        "{}: expected {} got {}", ZydisRegisterGetString(reg),
                        Utils::hexEncode({ expected.data(), expected.size() }),
                        Utils::hexEncode({ actual.data(), std::min(actual.size(), expected.size()) }));
                    break;
                }
            }
            if (reason.empty() && entry.outputFlags && detFlagMask != 0)
            {
                const auto actualFlags = ctx.getRegValue<std::uint32_t>(ZYDIS_REGISTER_EFLAGS);
                if ((actualFlags & detFlagMask) != (*entry.outputFlags & detFlagMask))
                    reason = fmt::format(
                        "flags: expected {:08X} got {:08X} (mask {:08X})", *entry.outputFlags & detFlagMask,
                        actualFlags & detFlagMask, detFlagMask);
            }
            if (reason.empty())
            {
                for (const auto& [addr, expected] : entry.outputMem)
                {
                    const auto actual = ctx.readMemory(addr, expected.size());
                    if (actual.size() < expected.size() || !std::equal(expected.begin(), expected.end(), actual.begin()))
                    {
                        reason = fmt::format(
                            "[{:X}]: expected {} got {}", addr, Utils::hexEncode({ expected.data(), expected.size() }),
                            Utils::hexEncode({ actual.data(), std::min(actual.size(), expected.size()) }));
                        break;
                    }
                }
            }
        }

        if (!reason.empty())
        {
            report.failureDetails.push_back(std::move(reason));
        }
    }

    return report;
}

static bool validateTests(
    const std::vector<ZydisMnemonic>& finalList, const ZydisMachineMode mode, const std::filesystem::path& outputPath,
    bool validateFull)
{
    std::size_t totalEntries = 0;
    std::size_t totalFailures = 0;
    std::size_t filesMissing = 0;
    std::size_t filesUnreadable = 0;
    bool executionAborted = false;
    std::mutex failureReportMtx;

    const auto badPathFor = [](std::filesystem::path file) {
        file.replace_extension(".bad");
        return file;
    };
    const auto markBad = [&](const std::filesystem::path& file) {
        std::error_code ec;
        std::filesystem::rename(file, badPathFor(file), ec);
    };
    const auto clearBad = [&](const std::filesystem::path& file) {
        std::error_code ec;
        std::filesystem::remove(badPathFor(file), ec);
    };

    Logging::ProgressReport _validating("Validating tests...");

    struct ValidationJob
    {
        ZydisMnemonic mnemonic{};
        std::filesystem::path filePath;
        std::vector<InstrTestGroup> groups;
        InstrStore instrStore;
        std::size_t entryCount = 0;
        std::size_t nextGroup = 0;
        std::size_t slot = 0;
        std::atomic<std::size_t> remaining{ 0 };
        std::atomic<std::size_t> entries{ 0 };
        std::atomic<std::size_t> failures{ 0 };
        std::vector<GroupReport> details;
    };

    constexpr std::size_t kMaxLoadedEntries = 500'000;

    std::mutex queueMtx;
    std::condition_variable queueCv;
    std::vector<ValidationJob*> queue;
    std::vector<std::unique_ptr<ValidationJob>> jobs;
    std::size_t loadedEntries = 0;
    bool loadDone = false;
    std::atomic<bool> abort = false;
    std::mutex totalsMtx;
    std::size_t filesLoaded = 0;

    std::thread loader([&] {
        for (std::size_t i = 0; i < finalList.size() && !abort.load(); ++i)
        {
            const auto mnemonic = finalList[i];
            const auto filePath = getPathForMnemonic(mnemonic, outputPath);
            if (!std::filesystem::exists(filePath))
            {
                Logging::println("Missing test data for mnemonic: {}", ZydisMnemonicGetString(mnemonic));
                std::lock_guard lock(totalsMtx);
                ++filesMissing;
                continue;
            }

            auto job = std::make_unique<ValidationJob>();
            job->mnemonic = mnemonic;
            job->filePath = filePath;
            if (!deserializeTestEntries(filePath, job->groups, job->instrStore))
            {
                Logging::error("Failed to deserialize test data for mnemonic: {}", ZydisMnemonicGetString(mnemonic));
                markBad(filePath);
                std::lock_guard lock(totalsMtx);
                ++filesUnreadable;
                continue;
            }

            for (const auto& group : job->groups)
                job->entryCount += group.entries.size();

            if (job->groups.empty())
            {
                clearBad(filePath);
                continue;
            }

            job->remaining.store(job->groups.size());

            std::unique_lock lock(queueMtx);
            queueCv.wait(lock, [&] {
                return abort.load() || loadedEntries == 0 || loadedEntries + job->entryCount <= kMaxLoadedEntries;
            });
            if (abort.load())
                break;
            loadedEntries += job->entryCount;
            job->slot = jobs.size();
            queue.push_back(job.get());
            jobs.push_back(std::move(job));
            Logging::updateProgress(i + 1, finalList.size());
            queueCv.notify_all();
        }

        std::lock_guard lock(queueMtx);
        loadDone = true;
        queueCv.notify_all();
    });

    const auto finishJob = [&](ValidationJob& job) {
        const auto entries = job.entries.load();
        const auto failures = job.failures.load();

        {
            std::lock_guard lock(totalsMtx);
            totalEntries += entries;
            totalFailures += failures;
            Logging::setTitleStatus(
                fmt::format("{}/{} | {}", ++filesLoaded, finalList.size(), ZydisMnemonicGetString(job.mnemonic)));

            if (failures != 0)
            {
                for (const auto& detail : job.details)
                {
                    Logging::error("  Failures for {}", detail.instructionText);
                    for (const auto& reason : detail.failureDetails)
                    {
                        Logging::error("    {}", reason);
                    }
                }
                Logging::error("[FAIL] {}: {}/{} entries mismatched", ZydisMnemonicGetString(job.mnemonic), failures, entries);
                markBad(job.filePath);
            }
            else
            {
                clearBad(job.filePath);
            }
        }

        std::unique_ptr<ValidationJob> finished;
        {
            std::lock_guard lock(queueMtx);
            loadedEntries -= job.entryCount;
            finished = std::move(jobs[job.slot]);
        }
        queueCv.notify_all();
    };

    std::vector<int> workerSlots(threadPool().size());
    parallelForEach(workerSlots, [&](int) {
        for (;;)
        {
            ValidationJob* jobPtr = nullptr;
            std::size_t groupIndex = 0;
            {
                std::unique_lock lock(queueMtx);
                queueCv.wait(lock, [&] { return abort.load() || !queue.empty() || loadDone; });
                if (abort.load() || queue.empty())
                    return;
                jobPtr = queue.front();
                groupIndex = jobPtr->nextGroup++;
                if (jobPtr->nextGroup >= jobPtr->groups.size())
                    queue.erase(queue.begin());
            }

            auto& job = *jobPtr;
            const auto& group = job.groups[groupIndex];
            job.entries += group.entries.size();

            auto report = validateTestEntries(mode, group, 20, validateFull);
            if (report.failed)
            {
                Logging::error("Aborted validation due to execution failure");
                markBad(job.filePath);
                {
                    std::lock_guard lock(totalsMtx);
                    executionAborted = true;
                }
                abort = true;
                queueCv.notify_all();
                return;
            }

            job.failures += report.failureDetails.size();

            if (!report.failureDetails.empty())
            {
                std::lock_guard lock(failureReportMtx);
                job.details.push_back(std::move(report));
            }

            if (job.remaining.fetch_sub(1) == 1)
                finishJob(job);
        }
    });

    {
        std::lock_guard lock(queueMtx);
        queueCv.notify_all();
    }
    loader.join();

    if (totalFailures != 0 || filesUnreadable != 0)
    {
        Logging::error(
            "Validation done: {} entries checked, {} mismatched, {} files missing, {} files unreadable", totalEntries,
            totalFailures, filesMissing, filesUnreadable);
    }
    else
    {
        Logging::println(
            "Validation done: {} entries checked, {} mismatched, {} files missing, {} files unreadable", totalEntries,
            totalFailures, filesMissing, filesUnreadable);
    }

    return totalFailures == 0 && filesUnreadable == 0 && !executionAborted;
}

static std::optional<Filter> buildFilter(
    const std::vector<std::string>& mnemonicNames, const std::vector<std::string>& isaNames,
    const std::vector<std::string>& categoryNames, const std::vector<std::string>& excludeNames)
{
    Filter filter;

    if (mnemonicNames.empty())
    {
        filter.mnemonics.set();
    }
    else
    {
        for (const auto& name : mnemonicNames)
        {
            const auto m = Utils::resolveMnemonic(name);
            if (!m)
            {
                Logging::println("Unknown mnemonic: {}", name);
                return std::nullopt;
            }
            filter.mnemonics.set(static_cast<std::size_t>(*m));
        }
    }

    if (isaNames.empty())
    {
        filter.isaExts.set();
    }
    else
    {
        for (const auto& name : isaNames)
        {
            const auto e = Utils::resolveIsaExt(name);
            if (!e)
            {
                Logging::println("Unknown ISA extension: {}", name);
                return std::nullopt;
            }
            filter.isaExts.set(static_cast<std::size_t>(*e));
        }
    }

    if (categoryNames.empty())
    {
        filter.categories.set();
    }
    else
    {
        for (const auto& name : categoryNames)
        {
            const auto c = Utils::resolveCategory(name);
            if (!c)
            {
                Logging::println("Unknown category: {}", name);
                return std::nullopt;
            }
            filter.categories.set(static_cast<std::size_t>(*c));
        }
    }

    for (const auto& name : excludeNames)
    {
        const auto m = Utils::resolveMnemonic(name);
        if (!m)
        {
            Logging::println("Unknown mnemonic (exclude): {}", name);
            return std::nullopt;
        }
        filter.mnemonics.reset(static_cast<std::size_t>(*m));
    }

    return filter;
}

namespace x86Tester
{
    int runGenerator(const GeneratorOptions& options)
    {
        setMaxThreads(options.maxThreads);

        const auto mode = ZydisMachineMode::ZYDIS_MACHINE_MODE_LONG_64;

        const auto& cpu = Cpuid::getCpuInfo();
        auto outputPath = options.outputPath;
        outputPath /= fmt::format("{}_f{}m{}s{}", cpu.name, cpu.family, cpu.model, cpu.stepping);
        if (!options.showList)
        {
            std::filesystem::create_directories(outputPath);
            Logging::setLogPath((outputPath / "x86Tester.log").string());
        }

        Logging::ProgressReport _run("x86Tester Run");

        const auto filter = buildFilter(options.mnemonicNames, options.isaNames, options.categoryNames, options.excludeNames);
        if (!filter)
            return EXIT_FAILURE;

        const auto finalList = Generator::buildMnemonicIndex(mode, *filter);

        if (options.showList)
        {
            for (const auto m : finalList)
                Logging::println("{}", ZydisMnemonicGetString(m));
            Logging::println("Total: {} mnemonics", finalList.size());
            return EXIT_SUCCESS;
        }

        Logging::println("Output directory: {}", outputPath.string());

        Generator::setStopOnImpossible(options.stopOnImpossible);

        const auto generated = options.validateOnly ? finalList : generateTests(finalList, mode, outputPath, options.force);

        bool validationOk = true;
        if (!options.skipValidation)
            validationOk = validateTests(finalList, mode, outputPath, options.validateFull);

        if (!validationOk)
        {
            Logging::warn(
                "\nValidation detected issues. Please open a new issue on\n"
                "https://github.com/BinPrey/x86Tester\n"
                "with the x86Tester.log file attached.\n");
        }

        Logging::stopTitleMonitor();

        return validationOk ? EXIT_SUCCESS : EXIT_FAILURE;
    }
} // namespace x86Tester
