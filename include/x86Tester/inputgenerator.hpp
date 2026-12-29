#pragma once

#include <array>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <random>
#include <sfl/small_vector.hpp>
#include <span>
#include <utility>
#include <vector>
#include <xmmintrin.h>

namespace x86Tester::Generator
{
    namespace Detail
    {
        template<typename T> static std::vector<std::vector<std::uint8_t>> generateIntegers()
        {
            std::vector<T> numbers;

            // Add first 64 numbers, important for shifts and rotates.
            for (T i = 1; i < 64; i++)
            {
                numbers.push_back(i);
            }

            numbers.push_back(0);

            // Add all bits set.
            {
                T value{};
                for (std::size_t i = 0; i < sizeof(T) * 8; i++)
                {
                    value |= T{ 1 } << i;
                }
                numbers.push_back(value);
            }

            // Add with single bit set.
            {
                for (std::size_t i = 0; i < sizeof(T) * 8; i++)
                {
                    T value{};
                    value |= T{ 1 } << i;
                    numbers.push_back(value);
                }
            }

            // Add with single bit cleared (all bits set except one), e.g. signed MAX, needed to
            // trigger single-operand overflow such as INC of the largest positive value.
            {
                for (std::size_t i = 0; i < sizeof(T) * 8; i++)
                {
                    T value = ~T{ 0 };
                    value &= ~(T{ 1 } << i);
                    numbers.push_back(value);
                }
            }

            // Add with every 3. bit set.
            {
                T value{};
                for (std::size_t i = 0; i < sizeof(T) * 8; i += 3)
                {
                    value |= T{ 1 } << i;
                }
                numbers.push_back(value);
            }

            // Add with every 4. bit set.
            {
                T value{};
                for (std::size_t i = 0; i < sizeof(T) * 8; i += 3)
                {
                    value |= T{ 1 } << i;
                }
                numbers.push_back(value);
            }

            // Add numbers with 2 bits set with 1 bit spacing.
            {
                T value{};
                for (std::size_t i = 0; i < sizeof(T) * 8; i += 3)
                {
                    value |= T{ 1 } << i;
                    value |= T{ 1 } << (i + 1);
                }
                numbers.push_back(value);
            }

            // Add numbers with 2 bits set with 2 bits spacing.
            {
                T value{};
                for (std::size_t i = 0; i < sizeof(T) * 8; i += 4)
                {
                    value |= T{ 1 } << i;
                    value |= T{ 1 } << (i + 1);
                }
                numbers.push_back(value);
            }

            // Add numbers with 3 bits set.
            {
                T value{};
                for (std::size_t i = 0; i < sizeof(T) * 8; i += 4)
                {
                    value |= T{ 1 } << i;
                    value |= T{ 1 } << (i + 1);
                    value |= T{ 1 } << (i + 2);
                }
                numbers.push_back(value);
            }

            // Add numbers with 2 bits set and 1 bit unset.
            {
                T value{};
                for (std::size_t i = 0; i < sizeof(T) * 8; i += 4)
                {
                    value |= T{ 1 } << i;
                    value |= T{ 1 } << (i + 2);
                }
                numbers.push_back(value);
            }

            if constexpr (sizeof(T) >= 2)
            {
                // Add numbers with single byte fully set.
                {
                    for (std::size_t i = 0; i < sizeof(T); i++)
                    {
                        T num{ 0xFF };
                        num <<= i * 8;
                        numbers.push_back(num);
                    }
                }

                // Add numbers with all bits set except for specific byte.
                {
                    for (std::size_t i = 0; i < sizeof(T); i++)
                    {
                        T num = ~T{ 0 };
                        // Clear the byte.
                        num &= ~(T{ 0xFF } << (i * 8));
                        numbers.push_back(num);
                    }
                }
            }

            if constexpr (sizeof(T) >= 8)
            {
                std::mt19937_64 prng{ 1 };

                // Generate random floating point numbers.
                {
                    std::uniform_real_distribution<double> dist(0.0f, 1.0f);
                    for (size_t i = 0; i < 64; i++)
                    {
                        double value = dist(prng);
                        numbers.push_back(std::bit_cast<std::int64_t>(value));
                    }
                }
            }

            for (T i = 1; i < 16; i++)
            {
                numbers.push_back(i);
                numbers.push_back(-i);
            }

            for (size_t i = 0, maxNum = numbers.size(); i < maxNum; i++)
            {
                auto num = numbers[i];
                if (num == 0)
                    continue;
                if (num == -1)
                    continue;

                for (size_t rot = 1; rot < 4; rot++)
                {
                    num = (num << 8) | (num >> (sizeof(T) * 8 - 8));
                    numbers.push_back(num);
                }
            }

            // Make unique.
            std::sort(numbers.begin(), numbers.end());
            numbers.erase(std::unique(numbers.begin(), numbers.end()), numbers.end());

            // Convert.
            auto res = std::vector<std::vector<std::uint8_t>>{};
            res.reserve(numbers.size());

            for (auto num : numbers)
            {
                std::vector<std::uint8_t> bytes(sizeof(T));
                std::memcpy(bytes.data(), &num, sizeof(T));
                res.push_back(std::move(bytes));
            }

            return res;
        }

        static std::vector<std::vector<std::uint8_t>> generateVecNumbers(std::size_t byteSize)
        {
            const std::size_t bitSize = byteSize * 8;
            std::vector<std::vector<std::uint8_t>> res;

            // All bits set.
            {
                std::vector<std::uint8_t> bytes(byteSize, 0xFF);
                res.push_back(std::move(bytes));
            }

            // Sign bit set in each lane (8/16/32/64-bit) - the signed minimum per lane, needed
            // for results like PMADDWD reaching 2^31 only when both words are -32768.
            for (const std::size_t laneBits : { std::size_t{ 8 }, std::size_t{ 16 }, std::size_t{ 32 }, std::size_t{ 64 } })
            {
                std::vector<std::uint8_t> bytes(byteSize, 0);
                for (std::size_t bit = laneBits - 1; bit < bitSize; bit += laneBits)
                    bytes[bit / 8] |= static_cast<std::uint8_t>(1u << (bit % 8));
                res.push_back(std::move(bytes));
            }

            // Low qword set to each small count (0-63): exercises every variable shift amount,
            // including the self-shift case where the count and shifted data are one register.
            for (std::uint64_t c = 0; c <= 63; ++c)
            {
                std::vector<std::uint8_t> bytes(byteSize, 0);
                std::memcpy(bytes.data(), &c, sizeof(c));
                res.push_back(std::move(bytes));
            }

            // Small count broadcast to every 32-bit lane, then every 64-bit lane: per-lane
            // variable shifts (e.g. vpsllvd/vpsllvq by a register equal to the data) need each
            // lane, not just the low one, to take each small count.
            for (std::uint32_t c = 0; c <= 31; ++c)
            {
                std::vector<std::uint8_t> bytes(byteSize, 0);
                for (std::size_t lane = 0; lane < byteSize / 4; ++lane)
                    std::memcpy(bytes.data() + lane * 4, &c, sizeof(c));
                res.push_back(std::move(bytes));
            }
            for (std::uint64_t c = 0; c <= 63; ++c)
            {
                std::vector<std::uint8_t> bytes(byteSize, 0);
                for (std::size_t lane = 0; lane < byteSize / 8; ++lane)
                    std::memcpy(bytes.data() + lane * 8, &c, sizeof(c));
                res.push_back(std::move(bytes));
            }

            for (std::size_t range = 0; range < bitSize / 32; ++range)
            {
                std::vector<std::uint8_t> bytes(byteSize, 0);
                for (std::size_t i = range * 32; i < range * 32 + 32; i++)
                {
                    bytes[i / 8] |= 1 << (i % 8);
                }
                res.push_back(std::move(bytes));
            }

            // Every second bit set.
            {
                std::vector<std::uint8_t> bytes(byteSize, 0);
                for (std::size_t i = 0; i < bitSize; i += 2)
                {
                    bytes[i / 8] |= 1 << (i % 8);
                }
                res.push_back(std::move(bytes));
            }

            // Special values.
            {
                std::vector<std::uint8_t> bytes(byteSize, 0);

                const std::uint64_t val = 0xFFFFFFFFFF8000FF;

                std::memcpy(bytes.data(), &val, sizeof(val));

                res.push_back(bytes);
            }

            // Random floats.
            {
                std::mt19937_64 prng{ 1 };
                std::uniform_real_distribution<float> dist(-99999.0f, 99999.0f);
                for (size_t i = 0; i < 64; i++)
                {
                    std::vector<std::uint8_t> bytes(byteSize);

                    for (std::size_t lane = 0; lane < byteSize / 4; ++lane)
                    {
                        const float v = dist(prng);
                        std::memcpy(bytes.data() + lane * 4, &v, sizeof(v));
                    }

                    res.push_back(std::move(bytes));
                }
            }

            for (std::uint32_t a0 = 0; a0 < 4; a0++)
            {
                for (std::uint32_t b0 = 0; b0 < 4; b0++)
                {
                    for (std::uint32_t c0 = 0; c0 < 4; c0++)
                    {
                        for (std::uint32_t d0 = 0; d0 < 4; d0++)
                        {
                            std::vector<std::uint8_t> bytes(byteSize);

                            const std::uint32_t val[4] = { a0 * 9, b0 * 2147483647, c0 * 3, d0 * 9 };

                            for (std::size_t lane = 0; lane < byteSize / 4; ++lane)
                                std::memcpy(bytes.data() + lane * 4, &val[lane % 4], sizeof(std::uint32_t));

                            res.push_back(std::move(bytes));
                        }
                    }
                }
            }

            // Remove duplicates.
            std::sort(res.begin(), res.end());
            res.erase(std::unique(res.begin(), res.end()), res.end());

            return res;
        }

        static std::vector<std::vector<std::uint8_t>> generateXmmNumbers()
        {
            return generateVecNumbers(16);
        }

        template<std::size_t TBitSize> std::vector<std::vector<std::uint8_t>> generateNumbers()
        {
            if constexpr (TBitSize == 8)
            {
                return generateIntegers<std::int8_t>();
            }
            else if constexpr (TBitSize == 16)
            {
                return generateIntegers<std::int16_t>();
            }
            else if constexpr (TBitSize == 32)
            {
                return generateIntegers<std::int32_t>();
            }
            else if constexpr (TBitSize == 64)
            {
                return generateIntegers<std::int64_t>();
            }
            else if constexpr (TBitSize == 128)
            {
                return generateXmmNumbers();
            }
            else
            {
                static_assert(TBitSize == 0, "Unsupported bit size");
            }
        }

        inline std::vector<std::uint8_t> doubleToExtended80(double d)
        {
            std::uint64_t bits{};
            std::memcpy(&bits, &d, sizeof(bits));
            const std::uint64_t sign = (bits >> 63) & 1;
            const std::uint64_t exp = (bits >> 52) & 0x7FF;
            const std::uint64_t frac = bits & 0xFFFFFFFFFFFFFull;

            std::uint64_t mant{};
            std::uint16_t eexp{};
            if (exp == 0)
            {
                eexp = 0;
                mant = 0;
            }
            else if (exp == 0x7FF)
            {
                eexp = 0x7FFF;
                mant = 0x8000000000000000ull | (frac << 11);
            }
            else
            {
                eexp = static_cast<std::uint16_t>(exp - 1023 + 16383);
                mant = 0x8000000000000000ull | (frac << 11);
            }

            const std::uint16_t hi = static_cast<std::uint16_t>(eexp | (sign << 15));
            std::vector<std::uint8_t> bytes(10);
            std::memcpy(bytes.data(), &mant, sizeof(mant));
            std::memcpy(bytes.data() + 8, &hi, sizeof(hi));
            return bytes;
        }

        static std::vector<std::vector<std::uint8_t>> generateExtended80()
        {
            std::vector<std::vector<std::uint8_t>> res;

            constexpr double vals[] = {
                0.0, 1.0, -1.0, 0.5, -0.5, 0.25, 0.75, -0.75, 2.0, -2.0, 3.14159265358979, 2.71828182845905,
                1e10, 1e-10, 1e100, 1e-100, 0.9999999, -0.9999999,
            };
            for (const double d : vals)
                res.push_back(doubleToExtended80(d));

            // Single-bit-set patterns and the extremes.
            for (std::size_t i = 0; i < 80; ++i)
            {
                std::vector<std::uint8_t> b(10, 0);
                b[i / 8] |= static_cast<std::uint8_t>(1u << (i % 8));
                res.push_back(std::move(b));
            }
            res.push_back(std::vector<std::uint8_t>(10, 0xFF));
            res.push_back(std::vector<std::uint8_t>(10, 0x00));

            const auto raw80 = [](std::uint64_t mant, std::uint16_t hi) {
                std::vector<std::uint8_t> b(10);
                std::memcpy(b.data(), &mant, 8);
                std::memcpy(b.data() + 8, &hi, 2);
                return b;
            };
            res.push_back(raw80(0x8000000000000000ull, 0x7FFF));
            res.push_back(raw80(0x8000000000000000ull, 0xFFFF));
            res.push_back(raw80(0x8000000000000001ull, 0x7FFF));
            res.push_back(raw80(0x8000000000000001ull, 0xFFFF));
            res.push_back(raw80(0xFFFFFFFFFFFFFFFFull, 0x7FFE));
            res.push_back(raw80(0xFFFFFFFFFFFFFFFFull, 0xFFFE));

            std::sort(res.begin(), res.end());
            res.erase(std::unique(res.begin(), res.end()), res.end());
            return res;
        }

        static const auto kMagicNumbers8b = generateIntegers<std::int8_t>();

        static const auto kMagicNumbers16b = generateIntegers<std::int16_t>();

        static const auto kMagicNumbers32b = generateIntegers<std::int32_t>();

        static const auto kMagicNumbers64b = generateIntegers<std::int64_t>();

        static const auto kMagicNumbers128b = generateXmmNumbers();

        static const auto kMagicNumbers256b = generateVecNumbers(32);

        static const auto kMagicNumbers512b = generateVecNumbers(64);

        static const auto kMagicNumbers80b = generateExtended80();

        static std::vector<std::vector<std::uint8_t>> generateX87ControlWords()
        {
            std::vector<std::vector<std::uint8_t>> res;
            const auto push = [&](std::uint16_t cw) {
                std::vector<std::uint8_t> b(2);
                std::memcpy(b.data(), &cw, 2);
                res.push_back(std::move(b));
            };
            for (const std::uint16_t pc : { std::uint16_t{ 0 }, std::uint16_t{ 2 }, std::uint16_t{ 3 } })
                for (std::uint16_t rc = 0; rc < 4; ++rc)
                    push(static_cast<std::uint16_t>(0x007F | (pc << 8) | (rc << 10)));
            return res;
        }

        static const auto kX87ControlWords = generateX87ControlWords();

        static std::vector<std::vector<std::uint8_t>> generateX87ControlWordsAll()
        {
            std::vector<std::uint16_t> values = { 0x0000, 0xFFFF, 0x037F, 0x027F, 0x007F, 0x0C7F, 0x1F3F, 0x0040 };
            for (std::uint16_t bit = 0; bit < 16; ++bit)
            {
                values.push_back(static_cast<std::uint16_t>(1u << bit));
                values.push_back(static_cast<std::uint16_t>(0xFFFFu & ~(1u << bit)));
                values.push_back(static_cast<std::uint16_t>(0x037Fu ^ (1u << bit)));
            }
            std::sort(values.begin(), values.end());
            values.erase(std::unique(values.begin(), values.end()), values.end());

            std::vector<std::vector<std::uint8_t>> res;
            for (const auto v : values)
            {
                std::vector<std::uint8_t> b(2);
                std::memcpy(b.data(), &v, 2);
                res.push_back(std::move(b));
            }
            return res;
        }

        static const auto kX87ControlWordsAll = generateX87ControlWordsAll();

        static std::vector<std::vector<std::uint8_t>> generateMxcsrValues()
        {
            std::vector<std::uint32_t> values = { 0x0000, 0xFFFF, 0x1F80, 0x3F80, 0x5F80, 0x7F80, 0x9FC0, 0xFFC0, 0x003F };
            for (std::uint32_t bit = 0; bit < 16; ++bit)
            {
                values.push_back(1u << bit);
                values.push_back(0xFFFFu & ~(1u << bit));
                values.push_back(0x1F80u ^ (1u << bit));
            }
            std::sort(values.begin(), values.end());
            values.erase(std::unique(values.begin(), values.end()), values.end());

            std::vector<std::vector<std::uint8_t>> res;
            for (const auto v : values)
            {
                std::vector<std::uint8_t> b(4);
                std::memcpy(b.data(), &v, 4);
                res.push_back(std::move(b));
            }
            return res;
        }

        static const auto kMxcsrValues = generateMxcsrValues();

        static std::vector<std::vector<std::uint8_t>> generateMxcsrLoadValues()
        {
            auto res = generateMxcsrValues();
            for (const std::uint32_t v : { 0x00011F80u, 0x00021F80u, 0x80001F80u, 0x00010000u, 0xFFFF1F80u, 0xFFFFFFFFu })
            {
                std::vector<std::uint8_t> b(4);
                std::memcpy(b.data(), &v, 4);
                res.push_back(std::move(b));
            }
            return res;
        }

        static const auto kMxcsrLoadValues = generateMxcsrLoadValues();

    } // namespace Detail

    struct CpuidSweep
    {
        std::vector<std::pair<std::uint32_t, std::uint32_t>> pairs;
        std::size_t index = 0;

        bool exhausted() const
        {
            return index >= pairs.size();
        }
        std::uint32_t leaf() const
        {
            return index < pairs.size() ? pairs[index].first : 0;
        }
        std::uint32_t subleaf() const
        {
            return index < pairs.size() ? pairs[index].second : 0;
        }
        void advance()
        {
            if (index < pairs.size())
                ++index;
        }
    };

    class InputGenerator
    {
        mutable sfl::small_vector<uint8_t, 8> _data{};
        std::mt19937_64& _prng;

        CpuidSweep* _cpuid = nullptr;
        int _cpuidField = 0;
        bool _cpuidPrimary = false;

        const std::vector<std::vector<std::uint8_t>>* _fixedValues = nullptr;
        std::size_t _fixedIndex = 0;

        enum class Strategy
        {
            reset,
            flipRandomBit,
            magicNumbers,
            /*
            bitWalk,
            allOnes,
            incremental,
            */
            end,
        };

        Strategy _strategy{};
        size_t _bitIndex{};
        size_t _maxBits{};
        size_t _counter{};

    public:
        InputGenerator(size_t maxBits, std::mt19937_64& prng)
            : _prng(prng)
            , _maxBits(maxBits)
        {
            _data.resize((maxBits + 7) / 8);
            // Make sure we have an initial value.
            advanceStrategy();
            advance();
        }

        InputGenerator(CpuidSweep* sweep, int field, bool primary, std::mt19937_64& prng)
            : _prng(prng)
            , _cpuid(sweep)
            , _cpuidField(field)
            , _cpuidPrimary(primary)
        {
            _maxBits = 32;
            _data.resize(4);
        }

        InputGenerator(const std::vector<std::vector<std::uint8_t>>* values, std::mt19937_64& prng)
            : _prng(prng)
            , _fixedValues(values)
        {
            _maxBits = values->empty() ? 0 : values->front().size() * 8;
            _data.resize((_maxBits + 7) / 8);
        }

        bool isFixed() const
        {
            return _fixedValues != nullptr;
        }

        void reset()
        {
            _strategy = Strategy::reset;
            _bitIndex = 0;
            _counter = 0;
            std::fill(_data.begin(), _data.end(), 0);
        }

        std::span<const uint8_t> current() const
        {
            if (_cpuid != nullptr)
            {
                const std::uint32_t v = _cpuidField == 0 ? _cpuid->leaf() : _cpuid->subleaf();
                std::memcpy(_data.data(), &v, sizeof(v));
            }
            else if (_fixedValues != nullptr && !_fixedValues->empty())
            {
                const auto& v = (*_fixedValues)[_fixedIndex % _fixedValues->size()];
                return std::span<const uint8_t>(v.data(), v.size());
            }
            return _data;
        }

        bool advance()
        {
            if (_cpuid != nullptr)
            {
                if (_cpuidPrimary)
                    _cpuid->advance();
                return false;
            }

            if (_fixedValues != nullptr)
            {
                ++_fixedIndex;
                return _fixedIndex < _fixedValues->size();
            }

            switch (_strategy)
            {
                case Strategy::reset:
                    reset();
                    advanceStrategy();
                    return true;
                case Strategy::magicNumbers:
                    return advanceMagicNumbers();
                case Strategy::flipRandomBit:
                    return advanceRandomFlip();
                /*
                case Strategy::bitWalk:
                    return advanceBitWalk();
                case Strategy::allOnes:
                    return advanceAllOnes();
                case Strategy::incremental:
                    return advanceIncremental();
                */
                default:
                    return false;
            }
        }

    private:
        void setStrategy(Strategy strategy)
        {
            _strategy = strategy;
            _bitIndex = 0;
            _counter = 0;
        }

        bool advanceStrategy()
        {
            auto nextStrat = static_cast<Strategy>(static_cast<int>(_strategy) + 1);
            if (nextStrat == Strategy::end)
            {
                setStrategy(Strategy::reset);
                return false;
            }

            setStrategy(nextStrat);
            return true;
        }

        bool advanceBitWalk()
        {
            if (_bitIndex > 0)
                _data[(_bitIndex - 1) / 8] = 0;

            _data[_bitIndex / 8] = 1 << (_bitIndex % 8);
            _bitIndex++;

            if (_bitIndex >= _maxBits)
            {
                return advanceStrategy();
            }

            return true;
        }

        bool advanceRandomFlip()
        {
            std::uniform_int_distribution<size_t> dist(0, _maxBits - 1);

            const auto bitIndex = dist(_prng);
            const auto byteIndex = bitIndex / 8;
            const auto bitMask = 1 << (bitIndex % 8);

            _data[byteIndex] ^= bitMask;

            if (++_counter >= _maxBits)
            {
                return advanceStrategy();
            }

            return true;
        }

        bool advanceAllOnes()
        {
            std::fill(_data.begin(), _data.end(), 0xFF);

            return advanceStrategy();
        }

        bool advanceMagicNumbers()
        {
            bool nextStrat = false;

            if (_maxBits == 1)
            {
                const auto value = _counter & 1;
                if (++_counter >= 2)
                    nextStrat = true;

                _data[0] = value;
            }
            else if (_maxBits == 8)
            {
                const auto valueBytes = Detail::kMagicNumbers8b[_counter % std::size(Detail::kMagicNumbers8b)];
                if (++_counter >= std::size(Detail::kMagicNumbers8b))
                    nextStrat = true;

                std::copy(valueBytes.begin(), valueBytes.end(), _data.begin());
            }
            else if (_maxBits == 16)
            {
                const auto valueBytes = Detail::kMagicNumbers16b[_counter % std::size(Detail::kMagicNumbers16b)];
                if (++_counter >= std::size(Detail::kMagicNumbers16b))
                    nextStrat = true;

                std::copy(valueBytes.begin(), valueBytes.end(), _data.begin());
            }
            else if (_maxBits == 32)
            {
                const auto valueBytes = Detail::kMagicNumbers32b[_counter % std::size(Detail::kMagicNumbers32b)];
                if (++_counter >= std::size(Detail::kMagicNumbers32b))
                    nextStrat = true;

                std::copy(valueBytes.begin(), valueBytes.end(), _data.begin());
            }
            else if (_maxBits == 64)
            {
                const auto valueBytes = Detail::kMagicNumbers64b[_counter % std::size(Detail::kMagicNumbers64b)];
                if (++_counter >= std::size(Detail::kMagicNumbers64b))
                    nextStrat = true;

                std::copy(valueBytes.begin(), valueBytes.end(), _data.begin());
            }
            else if (_maxBits == 128)
            {
                const auto valueBytes = Detail::kMagicNumbers128b[_counter % std::size(Detail::kMagicNumbers128b)];
                if (++_counter >= std::size(Detail::kMagicNumbers128b))
                    nextStrat = true;

                std::copy(valueBytes.begin(), valueBytes.end(), _data.begin());
            }
            else if (_maxBits == 256)
            {
                const auto& valueBytes = Detail::kMagicNumbers256b[_counter % std::size(Detail::kMagicNumbers256b)];
                if (++_counter >= std::size(Detail::kMagicNumbers256b))
                    nextStrat = true;

                std::copy(valueBytes.begin(), valueBytes.end(), _data.begin());
            }
            else if (_maxBits == 512)
            {
                const auto& valueBytes = Detail::kMagicNumbers512b[_counter % std::size(Detail::kMagicNumbers512b)];
                if (++_counter >= std::size(Detail::kMagicNumbers512b))
                    nextStrat = true;

                std::copy(valueBytes.begin(), valueBytes.end(), _data.begin());
            }
            else if (_maxBits == 80)
            {
                const auto valueBytes = Detail::kMagicNumbers80b[_counter % std::size(Detail::kMagicNumbers80b)];
                if (++_counter >= std::size(Detail::kMagicNumbers80b))
                    nextStrat = true;

                std::copy(valueBytes.begin(), valueBytes.end(), _data.begin());
            }
            else
            {
                assert(false);
            }

            if (nextStrat)
            {
                return advanceStrategy();
            }

            return true;
        }

        bool advanceIncremental()
        {
            for (size_t i = 0; i < _data.size(); ++i)
            {
                if (++_data[i] != 0)
                    return true; // No overflow in this byte, continue incrementing

                // Overflow to the next byte
            }

            // Reached max value, reset and switch strategy
            return advanceStrategy();
        }
    };

} // namespace x86Tester::Generator