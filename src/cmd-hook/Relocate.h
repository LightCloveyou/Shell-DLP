#pragma once
#include <Zydis/Zydis.h>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <vector>

namespace bootstrap {
using Bytes = std::vector<uint8_t>;
inline int32_t rel32(uint64_t fromNext, uint64_t to) {
    const auto d = static_cast<int64_t>(to) - static_cast<int64_t>(fromNext);
    if (d < INT32_MIN || d > INT32_MAX)
        throw std::runtime_error("rel32 out of range");
    return static_cast<int32_t>(d);
}
inline void append32(Bytes& b, int32_t v) {
    const auto p = reinterpret_cast<const uint8_t*>(&v);
    b.insert(b.end(), p, p + 4);
}
inline void jump(Bytes& b, uint64_t address, uint64_t target) {
    b.push_back(0xe9);
    append32(b, rel32(address + b.size() + 4, target));
}
struct Prologue {
    Bytes original;
    std::vector<ZydisDecodedInstruction> instructions;
    explicit Prologue(const Bytes& input) {
        ZydisDecoder decoder;
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        size_t offset = 0;
        while (offset < 5) {
            ZydisDecodedInstruction ins{};
            if (offset >= input.size() || !ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(
                                              &decoder, nullptr, input.data() + offset, input.size() - offset, &ins)))
                throw std::runtime_error("entry instruction decode failed");
            // This bootstrap intentionally supports length-preserving relocation only.
            // Never silently copy short branches, loop/jrcxz, or early returns.
            if (ins.meta.category == ZYDIS_CATEGORY_RET)
                throw std::runtime_error("early RET at entry");
            for (auto& imm : ins.raw.imm)
                if (imm.is_relative && imm.size != 32)
                    throw std::runtime_error("entry short branch needs a different bootstrap profile");
            instructions.push_back(ins);
            offset += ins.length;
        }
        original.assign(input.begin(), input.begin() + offset);
    }
    Bytes relocate(uint64_t source, uint64_t destination) const {
        Bytes result = original;
        size_t offset = 0;
        for (const auto& ins : instructions) {
            auto fix = [&](unsigned field, int64_t old, bool branch) {
                uint64_t target = source + offset + ins.length + old;
                if (target >= source && target < source + original.size()) {
                    if (!branch)
                        throw std::runtime_error("RIP-relative data overlaps overwritten entry");
                    size_t boundary = 0;
                    bool valid = false;
                    for (auto& i : instructions) {
                        if (source + boundary == target)
                            valid = true;
                        boundary += i.length;
                    }
                    if (!valid)
                        throw std::runtime_error("branch into middle of instruction");
                    target = destination + (target - source);
                }
                auto d = rel32(destination + offset + ins.length, target);
                std::memcpy(result.data() + offset + field, &d, sizeof(d));
            };
            // mod=00,r/m=101 in 64-bit address mode denotes RIP-relative memory.
            if ((ins.attributes & ZYDIS_ATTRIB_HAS_MODRM) && ins.address_width == 64 && ins.raw.modrm.mod == 0 &&
                ins.raw.modrm.rm == 5) {
                if (ins.raw.disp.size != 32)
                    throw std::runtime_error("unexpected RIP displacement");
                fix(ins.raw.disp.offset, ins.raw.disp.value, false);
            }
            for (auto& imm : ins.raw.imm)
                if (imm.is_relative)
                    fix(imm.offset, imm.value.s, true);
            offset += ins.length;
        }
        jump(result, destination, source + original.size());
        return result;
    }
};
} // namespace bootstrap
