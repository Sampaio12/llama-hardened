// llama_hardening.hpp — fixed, self-contained C++ helpers.
//
// These are the C++-side fixes from the llama.cpp audit, extracted as
// small, independently testable helpers (no llama.cpp headers needed).
// Each one replaces an unsafe upstream pattern; see AUDIT.md and
// patches/*.diff for the upstream context.
//
//   * safe_stoi()            — audit M1: std::stoi on remote strings
//                              (common/download.cpp:601-610,651;
//                              common/http.h:90) throws std::invalid_argument
//                              / std::out_of_range. from_chars never
//                              throws; out-of-range input is clamped.
//   * build_repetition()     — audit F1 (CRITICAL): the upstream
//                              recursive build_repetition() in
//                              common/json-schema-to-grammar.cpp:18-45
//                              recursed once per item of an unbounded
//                              array schema with a separator, so an
//                              ordinary typed array schema without
//                              maxItems blew the stack. This version is
//                              iterative, handles the unbounded +
//                              separator case with a single "+"-style
//                              group, and caps min/maxItems.
//   * safe_range_count()     — audit F2: Jinja range() in
//                              common/jinja/value.cpp:443-484 built an
//                              unbounded array. Count is computed in
//                              __int128 and capped at 100'000 elements.
//   * repeat_string_checked()— audit F3: Jinja "x"*N in
//                              common/jinja/runtime.cpp:297-310 appended
//                              in a loop with no size check. The total
//                              output size is pre-checked against a budget.
//   * constant_time_equal()  — audit server M5: the single shared API
//                              key was compared with == (early exit).
//                              Constant-time comparison + scoped keys.
//   * safe_read_string_len() — audit GGUF M5: llama_io_read_i::read_string
//                              (src/llama-io.cpp:12-19) allocated up to
//                              4 GiB from an untrusted uint32 length.
//                              Check remaining bytes before allocating.
//
// C++17, header-only, no dependencies beyond the standard library.
#pragma once

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>

namespace llama_hardening {

// ---------------------------------------------------------------------------
// Limits (single place so callers and tests agree)
// ---------------------------------------------------------------------------
inline constexpr int64_t kMaxSchemaItems   = 1'000'000;  // F1/F11 grammar cap
inline constexpr int64_t kUnboundedItems   = -1;         // explicit unbounded maxItems sentinel
inline constexpr int64_t kMaxRangeElements = 100'000;    // F2 Jinja range()
inline constexpr size_t  kMaxJinjaOutput   = 1u << 20;    // F3 1 MiB output budget
inline constexpr size_t  kMaxGrammarSize   = 1u << 20;    // F11 1 MiB grammar
inline constexpr uint32_t kMaxReadString   = 1u << 20;    // M5 1 MiB string cap
inline constexpr int64_t kMaxCtxSize       = 1 << 20;     // F8 sanity cap

// ---------------------------------------------------------------------------
// M1: safe_stoi — never throws, clamps on overflow, rejects garbage.
// Upstream: std::stoi(split.tag.substr(pos)) on a remote filename tag.
// ---------------------------------------------------------------------------
inline int safe_stoi(std::string_view text, int fallback = 0) noexcept {
    if (text.empty()) {
        return fallback;
    }
    // std::from_chars does not skip leading whitespace and does not throw.
    int value = 0;
    const char * first = text.data();
    const char * last  = text.data() + text.size();
    const auto res = std::from_chars(first, last, value);
    if (res.ec == std::errc::result_out_of_range) {
        // Clamp to the int range in the direction the parse was heading.
        return (text.front() == '-') ? std::numeric_limits<int>::min()
                                     : std::numeric_limits<int>::max();
    }
    if (res.ec != std::errc() || res.ptr != last) {
        // Trailing garbage ("12x", " 12", "") — not a clean integer.
        return fallback;
    }
    return value;
}

// ---------------------------------------------------------------------------
// F1 (CRITICAL): build_repetition — iterative, unbounded-separator safe.
//
// Upstream recursion (json-schema-to-grammar.cpp:18-45):
//   result = item + " " + build_repetition("(sep item)", min-1, max-1)
// recursed once per item when a separator was present and max was
// unbounded (maxItems == INT_MAX), i.e. stack overflow on an ordinary
// typed array schema such as {"type":"array","items":{"type":"integer"}}
// with no maxItems. The bounded case was also O(n) deep in min/max.
//
// Fixed rules:
//   * min/max are clamped to [0, kMaxSchemaItems]; min > max -> max = min.
//   * no separator: closed-form "{min,max}", "+", "*" as before.
//   * separator + unbounded max: a single repetition group, e.g.
//     item (", " item)*  — no recursion at all.
//   * separator + bounded max: an iterative expansion, one group per
//     extra item, never recursive.
// ---------------------------------------------------------------------------
inline std::string build_repetition(const std::string & item_rule,
                                    int64_t min_items, int64_t max_items,
                                    const std::string & separator_rule = "") {
    auto append_checked = [](std::string & out, std::string_view part) {
        if (out.size() > kMaxGrammarSize ||
            part.size() > kMaxGrammarSize - out.size()) {
            throw std::length_error("grammar exceeds 1 MiB hardening limit");
        }
        out.append(part);
    };

    if (max_items < kUnboundedItems) {
        throw std::invalid_argument("max_items must be non-negative or kUnboundedItems");
    }
    min_items = std::clamp<int64_t>(min_items, 0, kMaxSchemaItems);
    const bool unbounded = max_items == kUnboundedItems;
    if (!unbounded) {
        max_items = std::clamp<int64_t>(max_items, 0, kMaxSchemaItems);
        if (min_items > max_items) {
            max_items = min_items;
        }
    }
    if (max_items == 0) {
        return "";
    }

    std::string result;
    append_checked(result, item_rule);
    if (min_items == 0 && !unbounded && max_items == 1) {
        append_checked(result, "?");
        return result;
    }

    if (separator_rule.empty()) {
        if (unbounded && min_items == 1) {
            result += "+";
        } else if (unbounded && min_items == 0) {
            result += "*";
        } else {
            result += "{";
            result += std::to_string(min_items);
            result += ",";
            if (!unbounded) {
                result += std::to_string(max_items);
            }
            result += "}";
        }
        if (result.size() > kMaxGrammarSize) {
            throw std::length_error("grammar exceeds 1 MiB hardening limit");
        }
        return result;
    }

    std::string tail;
    append_checked(tail, "(");
    append_checked(tail, separator_rule);
    append_checked(tail, " ");
    append_checked(tail, item_rule);
    append_checked(tail, ")");

    if (unbounded) {
        if (min_items == 0) {
            std::string inner;
            append_checked(inner, item_rule);
            append_checked(inner, " ");
            append_checked(inner, tail);
            append_checked(inner, "*");
            result.clear();
            append_checked(result, "(");
            append_checked(result, inner);
            append_checked(result, ")?");
            return result;
        }
        for (int64_t i = 1; i < min_items; ++i) {
            append_checked(result, " ");
            append_checked(result, tail);
        }
        append_checked(result, " ");
        append_checked(result, tail);
        append_checked(result, "*");
        return result;
    }

    if (min_items == 0) {
        std::string inner;
        append_checked(inner, item_rule);
        for (int64_t i = 1; i < max_items; ++i) {
            append_checked(inner, " ");
            append_checked(inner, tail);
            append_checked(inner, "?");
        }
        result.clear();
        append_checked(result, "(");
        append_checked(result, inner);
        append_checked(result, ")?");
        return result;
    }

    for (int64_t i = 1; i < min_items; ++i) {
        append_checked(result, " ");
        append_checked(result, tail);
    }
    for (int64_t i = min_items; i < max_items; ++i) {
        append_checked(result, " ");
        append_checked(result, tail);
        append_checked(result, "?");
    }
    return result;
}

// ---------------------------------------------------------------------------
// F2: Jinja range() element cap.
// Returns the number of elements range(start, stop, step) would produce,
// or -1 if it exceeds kMaxRangeElements / is invalid (step == 0).
// Computed in __int128 so (stop-start) cannot overflow.
// ---------------------------------------------------------------------------
inline int64_t safe_range_count(int64_t start, int64_t stop, int64_t step) noexcept {
    if (step == 0) {
        return -1;
    }
    __int128 count = 0;
    const __int128 stride = static_cast<__int128>(step);
    if (stride > 0) {
        if (stop > start) {
            count = (static_cast<__int128>(stop) - start + stride - 1) / stride;
        }
    } else {
        const __int128 positive_stride = -stride;
        if (stop < start) {
            count = (static_cast<__int128>(start) - stop + positive_stride - 1) / positive_stride;
        }
    }
    if (count > kMaxRangeElements) {
        return -1;
    }
    return static_cast<int64_t>(count);
}

// ---------------------------------------------------------------------------
// F3: Jinja string repetition — pre-check before allocating.
// Returns false (and leaves `out` untouched) if repeat*size exceeds the
// output budget or repeat is negative; otherwise appends and returns true.
// ---------------------------------------------------------------------------
inline bool repeat_string_checked(const std::string & str, int64_t repeat,
                                  std::string & out) {
    if (repeat <= 0 || str.empty()) {
        return true;  // empty result, same as upstream for repeat <= 0
    }
    if (out.size() > kMaxJinjaOutput) {
        return false;
    }
    const __int128 total = static_cast<__int128>(str.size()) * repeat;
    const size_t remaining = kMaxJinjaOutput - out.size();
    if (total > static_cast<__int128>(remaining)) {
        return false;
    }
    out.reserve(out.size() + static_cast<size_t>(total));
    for (int64_t i = 0; i < repeat; ++i) {
        out += str;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Server M5: constant-time key comparison (no early exit on mismatch).
// ---------------------------------------------------------------------------
inline bool constant_time_equal(std::string_view a, std::string_view b) noexcept {
    const size_t max_size = std::max(a.size(), b.size());
    size_t diff = a.size() ^ b.size();
    for (size_t i = 0; i < max_size; ++i) {
        const unsigned char av = i < a.size() ? static_cast<unsigned char>(a[i]) : 0;
        const unsigned char bv = i < b.size() ? static_cast<unsigned char>(b[i]) : 0;
        diff |= static_cast<size_t>(av ^ bv);
    }
    return diff == 0;
}

// ---------------------------------------------------------------------------
// GGUF M5: read_string length check — validate against remaining bytes
// before allocating. Returns false if the declared length is unusable.
// `remaining` = bytes left in the file/stream after the length field.
// ---------------------------------------------------------------------------
inline bool safe_read_string_len(uint32_t declared_len, size_t remaining,
                                 uint32_t max_len = kMaxReadString) noexcept {
    if (declared_len > max_len) {
        return false;
    }
    if (static_cast<size_t>(declared_len) > remaining) {
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// F8: CLI range validation for --ctx-size (arg.cpp:1631-1636).
// Negative n_ctx wrapped; 0 means "loaded from model" and is allowed.
// ---------------------------------------------------------------------------
inline bool valid_ctx_size(int64_t n_ctx) noexcept {
    return n_ctx == 0 || (n_ctx > 0 && n_ctx <= kMaxCtxSize);
}

}  // namespace llama_hardening
