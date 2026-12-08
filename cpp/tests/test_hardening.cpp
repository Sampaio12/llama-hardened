// test_hardening.cpp — exercises llama_hardening.hpp helpers.
// Build:  g++ -std=c++17 -Wall -Wextra -I../include test_hardening.cpp -o test_hardening
// Run:    ./test_hardening
// No llama.cpp code is compiled here — only the new header.
#include "llama_hardening.hpp"

#include <cassert>
#include <iostream>
#include <limits>
#include <string>

using namespace llama_hardening;

static int failures = 0;
#define CHECK(cond) do { \
    if (!(cond)) { ++failures; std::cerr << "FAIL line " << __LINE__ << ": " #cond "\n"; } \
} while (0)

int main() {
    // --- M1: safe_stoi ---
    CHECK(safe_stoi("42") == 42);
    CHECK(safe_stoi("-7") == -7);
    CHECK(safe_stoi("0") == 0);
    CHECK(safe_stoi("") == 0);                 // empty -> fallback
    CHECK(safe_stoi("12x") == 0);              // trailing garbage -> fallback
    CHECK(safe_stoi(" 12") == 0);              // leading space -> fallback
    CHECK(safe_stoi("12x", 99) == 99);         // custom fallback
    CHECK(safe_stoi("99999999999999999999") == std::numeric_limits<int>::max());
    CHECK(safe_stoi("-99999999999999999999") == std::numeric_limits<int>::min());
    // upstream std::stoi would throw on all of the above; here nothing throws.

    // --- F1 (CRITICAL): build_repetition ---
    // No separator, unbounded: closed form, no recursion.
    CHECK(build_repetition("item", 1, kUnboundedItems) == "item+");
    CHECK(build_repetition("item", 0, kUnboundedItems) == "item*");
    CHECK(build_repetition("item", 2, 5) == "item{2,5}");
    CHECK(build_repetition("item", 0, 1) == "item?");
    CHECK(build_repetition("item", 0, 0).empty());
    // Separator + unbounded (the stack-overflow case: typed array schema
    // with no maxItems). Must return without recursing, and must allow
    // 1+ items: "item (\",\" item)*".
    const std::string unbounded_sep = build_repetition("item", 0, kUnboundedItems, "\",\"");
    CHECK(unbounded_sep == "(item (\",\" item)*)?");
    CHECK(build_repetition("item", 1, kUnboundedItems, "\",\"") == "item (\",\" item)*");
    CHECK(build_repetition("item", 2, kUnboundedItems, "\",\"") == "item (\",\" item) (\",\" item)*");
    // Separator + bounded: iterative, flat optional tails.
    CHECK(build_repetition("item", 1, 3, "\",\"") ==
          "item (\",\" item)? (\",\" item)?");
    CHECK(build_repetition("item", 2, 2, "\",\"") == "item (\",\" item)");
    CHECK(build_repetition("item", 0, 2, "\",\"") == "(item (\",\" item)?)?");
    // Caps: absurd min/max are clamped, never expand the grammar.
    const std::string capped = build_repetition("item", 0, kUnboundedItems);
    CHECK(capped == "item*");
    CHECK(build_repetition("item", 0, std::numeric_limits<int>::max()).size() < 64);
    CHECK(build_repetition("item", 2000000, 3000000).size() < 64);

    // --- F2: safe_range_count ---
    CHECK(safe_range_count(0, 10, 1) == 10);
    CHECK(safe_range_count(0, 10, 3) == 4);
    CHECK(safe_range_count(10, 0, -1) == 10);
    CHECK(safe_range_count(0, 0, 1) == 0);
    CHECK(safe_range_count(0, 10, 0) == -1);          // step 0 invalid
    CHECK(safe_range_count(0, 1000000, 1) == -1);     // over the 100k cap
    CHECK(safe_range_count(0, 100000, 1) == 100000);   // exactly at the cap
    CHECK(safe_range_count(std::numeric_limits<int64_t>::min(),
                           std::numeric_limits<int64_t>::max(), 1) == -1);
    CHECK(safe_range_count(0, std::numeric_limits<int64_t>::min(),
                           std::numeric_limits<int64_t>::min()) == 1);

    // --- F3: repeat_string_checked ---
    {
        std::string out;
        CHECK(repeat_string_checked("ab", 3, out));
        CHECK(out == "ababab");
        out.clear();
        CHECK(!repeat_string_checked("x", 2 * 1024 * 1024, out));  // over 1 MiB
        CHECK(out.empty());  // untouched on refusal
        CHECK(repeat_string_checked("x", 0, out));
        CHECK(repeat_string_checked("x", -5, out));
        CHECK(repeat_string_checked("", std::numeric_limits<int64_t>::max(), out));
        CHECK(out.empty());
    }

    // Grammar expansion is bounded even for large caller-supplied rules.
    {
        bool threw = false;
        try {
            build_repetition(std::string(kMaxGrammarSize, 'x'), 1, 2, ",");
        } catch (const std::length_error &) {
            threw = true;
        }
        CHECK(threw);
        threw = false;
        try {
            build_repetition(std::string(kMaxGrammarSize, 'x'), 0, 1);
        } catch (const std::length_error &) {
            threw = true;
        }
        CHECK(threw);
    }

    // --- Server M5: constant_time_equal ---
    CHECK(constant_time_equal("secret-key", "secret-key"));
    CHECK(!constant_time_equal("secret-key", "secret-keY"));
    CHECK(!constant_time_equal("short", "longer-key"));
    CHECK(constant_time_equal("", ""));

    // --- GGUF M5: safe_read_string_len ---
    CHECK(safe_read_string_len(10, 100));
    CHECK(!safe_read_string_len(10, 5));        // declared > remaining
    CHECK(!safe_read_string_len(0xFFFFFFFFu, 100));  // 4 GiB claim rejected
    CHECK(!safe_read_string_len(2 * 1024 * 1024, 10 * 1024 * 1024));  // over cap

    // --- F8: valid_ctx_size ---
    CHECK(valid_ctx_size(0));       // 0 = loaded from model
    CHECK(valid_ctx_size(4096));
    CHECK(!valid_ctx_size(-1));     // negative used to wrap
    CHECK(!valid_ctx_size(1 << 21));

    if (failures == 0) {
        std::cout << "all llama_hardening checks passed\n";
        return 0;
    }
    std::cerr << failures << " check(s) failed\n";
    return 1;
}
