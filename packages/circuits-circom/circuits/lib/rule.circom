// SPDX-License-Identifier: Apache-2.0
pragma circom 2.2.3;

include "field.circom";
include "sponge.circom";
include "tags.circom";

function kindTimelock() { return 1; }

// assumes nothing; ensures out = H(RULE, [KIND, rule_words[0], .., rule_words[7]]).
template RuleHash(KIND) {
    signal input rule_words[8];
    signal output out;

    component h = Hash(tagRule(), 9);
    h.in[0] <== KIND;
    for (var i = 0; i < 8; i++) {
        h.in[1 + i] <== rule_words[i];
    }
    out <== h.out;
}

// assumes nothing; ensures rule_words[0] < 2^64, rule_words[1] < 2^64 and rule_words[2..7] are 0.
template TimelockWords() {
    signal input rule_words[8];

    for (var i = 2; i < 8; i++) {
        rule_words[i] === 0;
    }
    component t_abs = Range(64);
    t_abs.in <== rule_words[0];
    component delta = Range(64);
    delta.in <== rule_words[1];
}

// assumes now < 2^64 and root_time < 2^64; ensures TimelockWords, now >= rule_words[0] and, when rule_words[1] != 0, root_time != 0 and now >= root_time + rule_words[1] over the integers: that sum of two words below 2^64 is below 2^65, so both sides meet GreaterEq(65), whose 66-bit split of 2^65 + now - root_time - rule_words[1], an integer in [2, 2^66), cannot wrap mod r.
template TimelockOpen() {
    signal input rule_words[8];
    signal input now;
    signal input root_time;

    component words = TimelockWords();
    words.rule_words <== rule_words;

    component reached = GreaterEq(64);
    reached.a <== now;
    reached.b <== rule_words[0];
    reached.out === 1;

    component no_delta = IsZero();
    no_delta.in <== rule_words[1];
    component no_stamp = IsZero();
    no_stamp.in <== root_time;
    (1 - no_delta.out) * no_stamp.out === 0;

    component aged = GreaterEq(65);
    aged.a <== now;
    aged.b <== root_time + rule_words[1];
    (1 - no_delta.out) * (1 - aged.out) === 0;
}
