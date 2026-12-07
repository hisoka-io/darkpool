//! A different circuit with swap_intent's public shape: it echoes any intent vector of INTENT_PI_LEN words. Proved
//! with `noir-recursive`, its proof and key have swap_intent's widths, so only swap_settle's INTENT_VK_HASH pin
//! stands between it and a settled swap.
use ::kage_lib::INTENT_PI_LEN;

fn main(intent: [Field; INTENT_PI_LEN]) -> pub [Field; INTENT_PI_LEN] {
    intent
}
