//! Harness helper: the conditions_hash a circle note commits to, computed by the same circuit code.

use ::circle_lib::circle_conditions;

fn main(circle_id: Field, policy_vk_hash: Field, params_hash: Field) -> pub Field {
    circle_conditions(circle_id, policy_vk_hash, params_hash)
}
