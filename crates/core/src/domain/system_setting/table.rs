//! The table of runtime settings, written as one group per file and joined here in order.

mod integration;
mod operations;
mod service;
mod sign_in;

use super::SettingDefinition;

/// The groups in the order the settings screen lists them.
const GROUPS: &[&[SettingDefinition]] = &[
    service::ROWS,
    sign_in::ROWS,
    operations::ROWS,
    integration::ROWS,
];

const ROW_COUNT: usize =
    service::ROWS.len() + sign_in::ROWS.len() + operations::ROWS.len() + integration::ROWS.len();

const ROWS: [SettingDefinition; ROW_COUNT] = joined(GROUPS);

/// Every runtime setting: the single source of its owner, scope, default, kind and description.
pub const RUNTIME_SETTING_DEFINITIONS: &[SettingDefinition] = &ROWS;

/// Joins the groups into one array at compile time, keeping their order.
const fn joined<const N: usize>(groups: &[&[SettingDefinition]]) -> [SettingDefinition; N] {
    let mut rows = [groups[0][0]; N];
    let mut next = 0;
    let mut group = 0;
    while group < groups.len() {
        let mut row = 0;
        while row < groups[group].len() {
            rows[next] = groups[group][row];
            next += 1;
            row += 1;
        }
        group += 1;
    }
    assert!(next == N, "the row count does not match the groups");
    rows
}
