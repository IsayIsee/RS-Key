// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

use super::*;

/// `apply_block(encode()) == id` for every config the block carries: the round
/// trip never loses or corrupts a field. Without `display-lcd2` the block has no
/// nohost byte, and no settings page can edit it, so only the default index exists.
#[kani::proof]
fn encode_apply_block_roundtrip() {
    let cfg = DisplayConfig {
        brightness: kani::any(),
        sleep_secs: kani::any(),
        pin_declined: kani::any(),
        scramble_pin: kani::any(),
        #[cfg(feature = "display-lcd2")]
        nohost_idx: kani::any(),
        #[cfg(not(feature = "display-lcd2"))]
        nohost_idx: DEFAULT_NOHOST_IDX,
    };
    let mut got = DisplayConfig::default();
    got.apply_block(&cfg.encode());
    assert_eq!(got, cfg);
}
