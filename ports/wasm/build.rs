// SPDX-License-Identifier: AGPL-3.0-only

fn main() {
    println!("cargo:rustc-link-arg=-zstack-size=1048576");
}
