// Modified by ManeKey for the product build. See NOTICE.
#![no_std]





#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(              rust_2018_idioms)]

#[cfg(feature = "oid")]
mod oid;

mod ctx;
mod error;
mod kw;
mod kwp;

use aes::cipher::consts::U8;
use aes::cipher::typenum::Unsigned;
pub use error::{Error, IntegrityCheckFailed};
pub use kw::AesKw;
pub use kwp::AesKwp;

pub use aes;
pub use aes::cipher;
pub use aes::cipher::{KeyInit, common::InnerInit};

#[cfg(feature = "zeroize")]
pub use zeroize;


pub type KwAes128 = AesKw<aes::Aes128>;

pub type KwAes192 = AesKw<aes::Aes192>;

pub type KwAes256 = AesKw<aes::Aes256>;


pub type KwpAes128 = AesKwp<aes::Aes128>;

pub type KwpAes192 = AesKwp<aes::Aes192>;

pub type KwpAes256 = AesKwp<aes::Aes256>;


pub type IvLen = U8;





pub const IV_LEN: usize = IvLen::USIZE;
