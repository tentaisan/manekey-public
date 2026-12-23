

use aes::Aes128;
use cmac::{Cmac, KeyInit, Mac};
#[cfg(target_arch = "riscv32")]
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::{PublicKey, SecretKey, ecdh::diffie_hellman};
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_arch = "riscv32")]
use crate::{Entropy, boot};

const F5_SALT: [u8; 16] = [
    0x6c, 0x88, 0x83, 0x91, 0xaa, 0xf5, 0xa5, 0x38, 0x60, 0x37, 0x0b, 0xdb, 0x5a, 0x60, 0x83, 0xbe,
];

#[cfg(target_arch = "riscv32")]
static mut SOURCE: *const Entropy = core::ptr::null();

#[cfg(target_arch = "riscv32")]
pub fn initialize(entropy: &'static Entropy) {

    unsafe { SOURCE = entropy };
}

fn cmac(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let mut mac = <Cmac<Aes128> as KeyInit>::new(key.into());
    for part in parts {
        mac.update(part);
    }
    let mut tag = mac.finalize().into_bytes();
    let result = tag.into();
    tag.zeroize();
    result
}

fn reversed<const N: usize>(mut value: [u8; N]) -> [u8; N] {
    value.reverse();
    value
}



unsafe fn input<const N: usize>(address: *const u8) -> [u8; N] {
    unsafe { address.cast::<[u8; N]>().read() }
}

unsafe fn output<const N: usize>(address: *mut u8, value: &[u8; N]) {
    unsafe { core::ptr::copy_nonoverlapping(value.as_ptr(), address, N) };
}

#[unsafe(no_mangle)]
#[cfg(target_arch = "riscv32")]
unsafe extern "C" fn manekey_ch582_ble_key(public: *mut u8, private: *mut u8) -> i32 {
    let mut scalar = Zeroizing::new([0; 32]);

    let entropy = unsafe { SOURCE.as_ref() }.unwrap();
    for _ in 0..16 {
        if entropy.fill(&mut scalar[..]).is_err() {
            break;
        }
        if let Ok(key) = SecretKey::from_slice(&scalar[..]) {
            let point = key.public_key().to_sec1_point(false);
            let x = reversed(<[u8; 32]>::try_from(&point.as_bytes()[1..33]).unwrap());
            let y = reversed(<[u8; 32]>::try_from(&point.as_bytes()[33..65]).unwrap());
            scalar.reverse();
            unsafe {
                output(public, &x);
                output(public.add(32), &y);
                output(private, &*scalar);
            }
            return 0;
        }
    }


    boot::stopped(b"CH582M BLE key generation failed\r\n")
}

#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_ch582_ble_dh(
    x: *const u8,
    y: *const u8,
    scalar: *const u8,
    result: *mut u8,
) -> i32 {
    let scalar = Zeroizing::new(reversed(unsafe { input::<32>(scalar) }));
    let mut point = [0; 65];
    point[0] = 4;
    point[1..33].copy_from_slice(&reversed(unsafe { input::<32>(x) }));
    point[33..].copy_from_slice(&reversed(unsafe { input::<32>(y) }));
    let (Ok(secret), Ok(peer)) = (
        SecretKey::from_slice(&scalar[..]),
        PublicKey::from_sec1_bytes(&point),
    ) else {
        unsafe { output(result, &[0; 32]) };
        return 1;
    };
    let shared = diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let key = Zeroizing::new(reversed((*shared.raw_secret_bytes()).into()));
    unsafe { output(result, &*key) };
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_ch582_ble_f4(
    u: *const u8,
    v: *const u8,
    x: *const u8,
    z: u8,
    result: *mut u8,
) -> i32 {
    let u = reversed(unsafe { input::<32>(u) });
    let v = reversed(unsafe { input::<32>(v) });
    let x = Zeroizing::new(reversed(unsafe { input::<16>(x) }));
    let tag = Zeroizing::new(reversed(cmac(&x, &[&u, &v, &[z]])));
    unsafe { output(result, &*tag) };
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_ch582_ble_g2(
    u: *const u8,
    v: *const u8,
    x: *const u8,
    y: *const u8,
    result: *mut u32,
) -> i32 {
    let u = reversed(unsafe { input::<32>(u) });
    let v = reversed(unsafe { input::<32>(v) });
    let x = Zeroizing::new(reversed(unsafe { input::<16>(x) }));
    let y = Zeroizing::new(reversed(unsafe { input::<16>(y) }));
    let tag = Zeroizing::new(cmac(&x, &[&u, &v, &y[..]]));
    unsafe { result.write_unaligned(u32::from_be_bytes(tag[12..].try_into().unwrap())) };
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_ch582_ble_f5(
    w: *const u8,
    n1: *const u8,
    n2: *const u8,
    a1_type: u8,
    a1: *const u8,
    a2_type: u8,
    a2: *const u8,
    mac_key: *mut u8,
    ltk: *mut u8,
) -> i32 {
    let w = Zeroizing::new(reversed(unsafe { input::<32>(w) }));
    let n1 = Zeroizing::new(reversed(unsafe { input::<16>(n1) }));
    let n2 = Zeroizing::new(reversed(unsafe { input::<16>(n2) }));
    let a1 = reversed(unsafe { input::<6>(a1) });
    let a2 = reversed(unsafe { input::<6>(a2) });
    let t = Zeroizing::new(cmac(&F5_SALT, &[&w[..]]));
    for (counter, destination) in [(0, mac_key), (1, ltk)] {
        let tag = Zeroizing::new(reversed(cmac(
            &t,
            &[
                &[counter],
                b"btle",
                &n1[..],
                &n2[..],
                &[a1_type],
                &a1,
                &[a2_type],
                &a2,
                &[1, 0],
            ],
        )));
        unsafe { output(destination, &*tag) };
    }
    0
}

#[unsafe(no_mangle)]
unsafe extern "C" fn manekey_ch582_ble_f6(
    w: *const u8,
    n1: *const u8,
    n2: *const u8,
    r: *const u8,
    io_cap: *const u8,
    a1_type: u8,
    a1: *const u8,
    a2_type: u8,
    a2: *const u8,
    result: *mut u8,
) -> i32 {
    let w = Zeroizing::new(reversed(unsafe { input::<16>(w) }));
    let n1 = Zeroizing::new(reversed(unsafe { input::<16>(n1) }));
    let n2 = Zeroizing::new(reversed(unsafe { input::<16>(n2) }));
    let r = Zeroizing::new(reversed(unsafe { input::<16>(r) }));

    let io_cap = reversed(unsafe { input::<3>(io_cap) });
    let a1 = reversed(unsafe { input::<6>(a1) });
    let a2 = reversed(unsafe { input::<6>(a2) });
    let tag = Zeroizing::new(reversed(cmac(
        &w,
        &[
            &n1[..],
            &n2[..],
            &r[..],
            &io_cap,
            &[a1_type],
            &a1,
            &[a2_type],
            &a2,
        ],
    )));
    unsafe { output(result, &*tag) };
    0
}
